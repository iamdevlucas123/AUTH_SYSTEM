import crypto from "crypto";
import pool from "../../../config/db.js";
import { getEnvConfig } from "../../../config/env.js";
import { issueTokensAndSetCookie } from "../../utils/auth_tokens.js";
import {
  readOAuthStateCookie,
  setOAuthStateCookie,
  signOAuthState,
} from "../../utils/oauth_state.js";

export function registerFacebookOAuthRoutes(router, refreshCookieOptions) {
  router.get("/facebook/start", (req, res) => {
    const config = getEnvConfig();
    const { oauth } = config;
    if (!oauth.facebook.enabled) {
      return res.status(501).json({ message: "Facebook OAuth not configured" });
    }

    const state = crypto.randomBytes(32).toString("base64url");
    setOAuthStateCookie(res, {
      provider: "facebook",
      state,
      secret: oauth.stateSecret,
      isProd: config.isProd,
    });

    const authUrl = new URL("https://www.facebook.com/v19.0/dialog/oauth");
    authUrl.searchParams.set("client_id", oauth.facebook.clientId);
    authUrl.searchParams.set("redirect_uri", oauth.facebook.redirectUri);
    authUrl.searchParams.set("response_type", "code");
    authUrl.searchParams.set("scope", "email,public_profile");
    authUrl.searchParams.set("state", state);

    return res.redirect(authUrl.toString());
  });

  router.get("/facebook/callback", async (req, res, next) => {
    try {
      const config = getEnvConfig();
      const { oauth } = config;
      if (!oauth.facebook.enabled) {
        return res.status(501).json({ message: "Facebook OAuth not configured" });
      }

      const { code, state, error } = req.query;
      if (error) return res.status(401).json({ message: String(error) });
      if (!code || !state) return res.status(400).json({ message: "Missing code/state" });

      const cookieState = readOAuthStateCookie(req, "facebook");
      res.clearCookie("oauth_state_facebook", { path: "/api/auth/oauth/facebook" });

      if (!cookieState) return res.status(400).json({ message: "Missing OAuth state" });
      const expectedSig = signOAuthState(cookieState.state, oauth.stateSecret);
      if (cookieState.signature !== expectedSig || cookieState.state !== state) {
        return res.status(400).json({ message: "Invalid OAuth state" });
      }

      const tokenUrl = new URL("https://graph.facebook.com/v19.0/oauth/access_token");
      tokenUrl.searchParams.set("client_id", oauth.facebook.clientId);
      tokenUrl.searchParams.set("client_secret", oauth.facebook.clientSecret);
      tokenUrl.searchParams.set("redirect_uri", oauth.facebook.redirectUri);
      tokenUrl.searchParams.set("code", String(code));

      const tokenRes = await fetch(tokenUrl.toString());
      if (!tokenRes.ok) {
        const body = await tokenRes.text();
        return res.status(401).json({ message: "OAuth token exchange failed", details: body });
      }
      const tokenJson = await tokenRes.json();
      const providerAccessToken = tokenJson.access_token;
      if (!providerAccessToken) {
        return res.status(401).json({ message: "Missing provider token" });
      }

      const meUrl = new URL("https://graph.facebook.com/me");
      meUrl.searchParams.set("fields", "id,name,email");
      meUrl.searchParams.set("access_token", providerAccessToken);

      const meRes = await fetch(meUrl.toString());
      if (!meRes.ok) {
        const body = await meRes.text();
        return res.status(401).json({ message: "Failed to fetch user info", details: body });
      }

      const profile = await meRes.json();
      const providerUserId = profile.id;
      const email = profile.email;
      const name = profile.name || "OAuth User";

      if (!providerUserId || !email) {
        return res.status(400).json({ message: "Provider did not return email" });
      }

      let connection;
      try {
        connection = await pool.getConnection();
        await connection.beginTransaction();

        const [accounts] = await connection.query(
          "SELECT user_id FROM oauth_accounts WHERE provider = ? AND provider_user_id = ? LIMIT 1",
          ["facebook", providerUserId]
        );

        let userId;
        if (accounts.length) {
          userId = accounts[0].user_id;
        } else {
          const [users] = await connection.query("SELECT id FROM users WHERE email = ? LIMIT 1", [
            email,
          ]);
          if (users.length) {
            userId = users[0].id;
          } else {
            const [created] = await connection.query(
              "INSERT INTO users (name, email, password_hash) VALUES (?, ?, NULL)",
              [name, email]
            );
            userId = created.insertId;
          }

          await connection.query(
            "INSERT INTO oauth_accounts (user_id, provider, provider_user_id, email) VALUES (?, ?, ?, ?)",
            [userId, "facebook", providerUserId, email]
          );
        }

        await connection.commit();

        const accessToken = await issueTokensAndSetCookie(
          { userId, email },
          res,
          refreshCookieOptions
        );
        return res.json({ user: { id: userId, name, email }, accessToken });
      } catch (err) {
        if (connection) {
          try {
            await connection.rollback();
          } catch (_) {
            // ignore rollback errors
          }
        }
        throw err;
      } finally {
        if (connection) connection.release();
      }
    } catch (err) {
      next(err);
    }
  });
}

