import crypto from "crypto";
import pool from "../../../config/db.js";
import { getEnvConfig } from "../../../config/env.js";
import { issueTokensAndSetCookie } from "../../utils/auth_tokens.js";
import {
  readOAuthStateCookie,
  setOAuthStateCookie,
  signOAuthState,
} from "../../utils/oauth_state.js";

export function registerGoogleOAuthRoutes(router, refreshCookieOptions) {
  router.get("/google/start", (req, res) => {
    const config = getEnvConfig();
    const { oauth } = config;
    if (!oauth.google.enabled) {
      return res.status(501).json({ message: "Google OAuth not configured" });
    }

    const state = crypto.randomBytes(32).toString("base64url");
    setOAuthStateCookie(res, {
      provider: "google",
      state,
      secret: oauth.stateSecret,
      isProd: config.isProd,
    });

    const authUrl = new URL("https://accounts.google.com/o/oauth2/v2/auth");
    authUrl.searchParams.set("client_id", oauth.google.clientId);
    authUrl.searchParams.set("redirect_uri", oauth.google.redirectUri);
    authUrl.searchParams.set("response_type", "code");
    authUrl.searchParams.set("scope", "openid email profile");
    authUrl.searchParams.set("state", state);

    return res.redirect(authUrl.toString());
  });

  router.get("/google/callback", async (req, res, next) => {
    try {
      const config = getEnvConfig();
      const { oauth } = config;
      if (!oauth.google.enabled) {
        return res.status(501).json({ message: "Google OAuth not configured" });
      }

      const { code, state, error } = req.query;
      if (error) return res.status(401).json({ message: String(error) });
      if (!code || !state) return res.status(400).json({ message: "Missing code/state" });

      const cookieState = readOAuthStateCookie(req, "google");
      res.clearCookie("oauth_state_google", { path: "/api/auth/oauth/google" });

      if (!cookieState) return res.status(400).json({ message: "Missing OAuth state" });
      const expectedSig = signOAuthState(cookieState.state, oauth.stateSecret);
      if (cookieState.signature !== expectedSig || cookieState.state !== state) {
        return res.status(400).json({ message: "Invalid OAuth state" });
      }

      const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          code: String(code),
          client_id: oauth.google.clientId,
          client_secret: oauth.google.clientSecret,
          redirect_uri: oauth.google.redirectUri,
          grant_type: "authorization_code",
        }),
      });

      if (!tokenRes.ok) {
        const body = await tokenRes.text();
        return res.status(401).json({ message: "OAuth token exchange failed", details: body });
      }

      const tokenJson = await tokenRes.json();
      const providerAccessToken = tokenJson.access_token;
      if (!providerAccessToken) {
        return res.status(401).json({ message: "Missing provider token" });
      }

      const userInfoRes = await fetch("https://openidconnect.googleapis.com/v1/userinfo", {
        headers: { Authorization: `Bearer ${providerAccessToken}` },
      });
      if (!userInfoRes.ok) {
        const body = await userInfoRes.text();
        return res.status(401).json({ message: "Failed to fetch user info", details: body });
      }

      const profile = await userInfoRes.json();
      const providerUserId = profile.sub;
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
          ["google", providerUserId]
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
            [userId, "google", providerUserId, email]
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

