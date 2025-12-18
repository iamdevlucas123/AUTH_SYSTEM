import { Router } from "express";
import crypto from "crypto";
import pool from "../../config/db.js";
import { hashPassword, comparePassword } from "../utils/password.utils.js";
import { hashRefreshToken, issueTokensAndSetCookie } from "../utils/auth_tokens.js";
import {
  generateAccessToken,
  generateRefreshToken,
  verifyRefreshToken,
  getExpirationDate,
} from "../utils/jwt.utils.js";
import { authLimiter } from "../middlewares/rate_limit_middleware.js";
import authMiddleware from "../middlewares/auth_middleware.js";
import { registerValidator, loginValidator } from "../validators/authValidators.js";

const router = Router();

const isProd = process.env.NODE_ENV === "production";
const refreshCookieOptions = {
  httpOnly: true,
  secure: isProd,
  sameSite: "lax",
  path: "/api/auth",
  maxAge: 7 * 24 * 60 * 60 * 1000,
};

router.get("/health", (req, res) => {
  res.json({ status: "ok" });
});

router.post("/register", authLimiter, registerValidator, async (req, res, next) => {
  try {
    const { name, email, password } = req.body;

    const [existing] = await pool.query("SELECT id FROM users WHERE email = ? LIMIT 1", [email]);
    if (existing.length) {
      return res.status(409).json({ message: "Email already registered" });
    }

    const passwordHash = await hashPassword(password);
    const [result] = await pool.query(
      "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
      [name, email, passwordHash]
    );

    const user = { id: result.insertId, name, email };
    const accessToken = await issueTokensAndSetCookie(
      { userId: user.id, email: user.email },
      res,
      refreshCookieOptions
    );
    return res.status(201).json({ user, accessToken });
  } catch (err) {
    return next(err);
  }
});

router.post("/login", authLimiter, loginValidator, async (req, res, next) => {
  try {
    const { email, password } = req.body;

    const [rows] = await pool.query(
      "SELECT id, name, email, password_hash FROM users WHERE email = ? LIMIT 1",
      [email]
    );
    if (!rows.length) {
      return res.status(401).json({ message: "Invalid credentials" });
    }

    const user = rows[0];
    const ok = await comparePassword(password, user.password_hash);
    if (!ok) {
      return res.status(401).json({ message: "Invalid credentials" });
    }

    const accessToken = await issueTokensAndSetCookie(
      { userId: user.id, email: user.email },
      res,
      refreshCookieOptions
    );
    return res.json({ user: { id: user.id, name: user.name, email: user.email }, accessToken });
  } catch (err) {
    return next(err);
  }
});

router.post("/refresh", authLimiter, async (req, res, next) => {
  const refreshToken = req.cookies?.refreshToken;
  if (!refreshToken) return res.status(400).json({ message: "Missing refresh token" });

  let payload;
  try {
    payload = verifyRefreshToken(refreshToken);
  } catch (_) {
    return res.status(401).json({ message: "Invalid refresh token" });
  }

  const userId = payload?.userId;
  const sessionId = payload?.sid;
  const jti = payload?.jti;
  if (!userId || !sessionId || !jti) {
    return res.status(401).json({ message: "Invalid refresh token" });
  }

  const refreshTokenHash = hashRefreshToken(refreshToken);

  let connection;
  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();

    const [rows] = await connection.query(
      "SELECT id FROM refresh_tokens WHERE token_hash = ? AND user_id = ? AND session_id = ? AND jti = ? AND revoked = 0 AND expires_at > NOW() LIMIT 1",
      [refreshTokenHash, userId, sessionId, jti]
    );
    if (!rows.length) {
      await connection.rollback();
      return res.status(401).json({ message: "Refresh token revoked or not found" });
    }

    const tokenRowId = rows[0].id;
    const newJti = crypto.randomUUID();
    const newRefreshToken = generateRefreshToken({
      userId,
      email: payload.email,
      sid: sessionId,
      jti: newJti,
    });
    const newExpiresAt = getExpirationDate(newRefreshToken);
    const newRefreshTokenHash = hashRefreshToken(newRefreshToken);

    await connection.query(
      "UPDATE refresh_tokens SET revoked = 1, revoked_at = NOW(), replaced_by_jti = ? WHERE id = ?",
      [newJti, tokenRowId]
    );
    await connection.query(
      "INSERT INTO refresh_tokens (user_id, session_id, jti, token_hash, expires_at, revoked) VALUES (?, ?, ?, ?, ?, 0)",
      [userId, sessionId, newJti, newRefreshTokenHash, newExpiresAt]
    );

    await connection.commit();

    const newAccessToken = generateAccessToken({ userId, email: payload.email });
    res.cookie("refreshToken", newRefreshToken, refreshCookieOptions);
    return res.json({ accessToken: newAccessToken });
  } catch (err) {
    if (connection) {
      try {
        await connection.rollback();
      } catch (_) {
        // ignore
      }
    }
    return next(err);
  } finally {
    if (connection) connection.release();
  }
});

router.post("/logout", authLimiter, async (req, res, next) => {
  try {
    const refreshToken = req.cookies?.refreshToken;
    if (!refreshToken) return res.status(400).json({ message: "Missing refresh token" });

    const refreshTokenHash = hashRefreshToken(refreshToken);
    try {
      const payload = verifyRefreshToken(refreshToken);
      if (payload?.userId && payload?.sid) {
        await pool.query(
          "UPDATE refresh_tokens SET revoked = 1, revoked_at = NOW() WHERE user_id = ? AND session_id = ? AND revoked = 0",
          [payload.userId, payload.sid]
        );
      } else {
        await pool.query(
          "UPDATE refresh_tokens SET revoked = 1, revoked_at = NOW() WHERE token_hash = ?",
          [refreshTokenHash]
        );
      }
    } catch (_) {
      await pool.query(
        "UPDATE refresh_tokens SET revoked = 1, revoked_at = NOW() WHERE token_hash = ?",
        [refreshTokenHash]
      );
    }

    res.clearCookie("refreshToken", { path: refreshCookieOptions.path });
    return res.status(204).send();
  } catch (err) {
    return next(err);
  }
});

router.get("/me", authMiddleware, async (req, res, next) => {
  try {
    const [rows] = await pool.query("SELECT id, name, email FROM users WHERE id = ? LIMIT 1", [
      req.user.id,
    ]);
    if (!rows.length) return res.status(404).json({ message: "User not found" });
    return res.json({ user: rows[0] });
  } catch (err) {
    return next(err);
  }
});

export default router;

