import { Router } from "express";
import crypto from "crypto";
import pool from "../../config/db.js";
import { hashPassword, comparePassword } from "../utils/password.utils.js";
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

function hashRefreshToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

router.post("/register", authLimiter, registerValidator, async (req, res, next) => {
  try {
    const { name, email, password } = req.body;
    if (!name || !email || !password) {
      return res.status(400).json({ message: "Campos nao preenchidos" });
    }

    const [existing] = await pool.query(
      "SELECT id FROM users WHERE email = ? LIMIT 1",
      [email]
    );
    if (existing.length) {
      return res.status(409).json({ message: "Esse email ja esta registrado" });
    }

    const passwordHash = await hashPassword(password);
    const [result] = await pool.query(
      "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
      [name, email, passwordHash]
    );

    const user = { id: result.insertId, name, email };
    const accessToken = generateAccessToken({ userId: user.id, email: user.email });
    const sessionId = crypto.randomUUID();
    const refreshJti = crypto.randomUUID();
    const refreshToken = generateRefreshToken({
      userId: user.id,
      email: user.email,
      sid: sessionId,
      jti: refreshJti,
    });
    const expiresAt = getExpirationDate(refreshToken);
    const refreshTokenHash = hashRefreshToken(refreshToken);

    await pool.query(
      "INSERT INTO refresh_tokens (user_id, session_id, jti, token_hash, expires_at, revoked) VALUES (?, ?, ?, ?, ?, 0)",
      [user.id, sessionId, refreshJti, refreshTokenHash, expiresAt]
    );

    res.cookie("refreshToken", refreshToken, refreshCookieOptions);
    res.status(201).json({ user, accessToken });
  } catch (err) {
    next(err);
  }
});

router.post("/login", authLimiter, loginValidator, async (req, res, next) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ message: "Preencha o email e a senha" });
    }

    const [rows] = await pool.query(
      "SELECT id, name, email, password_hash FROM users WHERE email = ? LIMIT 1",
      [email]
    );

    if (!rows.length) {
      return res.status(401).json({ message: "Credenciais invalidas" });
    }

    const user = rows[0];
    const passwordMatch = await comparePassword(password, user.password_hash);
    if (!passwordMatch) {
      return res.status(401).json({ message: "Credenciais invalidas" });
    }

    const accessToken = generateAccessToken({ userId: user.id, email: user.email });
    const sessionId = crypto.randomUUID();
    const refreshJti = crypto.randomUUID();
    const refreshToken = generateRefreshToken({
      userId: user.id,
      email: user.email,
      sid: sessionId,
      jti: refreshJti,
    });
    const expiresAt = getExpirationDate(refreshToken);
    const refreshTokenHash = hashRefreshToken(refreshToken);

    await pool.query(
      "INSERT INTO refresh_tokens (user_id, session_id, jti, token_hash, expires_at, revoked) VALUES (?, ?, ?, ?, ?, 0)",
      [user.id, sessionId, refreshJti, refreshTokenHash, expiresAt]
    );

    res.cookie("refreshToken", refreshToken, refreshCookieOptions);
    res.json({ user: { id: user.id, name: user.name, email: user.email }, accessToken });
  } catch (err) {
    next(err);
  }
});

router.post("/refresh", authLimiter, async (req, res, next) => {
  const refreshToken = req.cookies?.refreshToken;
  if (!refreshToken) {
    return res.status(400).json({ message: "Nao possui refresh token" });
  }

  let payload;
  try {
    payload = verifyRefreshToken(refreshToken);
  } catch (err) {
    return res.status(401).json({ message: "Refresh token invalido" });
  }

  const userId = payload?.userId;
  const sessionId = payload?.sid;
  const jti = payload?.jti;
  if (!userId || !sessionId || !jti) {
    return res.status(401).json({ message: "Refresh token invalido" });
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
      return res.status(401).json({ message: "Refresh token nao encontrado ou revogado" });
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

    const newAccess = generateAccessToken({ userId, email: payload.email });
    res.cookie("refreshToken", newRefreshToken, refreshCookieOptions);
    return res.json({ accessToken: newAccess });
  } catch (err) {
    if (connection) {
      try {
        await connection.rollback();
      } catch (_) {
        // ignore rollback errors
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
    if (!refreshToken) {
      return res.status(400).json({ message: "Refresh token obrigatorio" });
    }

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
    } catch (err) {
      await pool.query(
        "UPDATE refresh_tokens SET revoked = 1, revoked_at = NOW() WHERE token_hash = ?",
        [refreshTokenHash]
      );
    }

    res.clearCookie("refreshToken", { path: refreshCookieOptions.path });
    res.status(204).send();
  } catch (err) {
    next(err);
  }
});

router.get("/health", (req, res) => {
  res.json({ status: "ok" });
});

// Protected endpoint example
router.get("/me", authMiddleware, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      "SELECT id, name, email FROM users WHERE id = ? LIMIT 1",
      [req.user.id]
    );

    if (!rows.length) return res.status(404).json({ message: "Usuário não encontrado" });

    res.json({ user: rows[0] });
  } catch (err) {
    next(err);
  }
});

export default router;
