import { Router } from "express";
import pool from "../../config/db.js";
import {
  hashPassword,
  comparePassword,
} from "../utils/password.utils.js";
import {
  generateAccessToken,
  generateRefreshToken,
  verifyRefreshToken,
  getExpirationDate,
} from "../utils/jwt.utils.js";

const router = Router();

router.post("/register", async (req, res, next) => {
  try {
    const { name, email, password } = req.body;
    if (!name || !email || !password) {
      return res
        .status(400)
        .json({ message: "Name, email and password are required" });
    }

    const [existing] = await pool.query(
      "SELECT id FROM users WHERE email = ? LIMIT 1",
      [email]
    );
    if (existing.length) {
      return res.status(409).json({ message: "Email already registered" });
    }

    const passwordHash = await hashPassword(password);
    const [result] = await pool.query(
      "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
      [name, email, passwordHash]
    );

    const user = { id: result.insertId, name, email };
    const accessToken = generateAccessToken({
      userId: user.id,
      email: user.email,
    });
    const refreshToken = generateRefreshToken({
      userId: user.id,
      email: user.email,
    });
    const expiresAt = getExpirationDate(refreshToken);

    await pool.query(
      "INSERT INTO refresh_tokens (user_id, token, expires_at, revoked_at) VALUES (?, ?, ?, NULL)",
      [user.id, refreshToken, expiresAt]
    );

    res.status(201).json({ user, accessToken, refreshToken });
  } catch (err) {
    next(err);
  }
});

router.post("/login", async (req, res, next) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ message: "Email and password are required" });
    }

    const [rows] = await pool.query(
      "SELECT id, name, email, password_hash FROM users WHERE email = ? LIMIT 1",
      [email]
    );

    if (!rows.length) {
      return res.status(401).json({ message: "Invalid credentials" });
    }

    const user = rows[0];
    const passwordMatch = await comparePassword(password, user.password_hash);
    if (!passwordMatch) {
      return res.status(401).json({ message: "Invalid credentials" });
    }

    const accessToken = generateAccessToken({
      userId: user.id,
      email: user.email,
    });
    const refreshToken = generateRefreshToken({
      userId: user.id,
      email: user.email,
    });
    const expiresAt = getExpirationDate(refreshToken);

    await pool.query(
      "INSERT INTO refresh_tokens (user_id, token, expires_at, revoked_at) VALUES (?, ?, ?, NULL)",
      [user.id, refreshToken, expiresAt]
    );

    res.json({
      user: { id: user.id, name: user.name, email: user.email },
      accessToken,
      refreshToken,
    });
  } catch (err) {
    next(err);
  }
});

router.post("/refresh", async (req, res, next) => {
  try {
    const { refreshToken } = req.body;
    if (!refreshToken) {
      return res.status(400).json({ message: "Refresh token is required" });
    }

    let payload;
    try {
      payload = verifyRefreshToken(refreshToken);
    } catch (err) {
      return res.status(401).json({ message: "Invalid refresh token" });
    }

    const [rows] = await pool.query(
      "SELECT id FROM refresh_tokens WHERE token = ? AND user_id = ? AND revoked_at IS NULL AND expires_at > NOW() LIMIT 1",
      [refreshToken, payload.userId]
    );

    if (!rows.length) {
      return res.status(401).json({ message: "Refresh token not found or revoked" });
    }

    // rotate refresh token
    await pool.query(
      "UPDATE refresh_tokens SET revoked_at = NOW() WHERE token = ?",
      [refreshToken]
    );

    const user = { id: payload.userId, email: payload.email };
    const newAccess = generateAccessToken(user);
    const newRefresh = generateRefreshToken(user);
    const newExpiresAt = getExpirationDate(newRefresh);

    await pool.query(
      "INSERT INTO refresh_tokens (user_id, token, expires_at, revoked_at) VALUES (?, ?, ?, NULL)",
      [user.id, newRefresh, newExpiresAt]
    );

    res.json({ accessToken: newAccess, refreshToken: newRefresh });
  } catch (err) {
    next(err);
  }
});

router.post("/logout", async (req, res, next) => {
  try {
    const { refreshToken } = req.body;
    if (!refreshToken) {
      return res.status(400).json({ message: "Refresh token is required" });
    }

    await pool.query(
      "UPDATE refresh_tokens SET revoked_at = NOW() WHERE token = ?",
      [refreshToken]
    );
    res.status(204).send();
  } catch (err) {
    next(err);
  }
});

router.get("/health", (req, res) => {
  res.json({ status: "ok" });
});

export default router;
