import { Router } from "express";
import pool from "../../config/db.js";
import { hashPassword, comparePassword } from "../utils/password.utils.js";
import {
  generateAccessToken,
  generateRefreshToken,
  verifyRefreshToken,
  getExpirationDate,
} from "../utils/jwt.utils.js";

const router = Router();

const isProd = process.env.NODE_ENV === "production"; //mudar NODE_ENV para "production" quando for fazer o deploy
const refreshCookieOptions = {
  httpOnly: true, //Cookie não pode ser acessado por JavaScript (ataques XSS)
  secure: isProd, //quando true envia coockies via HTTPS
  sameSite: "lax", //Controla quando o cookie é enviado em requisições cross-site
  path: "/api/auth/refresh", //O cookie só será enviado quando a requisição for para: api/auth/refresh
  maxAge: 7 * 24 * 60 * 60 * 1000, // 7 dias - Mesmo tempo que vai existir no
};

router.post("/register", async (req, res, next) => {
  try {
    const { name, email, password } = req.body;
    if (!name || !email || !password) {
      return res.status(400).json({ message: "Campos não preenchidos" });
    }

    const [existing] = await pool.query(
      "SELECT id FROM users WHERE email = ? LIMIT 1",
      [email]
    );
    if (existing.length) {
      return res.status(409).json({ message: "Esse email já esta registrado" });
    }

    const passwordHash = await hashPassword(password);
    const [result] = await pool.query(
      "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
      [name, email, passwordHash]
    );

    const user = { id: result.insertId, name, email };
    const accessToken = generateAccessToken({ userId: user.id, email: user.email });
    const refreshToken = generateRefreshToken({ userId: user.id, email: user.email });
    const expiresAt = getExpirationDate(refreshToken);

    await pool.query(
      "INSERT INTO refresh_tokens (user_id, token, expires_at, revoked_at) VALUES (?, ?, ?, NULL)",
      [user.id, refreshToken, expiresAt]
    );

    res.cookie("refreshToken", refreshToken, refreshCookieOptions);
    res.status(201).json({ user, accessToken });
  } catch (err) {
    next(err);
  }
});

router.post("/login", async (req, res, next) => {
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
      return res.status(401).json({ message: "Credenciais inválidas" });
    }

    const user = rows[0];
    const passwordMatch = await comparePassword(password, user.password_hash);
    if (!passwordMatch) {
      return res.status(401).json({ message: "Credenciais inválidas" });
    }

    const accessToken = generateAccessToken({ userId: user.id, email: user.email });
    const refreshToken = generateRefreshToken({ userId: user.id, email: user.email });
    const expiresAt = getExpirationDate(refreshToken);

    await pool.query(
      "INSERT INTO refresh_tokens (user_id, token, expires_at, revoked_at) VALUES (?, ?, ?, NULL)",
      [user.id, refreshToken, expiresAt]
    );

    res.cookie("refreshToken", refreshToken, refreshCookieOptions);
    res.json({ user: { id: user.id, name: user.name, email: user.email }, accessToken });
  } catch (err) {
    next(err);
  }
});

router.post("/refresh", async (req, res, next) => {
  try {
    const refreshToken = req.cookies?.refreshToken;
    if (!refreshToken) {
      return res.status(400).json({ message: "Não possui refresh token" });
    }

    let payload;
    try {
      payload = verifyRefreshToken(refreshToken);
    } catch (err) {
      return res.status(401).json({ message: "Refresh token inválido" });
    }

    const [rows] = await pool.query(
      "SELECT id FROM refresh_tokens WHERE token = ? AND user_id = ? AND revoked_at IS NULL AND expires_at > NOW() LIMIT 1",
      [refreshToken, payload.userId]
    );

    if (!rows.length) {
      return res.status(401).json({ message: "Refresh token não encontrado ou revogado" });
    }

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

    res.cookie("refreshToken", newRefresh, refreshCookieOptions);
    res.json({ accessToken: newAccess });
  } catch (err) {
    next(err);
  }
});

router.post("/logout", async (req, res, next) => {
  try {
    const refreshToken = req.cookies?.refreshToken;
    if (!refreshToken) {
      return res.status(400).json({ message: "Refresh token é obrigatório" });
    }

    await pool.query(
      "UPDATE refresh_tokens SET revoked_at = NOW() WHERE token = ?",
      [refreshToken]
    );

    res.clearCookie("refreshToken", { path: refreshCookieOptions.path });
    res.status(204).send();
  } catch (err) {
    next(err);
  }
});

router.get("/health", (req, res) => {
  res.json({ status: "ok" });
});

export default router;
