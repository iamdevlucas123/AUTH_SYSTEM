import crypto from "crypto";
import pool from "../../config/db.js";
import {
  generateAccessToken,
  generateRefreshToken,
  getExpirationDate,
} from "./jwt.utils.js";

export function hashRefreshToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

export async function issueTokensAndSetCookie(
  { userId, email },
  res,
  refreshCookieOptions
) {
  const accessToken = generateAccessToken({ userId, email });
  const sessionId = crypto.randomUUID();
  const refreshJti = crypto.randomUUID();
  const refreshToken = generateRefreshToken({ userId, email, sid: sessionId, jti: refreshJti });
  const expiresAt = getExpirationDate(refreshToken);
  const refreshTokenHash = hashRefreshToken(refreshToken);

  await pool.query(
    "INSERT INTO refresh_tokens (user_id, session_id, jti, token_hash, expires_at, revoked) VALUES (?, ?, ?, ?, ?, 0)",
    [userId, sessionId, refreshJti, refreshTokenHash, expiresAt]
  );

  res.cookie("refreshToken", refreshToken, refreshCookieOptions);
  return accessToken;
}

