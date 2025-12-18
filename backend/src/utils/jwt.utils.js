import jwt from "jsonwebtoken";
import { getEnvConfig } from "../../config/env.js";

function getJwtConfig() {
  return getEnvConfig().jwt;
}

export function generateAccessToken(payload, options = {}) {
  const { accessSecret, accessExpiresIn } = getJwtConfig();
  return jwt.sign(payload, accessSecret, { expiresIn: accessExpiresIn, ...options });
}

export function generateRefreshToken(payload, options = {}) {
  const { refreshSecret, refreshExpiresIn } = getJwtConfig();
  return jwt.sign(payload, refreshSecret, { expiresIn: refreshExpiresIn, ...options });
}

export function verifyAccessToken(token) {
  const { accessSecret } = getJwtConfig();
  return jwt.verify(token, accessSecret);
}

export function verifyRefreshToken(token) {
  const { refreshSecret } = getJwtConfig();
  return jwt.verify(token, refreshSecret);
}

export function getExpirationDate(token) {
  const decoded = jwt.decode(token);
  return decoded?.exp ? new Date(decoded.exp * 1000) : null;
}

