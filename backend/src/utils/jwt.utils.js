import jwt from "jsonwebtoken";

const getAccessSecret = () => {
  if (!process.env.JWT_ACCESS_SECRET) {
    throw new Error("JWT_ACCESS_SECRET não está definido");
  }

  return process.env.JWT_ACCESS_SECRET;
}

const getRefreshSecret = () => {
  if (!process.env.JWT_REFRESH_SECRET) {
    throw new Error("JWT_REFRESH_SECRET is not set")
  }

  return process.env.JWT_REFRESH_SECRET;
}

export const generateAccessToken = (payload, options = {}) =




/*

export const generateAccessToken = (payload, options = {}) =>
  jwt.sign(payload, getAccessSecret(), {
    expiresIn: process.env.JWT_ACCESS_EXPIRES_IN || "15m",
    ...options,
  });

export const generateRefreshToken = (payload, options = {}) =>
  jwt.sign(payload, getRefreshSecret(), {
    expiresIn: process.env.JWT_REFRESH_EXPIRES_IN || "7d",
    ...options,
  });

export const verifyAccessToken = (token) => jwt.verify(token, getAccessSecret());

export const verifyRefreshToken = (token) =>
  jwt.verify(token, getRefreshSecret());

export const getExpirationDate = (token) => {
  const decoded = jwt.decode(token);
  return decoded?.exp ? new Date(decoded.exp * 1000) : null;
};
*/