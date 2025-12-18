import bcrypt from "bcrypt";

const DEFAULT_ROUNDS = 10;

export async function hashPassword(password, saltRounds = DEFAULT_ROUNDS) {
  if (!password) throw new Error("Password is required");
  return bcrypt.hash(password, saltRounds);
}

export async function comparePassword(password, passwordHash) {
  if (!password || !passwordHash) throw new Error("Password and hash are required");
  return bcrypt.compare(password, passwordHash);
}

