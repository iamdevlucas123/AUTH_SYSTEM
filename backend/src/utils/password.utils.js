import bcrypt from "bcrypt";

const DEFAULT_ROUNDS = 10;

export const hashPassword = async (password, saltRounds = DEFAULT_ROUNDS) => {
  if (!password) throw new Error("Password is required");
  return bcrypt.hash(password, saltRounds);
};

export const comparePassword = (password, hash) => {
  if (!password || !hash) throw new Error("Password and hash are required");
  return bcrypt.compare(password, hash);
};

export const getSaltRounds = () => DEFAULT_ROUNDS;
