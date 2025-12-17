import dotenv from "dotenv";

dotenv.config();

function readRequired(name) {
  const value = process.env[name];
  if (!value) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return value;
}

function readOptional(name, fallback) {
  const value = process.env[name];
  return value === undefined || value === "" ? fallback : value;
}

function readOptionalInt(name, fallback) {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return fallback;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed)) {
    throw new Error(`Invalid integer env var: ${name}`);
  }
  return parsed;
}

export function getEnvConfig() {
  const nodeEnv = readOptional("NODE_ENV", "development");
  const isProd = nodeEnv === "production";

  const dbPort = readOptionalInt("DB_PORT", 3306);

  const corsOriginsRaw = readOptional("CORS_ORIGINS", "");
  const corsOrigins = corsOriginsRaw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  if (isProd && corsOrigins.length === 0) {
    throw new Error("CORS_ORIGINS must be set in production");
  }

  return {
    nodeEnv,
    isProd,
    port: readOptionalInt("PORT", 3001),
    cors: {
      origins: corsOrigins,
    },
    db: {
      host: readRequired("DB_HOST"),
      port: dbPort,
      user: readRequired("DB_USER"),
      password: readRequired("DB_PASSWORD"),
      name: readRequired("DB_NAME"),
    },
    jwt: {
      accessSecret: readRequired("JWT_ACCESS_SECRET"),
      refreshSecret: readRequired("JWT_REFRESH_SECRET"),
      accessExpiresIn: readOptional("JWT_ACCESS_EXPIRES_IN", "15m"),
      refreshExpiresIn: readOptional("JWT_REFRESH_EXPIRES_IN", "7d"),
    },
  };
}

export function validateEnv() {
  getEnvConfig();
}

