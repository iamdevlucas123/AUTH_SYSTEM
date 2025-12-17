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
  const port = readOptionalInt("PORT", 3001);
  const publicBaseUrl = readOptional("PUBLIC_BASE_URL", `http://localhost:${port}`);

  const corsOriginsRaw = readOptional("CORS_ORIGINS", "");
  const corsOrigins = corsOriginsRaw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  if (isProd && corsOrigins.length === 0) {
    throw new Error("CORS_ORIGINS must be set in production");
  }

  const oauthStateSecret = process.env.OAUTH_STATE_SECRET;
  const googleClientId = process.env.GOOGLE_CLIENT_ID;
  const googleClientSecret = process.env.GOOGLE_CLIENT_SECRET;
  const facebookClientId = process.env.FACEBOOK_CLIENT_ID;
  const facebookClientSecret = process.env.FACEBOOK_CLIENT_SECRET;

  const anyOauthEnabled =
    (!!googleClientId && !!googleClientSecret) || (!!facebookClientId && !!facebookClientSecret);
  if (anyOauthEnabled && !oauthStateSecret) {
    throw new Error("OAUTH_STATE_SECRET must be set when OAuth is enabled");
  }

  return {
    nodeEnv,
    isProd,
    port,
    publicBaseUrl,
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
    oauth: {
      stateSecret: oauthStateSecret,
      google: {
        enabled: !!googleClientId && !!googleClientSecret,
        clientId: googleClientId,
        clientSecret: googleClientSecret,
        redirectUri: `${publicBaseUrl}/api/auth/oauth/google/callback`,
      },
      facebook: {
        enabled: !!facebookClientId && !!facebookClientSecret,
        clientId: facebookClientId,
        clientSecret: facebookClientSecret,
        redirectUri: `${publicBaseUrl}/api/auth/oauth/facebook/callback`,
      },
    },
  };
}

export function validateEnv() {
  getEnvConfig();
}
