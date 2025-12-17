import crypto from "crypto";

export function signOAuthState(state, secret) {
  return crypto.createHmac("sha256", secret).update(state).digest("hex");
}

export function setOAuthStateCookie(res, { provider, state, secret, isProd }) {
  const signature = signOAuthState(state, secret);
  res.cookie(`oauth_state_${provider}`, `${state}.${signature}`, {
    httpOnly: true,
    secure: isProd,
    sameSite: "lax",
    path: `/api/auth/oauth/${provider}`,
    maxAge: 10 * 60 * 1000,
  });
}

export function readOAuthStateCookie(req, provider) {
  const raw = req.cookies?.[`oauth_state_${provider}`];
  if (!raw || typeof raw !== "string") return null;
  const [state, signature] = raw.split(".");
  if (!state || !signature) return null;
  return { state, signature };
}

