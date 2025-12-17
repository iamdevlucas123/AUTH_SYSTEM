import { Router } from "express";
import { registerFacebookOAuthRoutes } from "./oauth/facebook_routes.js";
import { registerGoogleOAuthRoutes } from "./oauth/google_routes.js";

export default function createOauthRouter(refreshCookieOptions) {
  const router = Router();
  registerGoogleOAuthRoutes(router, refreshCookieOptions);
  registerFacebookOAuthRoutes(router, refreshCookieOptions);

  return router;
}
