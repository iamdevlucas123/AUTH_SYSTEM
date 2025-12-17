import express from "express";
import cors from "cors";
import helmet from "helmet";
import morgan from "morgan";
import cookieParser from "cookie-parser";
import dotenv from "dotenv";

import authRoutes from "./routes/auth_routes.js";
import errorHandler from "./middlewares/error_middleware.js";
import { getEnvConfig } from "../config/env.js";

dotenv.config();

const config = getEnvConfig();
const app = express();

app.use(express.json());

if (config.cors.origins.length === 0 && !config.isProd) {
  app.use(cors({ origin: true, credentials: true }));
} else {
  const allowedOrigins = config.cors.origins;
  app.use(
    cors({
      origin: (origin, callback) => {
        if (!origin) return callback(null, true);
        if (allowedOrigins.includes(origin)) return callback(null, true);
        return callback(new Error("Not allowed by CORS"), false);
      },
      credentials: true,
      optionsSuccessStatus: 200,
    })
  );
}
app.use(helmet());
app.use(morgan("dev"));
app.use(cookieParser());

app.use("/api/auth", authRoutes);

app.use(errorHandler);

const PORT = config.port;

app.listen(PORT, () => {
  console.log(`API rodando em localhost:${PORT}`);
});

export default app;
