import express from "express";
import cors from "cors";
import helmet from "helmet";
import morgan from "morgan";
import cookieParser from "cookie-parser";
import dotenv from "dotenv";

import authRoutes from "./routes/auth_routes.js";
import errorHandler from "./middlewares/error_middleware.js";

dotenv.config();

const app = express();

const corsOptions = {
  origin: true, // refletir a origem da requisição (inclui file:// como null)
  credentials: true,
};

app.use(express.json());
app.use(cors(corsOptions));
app.use(helmet());
app.use(morgan("dev"));
app.use(cookieParser());

app.use("/api/auth", authRoutes);

app.use(errorHandler);

const PORT = process.env.PORT || 3001;

app.listen(PORT, () => {
  console.log(`API rodando em localhost:${PORT}`);
});

export default app;
