import express from "express";
import cors from "cors";
import helmet from "helmet";
import morgan from "morgan";
import dotenv from "dotenv";

import pool from "../config/db.js";
import authRoutes from "./routes/auth_routes.js";
import usersRoutes from "./routes/users_routes.js";
import errorHandler from "./middlewares/error_middleware.js";

dotenv.config();

const app = express();

app.use(express.json());
app.use(cors()); // permissão de qualquer domínio pode acessar a API pública 
app.use(helmet()); //conjunto de middlewares de segurança para Express que ajusta cabeçalhos HTTP
app.use(morgan("dev")); //mostram logs no terminal

app.use("/api/auth", authRoutes);
app.use("/api/users", usersRoutes);

app.use(errorHandler); //Tratamento de erros global passado pelo next()

const PORT = process.env.PORT;

app.listen(PORT, () => {
    console.log(`API rodando em localhost:{PORT}`);
});

export default app;
