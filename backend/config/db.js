import mysql from "mysql2/promise";
import { getEnvConfig } from "./env.js";

const { db } = getEnvConfig();

const pool = mysql.createPool({
  host: db.host,
  port: db.port,
  user: db.user,
  password: db.password,
  database: db.name,
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0,
});

export async function testConnection() {
  try {
    const connection = await pool.getConnection();
    console.log("MySQL conectado com sucesso");
    connection.release();
  } catch (err) {
    console.error("Erro ao conectar ao MySQL:", err.message);
  }
}

testConnection();

export default pool;
