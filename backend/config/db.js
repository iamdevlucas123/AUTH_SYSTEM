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

export default pool;

