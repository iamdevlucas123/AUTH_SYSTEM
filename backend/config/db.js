import mysql from "mysql2/promise"
import dotenv from "dotenv"

dotenv.config();

const pool = mysql.createPool({
    host:process.env.DB_HOST,
    port:process.env.DB_PORT,
    user:process.env.DB_USER,
    password:process.env.DB_PASSWORD,
    name:process.env.DB_NAME,
    waitForConnection: true, //Filas de requisição
    connectionLimit: 10,     //Máximo de 10 requisições simultâneas
    queueLimit: 0            // Sem limite de fila
})

async function testConnection() {
    try {
        const connection = await pool.getConnection();
        console.log("MySQL conectado com sucesso");
        connection.release() //Volta para a fila do pool
    } catch (err){
        console.error("Erro ao conectar ao MySQL:, ", err.message)
    }
}


testConnection()

export default pool;