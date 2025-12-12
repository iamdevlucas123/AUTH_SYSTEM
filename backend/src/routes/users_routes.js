import { Router } from "express";
import bcrypt from "bcrypt";
import pool from "../../config/db.js";

const router = Router();

router.get("/", async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      "SELECT id, name, email FROM users ORDER BY id DESC"
    );
    res.json(rows)
  } catch (err) {
    next(err)
  }
})  

router.get("/:id", async (req, res, next) => {
  try {
    const userId = Number(req.params.id);
    if (!Number.isInteger(userId)) {
      return res.status(400).json({ message: "id inválido"})
    }

    const [rows] = await pool.query(
      "SELECT id, name, email FROM users WHERE id = ?", [userId]
    )

    if (rows.length === 0) {
      return res.status(404).json({ message: "user não encontrado"})
    }

    res.json(rows[0])
  } catch (err) {
    next(err);
  }
})

router.post("/", async (req, res, next) => {
  try {
    const { name, email, password } = req.body;
    if (!name || !email || !password) {
      return res
        .status(400)
        .json({ message: "Name, email and password are required" });
    }

    const [existing] = await pool.query(
      "SELECT id FROM users WHERE email = ? LIMIT 1",
      [email]
    );
    if (existing.length) {
      return res.status(409).json({ message: "Email already registered" });
    }

    const passwordHash = await bcrypt.hash(password, 10)

    const [result] = await pool.query(
      "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
      [name, email, passwordHash]
    )

    res.status(201).json({
      id: result.insertId, //Apos usar INSERT no mysql2 ele devolve o "result" e o metodo insertId é para mostra o id criado com o AUTO-INCREMENT do banco de dados
      name,
      email,
    });

    } catch (err) {
      next(err);
    }
  })

router.put("/:id", async (req, res, next) => {
  try {
    const userId = Number(req.params.id);
    const { name, email, password } = req.body;

    if (!Number.isInteger(userId)) {
      return res.status(400).json({ message: "Invalid user id" });
    }
    if (!name || !email) {
      return res
        .status(400)
        .json({ message: "Name and email are required" });
    }

    let passwordClause = "";
    const params = [name, email]

    if (password) {
      const passwordHash = await bcrypt.hash(password, 10);
      passwordClause = ", password_hash = ?";
      params.push(passwordHash);
    }

    params.push(userId)

    const [result] = await pool.query(
      `UPDATE users SET name = ?, email = ?{passwordClause} WHERE id = ?`,
      params
    )

    if (result.affectesRows === 0) {
      return res.status(404).json({ message: "ususario não encontrado"})
    }

    res.json({ id: userId, name, email })
  }catch (err) {
    next(err)
  }
})


router.delete("/:id", async (req, res, next) => {
  try {
    const userId = Number(req.params.id);
    if (!Number.isInteger(userId)) {
      return res.status(400).json({ message: "Id inválido"})
    }

    const [result] = await pool.query(
      "DELETE FROM users WHERE id = ?", [userId]
    )

    if (result.affectedRows === 0){
      return res.status(404).json({ message: "User not found" });
    }

    res.status(204).send()
  }catch (err) {
    next(err)
  }
})


export default router;
