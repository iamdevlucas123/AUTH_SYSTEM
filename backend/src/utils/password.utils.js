import bcrypt from "bcrypt";

const DEFAULT_ROUNDS = 10

export const hashPassword = async (password, saltRounds = DEFAULT_ROUNDS) => {
  if (!password) throw new Error("É necessário a senha"); //Evita gerar hash de: string vazia, null, undefined
  return bcrypt.hash(password, saltRounds); //Esse é o hash que vai no banco de dados
}

export const comparePassword = (password, hash) => {
  if (!password || !hash) throw new Error("Senha e Hash são necessárias");
  return bcrypt.compare(password, hash);
}

export const getSaltRounds = () => DEFAULT_ROUNDS;

