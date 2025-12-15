import jwt from "jsonwebtoken";

const getAccessSecret = () => {
  if (!process.env.JWT_ACCESS_SECRET) {
    throw new Error("JWT_ACCESS_SECRET não está definido");
  }

  return process.env.JWT_ACCESS_SECRET;
}

const getRefreshSecret = () => {
  if (!process.env.JWT_REFRESH_SECRET) {
    throw new Error("JWT_REFRESH_SECRET is not set")
  }

  return process.env.JWT_REFRESH_SECRET;
}

export const generateAccessToken = (payload, options = {}) => 
  jwt.sign(payload, getAccessSecret(), {expiresIn: process.env.JWT_ACCESS_EXPIRES_IN || "15m", ...options,})

/* jwt.sign(payload, secretOrPrivateKey, options) 
  retorna uma string aleatória divida por pontos:
    Header → informações sobre o token
    Payload → os dados que você colocou
    Signature -> assinatura gerada com o segredo

    ex:eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpZCI6MSwiaWF0IjoxNzAxMjMzMjQ1LCJleHAiOjE3MDEyMzQxNDV9.FsAs1XkG4P9kT1u...

*/

export const generateRefreshToken = (payload, options = {}) =>
  jwt.sign(payload, getRefreshSecret(), { expiresIn: process.env.JWT_REFRESH_EXPIRES_IN || "7d",
    ...options,
  });


export const verifyAccessToken = (token) => jwt.verify(token, getAccessSecret());
export const verifyRefreshToken = (token) =>jwt.verify(token, getRefreshSecret());

/*
  jwt.verify(token, secretOrPublicKey, options?)
  retorna: payload do jwt.sign + informações de tempo
*/

export const getExpirationDate = (token) => {
  const decoded = jwt.decode(token);
  return decoded?.exp ? new Date(decoded.exp * 1000) : null;
};

/*
  jwt.decode():
    - Ver a expiração
    - Mostrar ao usuário quando o token expira
    - Calcular se deve renovar um Access Token via Refresh Token
  Retorna: se existir multiplica por 1000 porque está em milissegundos e transforma em uma data
*/