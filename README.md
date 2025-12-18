# AUTH_SYSTEM - Auth API (JWT + Refresh Token + MySQL)

API REST em Node.js/Express para autenticacao com:
- Access Token (JWT) via `Authorization: Bearer ...`
- Refresh Token em cookie HttpOnly, com hash persistido no MySQL (revogacao + rotacao)

## Stack
- Node.js (ESM) + Express
- MySQL 8 (Docker)
- JWT (`jsonwebtoken`)
- Senhas com `bcrypt`
- CORS + Helmet + Cookie parser + Rate limit

## Requisitos
- Node.js 18+
- Docker + Docker Compose

## Como rodar (dev)
1) Instale dependencias:
- `npm install`

2) Configure variaveis:
- Copie `./.env.example` para `./.env` e ajuste.

3) Suba o MySQL:
- `docker compose up -d`

4) Rode a API:
- `npm start`

## Migrations e MySQL do zero
As migrations ficam em `backend/migrations`.

O `docker-compose.yml` monta `./backend/migrations` em `/docker-entrypoint-initdb.d` e o MySQL executa **apenas na primeira inicializacao do volume**.

Se voce ja tinha o volume `mysql_data` criado:
- reset (apaga dados): `docker compose down -v` e depois `docker compose up -d`
- ou rode o SQL manualmente (PowerShell):
  - `Get-Content -Raw backend\migrations\001_init.sql | docker exec -i mysql sh -lc "mysql -u<DB_USER> -p'<DB_PASSWORD>' <DB_NAME>"`

## Decisoes de seguranca
- Cookie HttpOnly para refresh token (mitiga XSS); `secure` apenas em producao e `sameSite=lax`.
- Rotacao de refresh token no `/refresh` com novo `jti` a cada uso.
- Refresh tokens sao armazenados com hash no MySQL e revogados no logout ou quando rotacionados.
- Rate limit nas rotas de autenticacao (10 req/15 min) via `express-rate-limit`.
- CORS com allowlist via `CORS_ORIGINS` em producao e `credentials: true`.

## Variaveis de ambiente
Arquivo: `backend/config/env.js`.

- `PORT` (padrao `3001`)
- `NODE_ENV` (`development` | `production`)
- `CORS_ORIGINS` (em producao e obrigatorio; lista separada por virgula)

Banco:
- `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME`

JWT:
- `JWT_ACCESS_SECRET`, `JWT_REFRESH_SECRET`
- `JWT_ACCESS_EXPIRES_IN` (padrao `15m`)
- `JWT_REFRESH_EXPIRES_IN` (padrao `7d`)

Docker MySQL (init):
- `MYSQL_ROOT_PASSWORD`

## Endpoints
Base: `http://localhost:3001`

- `GET /api/auth/health`
- `POST /api/auth/register`
  - body: `{ "name": "...", "email": "...", "password": "..." }`
  - response: `{ user, accessToken }` + cookie `refreshToken`
- `POST /api/auth/login`
  - body: `{ "email": "...", "password": "..." }`
  - response: `{ user, accessToken }` + cookie `refreshToken`
- `POST /api/auth/refresh`
  - usa cookie `refreshToken`
  - response: `{ accessToken }` + novo cookie `refreshToken` (rotacionado)
- `POST /api/auth/logout`
  - usa cookie `refreshToken`
  - response: `204`
- `GET /api/auth/me`
  - header: `Authorization: Bearer <accessToken>`
  - response: `{ user }`

## Exemplos (cURL)
Cadastro:
- `curl -i -X POST http://localhost:3001/api/auth/register -H "Content-Type: application/json" -d "{\"name\":\"Fulano\",\"email\":\"fulano@example.com\",\"password\":\"Password123\"}"`

Login:
- `curl -i -X POST http://localhost:3001/api/auth/login -H "Content-Type: application/json" -d "{\"email\":\"fulano@example.com\",\"password\":\"Password123\"}"`

Me:
- `curl -i http://localhost:3001/api/auth/me -H "Authorization: Bearer <ACCESS_TOKEN>"`

## Testes
- `npm test`
