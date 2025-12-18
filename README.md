# AUTH_SYSTEM — Auth API (JWT + Refresh Token + MySQL)

API REST em Node.js/Express para autenticação com:
- Access Token (JWT) via `Authorization: Bearer ...`
- Refresh Token em cookie HttpOnly, com hash persistido no MySQL (revogação + rotação)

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
1) Instale dependências:
- `npm install`

2) Configure variáveis:
- Copie `./.env.example` para `./.env` e ajuste.

3) Suba o MySQL:
- `docker compose up -d`

4) Rode a API:
- `npm start`

## Migrations
As migrations ficam em `backend/migrations`.

O `docker-compose.yml` monta `./backend/migrations` em `/docker-entrypoint-initdb.d` e o MySQL executa **apenas na primeira inicialização do volume**.

Se você já tinha o volume `mysql_data` criado:
- reset (apaga dados): `docker compose down -v` e depois `docker compose up -d`
- ou rode o SQL manualmente (PowerShell):
  - `Get-Content -Raw backend\migrations\001_init.sql | docker exec -i mysql sh -lc "mysql -u<DB_USER> -p'<DB_PASSWORD>' <DB_NAME>"`

## Variáveis de ambiente
Arquivo: `backend/config/env.js`.

- `PORT` (padrão `3001`)
- `NODE_ENV` (`development` | `production`)
- `CORS_ORIGINS` (em produção é obrigatório; lista separada por vírgula)

Banco:
- `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME`

JWT:
- `JWT_ACCESS_SECRET`, `JWT_REFRESH_SECRET`
- `JWT_ACCESS_EXPIRES_IN` (padrão `15m`)
- `JWT_REFRESH_EXPIRES_IN` (padrão `7d`)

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

