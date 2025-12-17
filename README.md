# AUTH_SYSTEM — API de Autenticação (JWT + Refresh Token + OAuth)

API REST em Node.js/Express com autenticação via JWT (access token) + refresh token persistido no MySQL (com rotação e revogação). Inclui endpoints de login/cadastro, endpoint protegido de exemplo e fluxo OAuth (Google/Facebook).

## Stack
- Node.js (ESM) + Express
- MySQL 8 (via Docker)
- JWT (`jsonwebtoken`)
- Senhas com `bcrypt`
- Cookies (`cookie-parser`) + CORS + Helmet + Rate limit

## Requisitos
- Node.js 18+ (o projeto usa `fetch` nativo)
- Docker + Docker Compose (para o MySQL)

## Como rodar (dev)
1) Suba o MySQL:
- `docker compose up -d`

2) Configure variáveis de ambiente:
- Copie `./.env.example` para `./.env` e ajuste conforme necessário.

3) Crie as tabelas (migrations):
- Primeira vez (volume vazio): o MySQL executa automaticamente os `.sql` montados em `/docker-entrypoint-initdb.d`.
- Se o volume `mysql_data` já existe, rode a migration manualmente (PowerShell):
  - `Get-Content -Raw backend\migrations\001_create_users_and_refresh_tokens.sql | docker exec -i mysql sh -lc "mysql -u<DB_USER> -p'<DB_PASSWORD>' <DB_NAME>"`
  - Verifique: `docker exec mysql sh -lc "mysql -u<DB_USER> -p'<DB_PASSWORD>' <DB_NAME> -e 'SHOW TABLES;'"`

4) Rode a API:
- `npm start`
- A API sobe em `http://localhost:3001` (por padrão).

## Variáveis de ambiente
O backend lê as variáveis via `dotenv` (arquivo `./.env`) e valida em `backend/config/env.js`.

### API
- `PORT` (padrão: `3001`)
- `NODE_ENV` (`development` | `production`)
- `CORS_ORIGINS` (em produção é obrigatório; lista separada por vírgula)
- `PUBLIC_BASE_URL` (padrão: `http://localhost:${PORT}`) — usado para montar redirect URIs do OAuth

### MySQL (usadas pela API)
- `DB_HOST`
- `DB_PORT` (padrão: `3306`)
- `DB_USER`
- `DB_PASSWORD`
- `DB_NAME`

### JWT
- `JWT_ACCESS_SECRET`
- `JWT_REFRESH_SECRET`
- `JWT_ACCESS_EXPIRES_IN` (padrão: `15m`)
- `JWT_REFRESH_EXPIRES_IN` (padrão: `7d`)

### OAuth (opcional)
Para habilitar OAuth, configure **um** provedor (Google e/ou Facebook) e também:
- `OAUTH_STATE_SECRET` (obrigatório quando OAuth está habilitado)

Google:
- `GOOGLE_CLIENT_ID`
- `GOOGLE_CLIENT_SECRET`

Facebook:
- `FACEBOOK_CLIENT_ID`
- `FACEBOOK_CLIENT_SECRET`

## Banco de dados e migrations
- Migrations SQL ficam em `backend/migrations`.
- O `docker-compose.yml` monta `./backend/migrations` em `/docker-entrypoint-initdb.d` (somente na inicialização do volume).
- Tabelas principais:
  - `users`
  - `refresh_tokens` (hash do refresh token + rotação/revogação)
  - `oauth_accounts` (vincula contas OAuth ao usuário)

Para “resetar” o banco (apaga dados):
- `docker compose down -v`
- `docker compose up -d`

## Autenticação (como usar)
O login/cadastro retornam:
- `accessToken` no JSON (use no header `Authorization: Bearer <token>`)
- `refreshToken` em cookie HttpOnly (`Set-Cookie`)

O endpoint `/api/auth/refresh` usa o cookie `refreshToken` para emitir um novo `accessToken` (e rotaciona o refresh token no banco).
Em aplicações web, envie cookies com `credentials: "include"` (e configure `CORS_ORIGINS`).

### Rate limit
Endpoints de auth têm rate limit: **10 requisições / 15 minutos por IP** (`backend/src/middlewares/rate_limit_middleware.js`).

## Endpoints
Base: `http://localhost:3001`

### Health
- `GET /api/auth/health`

### Auth
- `POST /api/auth/register`
  - body: `{ "name": "Fulano", "email": "fulano@email.com", "password": "minhaSenha" }`
  - resposta: `{ user, accessToken }` + cookie `refreshToken`
- `POST /api/auth/login`
  - body: `{ "email": "...", "password": "..." }`
  - resposta: `{ user, accessToken }` + cookie `refreshToken`
- `POST /api/auth/refresh`
  - requer cookie `refreshToken`
  - resposta: `{ accessToken }` + cookie `refreshToken` atualizado
- `POST /api/auth/logout`
  - requer cookie `refreshToken`
  - resposta: `204 No Content` (revoga refresh tokens da sessão)
- `GET /api/auth/me`
  - header: `Authorization: Bearer <accessToken>`
  - resposta: `{ user }`

### OAuth
Fluxos iniciados por redirect (úteis para front-end web):
- Google:
  - `GET /api/auth/oauth/google/start`
  - `GET /api/auth/oauth/google/callback`
- Facebook:
  - `GET /api/auth/oauth/facebook/start`
  - `GET /api/auth/oauth/facebook/callback`

Observações:
- O projeto usa cookie de estado (`oauth_state_*`) com HMAC para proteger o fluxo.
- Os redirect URIs são derivados de `PUBLIC_BASE_URL` (ex.: `http://localhost:3001/api/auth/oauth/google/callback`).

## Exemplos (cURL)
Cadastro:
- `curl -i -X POST http://localhost:3001/api/auth/register -H "Content-Type: application/json" -d "{\"name\":\"Fulano\",\"email\":\"fulano@example.com\",\"password\":\"Password123\"}"`

Login:
- `curl -i -X POST http://localhost:3001/api/auth/login -H "Content-Type: application/json" -d "{\"email\":\"fulano@example.com\",\"password\":\"Password123\"}"`

Me (substitua `<ACCESS_TOKEN>`):
- `curl -i http://localhost:3001/api/auth/me -H "Authorization: Bearer <ACCESS_TOKEN>"`

## Testes
- `npm test`

## Troubleshooting
- “Não criou as tabelas”: o MySQL só roda `/docker-entrypoint-initdb.d` com volume vazio. Use `docker compose down -v` (reset) ou execute a migration manualmente.
- “CORS bloqueando”: em produção configure `CORS_ORIGINS` (lista separada por vírgula).
