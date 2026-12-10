# LINK SHIELD PRO 2.1

Cloudflare Worker + KV com Cloaker avançado, Turnstile e painel em `/config`.

## Proteção
- **Sem proteção**: redireciona todos ao destino.
- **Cloaker + AntiClone**: bloqueia bots óbvios (UA + headers).
- **Cloaker V2**: análise avançada (UA, headers ausentes, Cloudflare bot score).

## Robôs / suspeitos
- **Página segura**: página neutra.
- **Redirecionar**: envia para URL configurada.

Humanos passam por Turnstile (cookie 30 min). Destino único para autorizados.

## Instalação
1. Node 20+, conta Cloudflare, widget Turnstile.
2. `npm install` → `npx wrangler login`
3. `npx wrangler kv namespace create DATA` → ID no `wrangler.toml`
4. Configure `TURNSTILE_SITE_KEY` em `wrangler.toml`
5. Secrets: `ADMIN_PIN`, `TURNSTILE_SECRET`, `COOKIE_SECRET`
6. `npm run deploy` → acesse `/config`

## Rotas
- `GET /` — cloaker + desafio
- `POST /verify` — valida Turnstile
- `GET /config` — painel
- `GET|PUT /api/config` — config
- `GET /api/visits` — visitas (PIN)
