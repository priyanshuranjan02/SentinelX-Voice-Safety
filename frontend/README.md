# SentinelX Control Center

## Prerequisites

- Node.js 20 or newer and npm.
- The FastAPI service is optional while the app is in demo mode.

## Install and run

```bash
cd frontend
npm ci
cp .env.example .env.local
npm run dev
```

Vite prints the local URL (normally `http://localhost:5173`). Create a production bundle with `npm run build`; use `npm run preview` to serve it locally. `npm run typecheck` runs the TypeScript project check.

## Tests

No automated frontend test suite is configured yet, so there is no `npm test` command. Use `npm run typecheck` and `npm run build` for the available automated checks, then review navigation, filters, theme switching and drawers in a browser.

## Environment

- `VITE_DEMO_MODE=true` (default): use only the clearly marked illustrative demo dataset. No demo record is presented as actual SentinelX history.
- `VITE_DEMO_MODE=false`: disables illustrative operational data. Set `VITE_API_BASE_URL` to the FastAPI origin. The frontend calls `GET /health/live`, `GET /health/ready`, and the operator session/login/logout routes. It does not submit events or facts.

API-mode health requests time out after five seconds. Liveness is healthy only for an `alive` response. Readiness maps the backend's `ready` or `not_ready` result, and PostgreSQL/Redis states are displayed only when returned together in the readiness payload. Other services remain “Not exposed”; request failures show their endpoint and error.

The backend currently has no conversation, findings, risk, or audit read API. Those pages remain unavailable outside demo mode. `/health/ready` checks PostgreSQL and Redis and reports dependency status; the UI displays the response and never infers health from successful frontend loading. Operator login uses the backend WorkOS AuthKit session flow only when `OPERATOR_AUTH_ENABLED=true` and server-side provider configuration has been validated. It is disabled by default and has not been verified against a live WorkOS tenant; protected actions fail closed when no session is available.

No backend credentials or secrets belong in Vite environment variables: `VITE_*` values are shipped to the browser.
