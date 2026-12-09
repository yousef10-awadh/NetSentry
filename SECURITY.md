# NetSentry Security Policy & Review (`v1.0.0`)

## Security Architecture Controls

| Domain | Implemented Control |
|---|---|
| **Password Storage** | `pwdlib` with Argon2id + dummy hash timing mitigation on unknown emails. |
| **Session & Token Security** | Short-lived HS256 Access JWT (15m) + 14d Refresh Token in `HttpOnly`, `SameSite=Lax` cookie; only SHA-256 hash stored in PostgreSQL. |
| **Replay Detection (RFC 9700)** | Refresh token rotation revokes old tokens and links `replaced_by_id`. Presenting any rotated token revokes the entire session `family_id` and records `auth.refresh_reuse_detected`. |
| **Authorization (RBAC)** | Live DB-backed permission enforcement (`require_permissions`) across all API routes; 4 roles (`admin`, `operator`, `analyst`, `viewer`). Deactivating a user revokes all active sessions immediately. |
| **Brute-Force Protection** | Redis-backed per-email and per-IP login rate limiting returning `429 Too Many Requests` with `Retry-After`. |
| **Audit Trail** | Append-only `audit_logs` table with read-only API (`/api/v1/audit`). No update or delete endpoints exposed. |
| **Discovery Scope Safety** | Strict CIDR validation rejecting public, multicast, and reserved networks by default, plus bounded concurrency, host count, port count, and timeouts. Optional `NmapAdapter` uses `create_subprocess_exec` (no `shell=True`). |
| **Frontend Token Hygiene** | React dashboard keeps Access JWT strictly in memory (never `localStorage`) and coordinates single-flight silent refresh. |

## Production Deployment Checklist
1. Generate unique `JWT_SECRET_KEY` (>= 32 bytes) and `DB_PASSWORD`; never commit `.env`.
2. Deploy behind TLS/HTTPS with `APP_ENV=production` and `REFRESH_COOKIE_SECURE=true`.
3. Restrict `CORS_ALLOWED_ORIGINS` to the exact dashboard origin.
4. Rotate credentials immediately if exposed in logs or version control.
5. Schedule automated PostgreSQL backups (`pg_dump`) and monitor `/api/v1/ready`.

## Reporting a Vulnerability
Report security issues privately to the project maintainers before public disclosure.
