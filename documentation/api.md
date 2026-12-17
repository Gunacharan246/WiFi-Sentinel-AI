# REST API Documentation — WiFi Sentinel AI

Base URL (local development): `http://127.0.0.1:8000` (configure TLS/HTTPS via `backend/deploy/nginx-https.conf` for network deployment).

All protected routes require `Authorization: Bearer <access_token>`.

## Health
- `GET /health` — Service health & version check.

## Authentication (`/api/v1/auth`)
- `POST /api/v1/auth/register` — Register user (enforces strong 12+ char password policy), authorizes initial device, returns one-time offline recovery code.
- `POST /api/v1/auth/login` — Authenticate with uniform error messages (prevents username enumeration), brute-force lockout, and configurable idle timeout.
- `POST /api/v1/auth/logout` — Revoke active session token (`jti`).
- `GET /api/v1/auth/session` — Validate active session, idle timeout, and device authorization.
- `POST /api/v1/auth/recover` — Verify one-time recovery code, rotate master password, revoke prior sessions, and issue new recovery code.
- `GET /api/v1/auth/devices` — List registered devices for the current user.
- `POST /api/v1/auth/devices/authorize` — Authorize or revoke a device (revoking also revokes active sessions).

## Profile & Audit (`/api/v1/profile`)
- `GET /api/v1/profile/me` — Return current user profile, authorized device count, and scan count.
- `GET /api/v1/profile/events` — Return non-secret `SecurityEvent` audit logs for the current user.

## Scans & Reference-Only Authorized Networks (`/api/v1`)
- `POST /api/v1/scans/` — Persist non-secret Wi-Fi scan telemetry and computed scores.
- `GET /api/v1/scans/` — Retrieve scan history for the current user.
- `POST /api/v1/authorized-networks/` — Store an opaque local vault reference (`encrypted_credential_reference` only; never raw passwords).
- `GET /api/v1/authorized-networks/` — List authorized network references.
- `DELETE /api/v1/authorized-networks/{entry_id}` — Delete an authorized network reference.

## Security Analysis & AI Engine (`/api/v1`)
- `POST /api/v1/analysis/evaluate` — Evaluate observable configuration (`observed_facts`, `inferred_risks`, `unknown_information`, score, recommendations).
- `POST /api/v1/analysis/compare` — Rank multiple network configurations side-by-side.
- `POST /api/v1/ai/assess` — Run AI/ML risk classification, confidence score, anomaly detection, explanation, and advisory disclaimer.

## PDF Reports (`/api/v1/reports`)
- `POST /api/v1/reports/generate` — Generate and persist sanitized security report metadata.
- `GET /api/v1/reports/` — List generated security reports for the current user.
- `GET /api/v1/reports/{report_id}/pdf` — Download valid `%PDF-1.4` security report (strictly zero credentials).
