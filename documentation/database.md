# Database Design — WiFi Sentinel AI

## 1. Core Principles

- **Zero Raw Passwords**: Wi-Fi passphrases are never stored in any backend or client SQL column.
- **Reference-Only Vault Sync**: `authorized_networks.encrypted_credential_reference` stores only an opaque local vault UUID/alias.
- **Auditability**: Security-relevant events (logins, lockouts, device authorizations, scans, report exports) are logged in `security_events`.

## 2. Entity-Relationship Model

| Table | Columns | Notes |
|---|---|---|
| `users` | `id`, `username` (unique), `email`, `password_hash` (Argon2id), `role`, `is_active`, `created_at` | Master password hashed via Argon2id |
| `authorized_devices` | `id`, `user_id` (FK), `device_identifier`, `device_name`, `platform`, `is_authorized`, `last_seen_at`, `created_at` | Tracks approved Android/Windows clients |
| `user_sessions` | `id`, `user_id` (FK), `device_id` (FK), `token_jti`, `expires_at`, `last_activity_at`, `revoked` | Enforces configurable session & idle timeout |
| `login_attempts` | `id`, `username_hash`, `ip_address`, `success`, `attempted_at` | Rate limiting & brute-force lockout without exposing user existence |
| `network_scans` | `id`, `user_id` (FK), `ssid`, `bssid_masked`, `security_type`, `signal_strength`, `frequency_mhz`, `channel`, `risk_score`, `risk_level`, `scan_timestamp` | Stores non-secret scan telemetry |
| `authorized_networks` | `id`, `user_id` (FK), `ssid`, `security_type`, `encrypted_credential_reference`, `created_at` | Links network to local device vault reference only |
| `security_reports` | `id`, `user_id` (FK), `scan_id` (FK), `risk_level`, `security_score`, `recommendation`, `summary`, `created_at` | Metadata for generated PDF reports |
| `security_events` | `id`, `user_id` (FK nullable), `event_type`, `status`, `details`, `timestamp` | Non-secret audit trail |
