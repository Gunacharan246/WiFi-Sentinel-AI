# Security & Threat Model — WiFi Sentinel AI

## 1. Cryptographic Standards

- **Master Password Hashing**: `Argon2id` (memory-hard KDF) via `argon2-cffi` / `pwdlib`.
- **Credential Vault Encryption**: `AES-256-GCM` with unique 96-bit random nonces per entry and authenticated associated data (AAD = SSID + record ID).
- **Key Protection**:
  - **Android**: Hardware-backed `AndroidKeyStore` (`PURPOSE_ENCRYPT | PURPOSE_DECRYPT`, biometric auth gating where available).
  - **Windows**: Master vault key wrapped using Windows DPAPI (`CryptProtectData` scoped to current user).
- **Session Tokens**: Short-lived signed JWTs (`HS256` / `EdDSA` configurable) with server-side `jti` revocation and idle timeout tracking.

## 2. STRIDE Threat Mitigations

1. **Spoofing**: Uniform auth error responses prevent username enumeration; rate limiting + exponential lockout deter credential stuffing; device authorization binds sessions to approved clients.
2. **Tampering**: Pydantic strict validation rejects out-of-range RSSI/channel/protocol inputs; SQLAlchemy parameterized queries prevent SQLi; AES-256-GCM tags detect vault tampering.
3. **Repudiation**: All auth events, device approvals, scans, and report exports emit `SecurityEvents` rows.
4. **Information Disclosure**: Passwords never appear in logs, analytics, API payloads, DB tables, or PDF reports; clipboard copies auto-clear on vault timeout.
5. **Denial of Service**: Per-IP/account rate limits and Android scan-throttle compliance prevent resource exhaustion.
6. **Elevation of Privilege**: Re-authentication required before revealing any vault secret; explicit user confirmation required before connecting to any Wi-Fi network.
