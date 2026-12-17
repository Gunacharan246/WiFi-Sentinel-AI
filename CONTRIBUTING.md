# Contributing to WiFi Sentinel AI

Thank you for contributing to **WiFi Sentinel AI**, an educational and ethical Wi-Fi cybersecurity platform.

## Ethical & Security Boundaries (Mandatory)

Pull requests will be rejected if they introduce:
- Wi-Fi password cracking, dictionary/brute-force attacks, WPS/PMKID exploitation, handshake interception, or deauthentication tooling.
- Unauthorized credential extraction from OS stores or unknown network auto-connection.
- Plaintext password storage, logging of credentials, or transmission of Wi-Fi passwords to backend/AI APIs.
- Real user network captures or credentials inside datasets or tests.

## Development Workflow

1. Create a feature branch from `main` (e.g., `feat/phase-2-ui-foundation`).
2. Keep Android, Windows, Backend, and AI Engine changes modular.
3. Run all relevant unit/integration tests before committing.
4. Run the secret scanner before committing or pushing:
   ```powershell
   python scripts/secret_scan.py
   ```
5. Review `git status` and `git diff` carefully; never commit `.env`, `.db`, `.key`, `.pem`, `.keystore`, or personal artifacts.
6. Never force-push to shared branches.
