# Security Policy

## Reporting a Vulnerability

If you discover a security issue in CipherRelay—especially in cryptographic key handling (`app/src/main/java/com/example/crypto/`), steganography, delivery adapters, or `firestore.rules`—please report it privately to the repository maintainer rather than opening a public issue.

Include:
- A description of the affected component and potential impact.
- Steps to reproduce or a minimal proof of concept.
- Any relevant logs or configuration details (with real credentials redacted).

## Secret Hygiene

- Never commit `.env`, `app/google-services.json`, `*.jks`, `*.keystore`, or API tokens.
- Use `.env.example` as a template for local configuration.
