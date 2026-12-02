# Contributing to CipherRelay

Thank you for your interest in contributing to CipherRelay.

## Development Workflow

1. Ensure you have JDK 11+ and Android SDK (`compileSdk` 36, `minSdk` 24) installed.
2. Copy `.env.example` to `.env` if you need local Secrets Gradle Plugin properties.
3. Run unit tests before opening a pull request:
   ```bash
   ./gradlew testDebugUnitTest
   ```
4. Keep changes focused and ensure no secrets, keystores, or `app/google-services.json` files are staged.
