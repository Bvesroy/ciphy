package com.example.crypto

/**
 * Defines Security Profiles Levels 1-10.
 * Every profile shares strong baseline authenticated encryption (256-bit DEK +
 * XChaCha20-Poly1305 chunked secretstream + X25519 recipient envelopes + Ed25519 signatures).
 * Higher levels layer progressively stricter operational, verification, retention, and
 * hardware-backed policies without weakening lower levels or claiming impossible guarantees.
 */
data class SecurityProfileSpec(
    val level: Int,
    val title: String,
    val shortLabel: String,
    val summary: String,
    val guarantees: List<String>,
    val limitations: String,
    val stripExif: Boolean,
    val defaultExpiryHours: Int,
    val singleUseDefault: Boolean,
    val requireVerifiedKeys: Boolean,
    val requirePasscode: Boolean,
    val requireBiometric: Boolean,
    val ephemeralLocalCleanup: Boolean,
    val requireDualFactor: Boolean,
    val forbidInsecureFallback: Boolean,
    val requireContextPolicy: Boolean
)

object SecurityProfileCatalog {
    val profiles: List<SecurityProfileSpec> = listOf(
        SecurityProfileSpec(
            level = 1,
            title = "Standard Secure",
            shortLabel = "L1 · Standard",
            summary = "256-bit random DEK, XChaCha20-Poly1305 secretstream, recipient-specific X25519 sealed envelopes, Ed25519 sender signature, and TLS 1.3 transport.",
            guarantees = listOf(
                "Fresh 256-bit CSPRNG DEK per capture",
                "Chunked XChaCha20-Poly1305 authenticated encryption",
                "Recipient-specific X25519 key envelopes",
                "Ed25519 signed canonical manifest"
            ),
            limitations = "Preserves original filenames and EXIF metadata; no automatic expiry. Offline file encryption does not offer interactive Double Ratchet forward secrecy.",
            stripExif = false,
            defaultExpiryHours = 0,
            singleUseDefault = false,
            requireVerifiedKeys = false,
            requirePasscode = false,
            requireBiometric = false,
            ephemeralLocalCleanup = false,
            requireDualFactor = false,
            forbidInsecureFallback = false,
            requireContextPolicy = false
        ),
        SecurityProfileSpec(
            level = 2,
            title = "Metadata Privacy",
            shortLabel = "L2 · Metadata",
            summary = "Level 1 plus opaque random object IDs, automatic EXIF metadata stripping, no plaintext remote filenames, and zero unencrypted previews.",
            guarantees = listOf(
                "Opaque CSPRNG object identifiers",
                "Automatic EXIF GPS/camera metadata stripping",
                "No plaintext filenames sent to cloud storage",
                "No unencrypted remote thumbnails"
            ),
            limitations = "Messaging providers still observe transport metadata (timestamps, packet sizes, sender/recipient accounts).",
            stripExif = true,
            defaultExpiryHours = 0,
            singleUseDefault = false,
            requireVerifiedKeys = false,
            requirePasscode = false,
            requireBiometric = false,
            ephemeralLocalCleanup = false,
            requireDualFactor = false,
            forbidInsecureFallback = false,
            requireContextPolicy = false
        ),
        SecurityProfileSpec(
            level = 3,
            title = "Expiring Delivery",
            shortLabel = "L3 · Expiring",
            summary = "Level 2 plus time-limited access windows (default 24h), optional single-use access tokens, and automatic removal of expired ciphertext.",
            guarantees = listOf(
                "Signed expiry timestamp enforced before decryption",
                "Optional single-use recipient consumption counter",
                "Automatic cleanup of expired encrypted objects"
            ),
            limitations = "Deleting expired ciphertext cannot erase copies a recipient already decrypted or photographed.",
            stripExif = true,
            defaultExpiryHours = 24,
            singleUseDefault = true,
            requireVerifiedKeys = false,
            requirePasscode = false,
            requireBiometric = false,
            ephemeralLocalCleanup = false,
            requireDualFactor = false,
            forbidInsecureFallback = false,
            requireContextPolicy = false
        ),
        SecurityProfileSpec(
            level = 4,
            title = "Verified Identities",
            shortLabel = "L4 · Verified",
            summary = "Level 3 plus mandatory verified recipient key fingerprints, key-change detection warnings, and revoked-device rejection.",
            guarantees = listOf(
                "Blocks delivery to unverified or key-changed recipients",
                "Verifies sender Ed25519 key against pinned identity",
                "Rejects revoked devices automatically"
            ),
            limitations = "Trust depends on out-of-band fingerprint verification between sender and recipient.",
            stripExif = true,
            defaultExpiryHours = 24,
            singleUseDefault = true,
            requireVerifiedKeys = true,
            requirePasscode = false,
            requireBiometric = false,
            ephemeralLocalCleanup = false,
            requireDualFactor = false,
            forbidInsecureFallback = false,
            requireContextPolicy = false
        ),
        SecurityProfileSpec(
            level = 5,
            title = "Protected Passcode",
            shortLabel = "L5 · Passcode",
            summary = "Level 4 plus 140-bit CSPRNG generated passcode wrapped via Argon2id KDF for separate out-of-band unlock with rate-limited verification.",
            guarantees = listOf(
                "140-bit CSPRNG Crockford passcode or Argon2id passphrase",
                "Separate out-of-band passcode distribution (never bundled)",
                "Failed-attempt rate limiting on unlock",
                "Zero plaintext passcodes stored on backend"
            ),
            limitations = "Security weakens if the recipient transmits the passcode over the same channel as the ciphertext.",
            stripExif = true,
            defaultExpiryHours = 24,
            singleUseDefault = true,
            requireVerifiedKeys = true,
            requirePasscode = true,
            requireBiometric = false,
            ephemeralLocalCleanup = false,
            requireDualFactor = false,
            forbidInsecureFallback = false,
            requireContextPolicy = false
        ),
        SecurityProfileSpec(
            level = 6,
            title = "Hardware-Assisted",
            shortLabel = "L6 · Hardware",
            summary = "Level 5 plus Android Keystore hardware-backed private key wrapping and biometric/device-credential gating before key unlock.",
            guarantees = listOf(
                "Android Keystore AES-256-GCM wrapping (StrongBox when available)",
                "Biometric or device credential gate before decryption",
                "Device-bound private identity storage"
            ),
            limitations = "Biometrics gate key access locally; they do not replace cryptographic encryption or defend against rooted OS compromise.",
            stripExif = true,
            defaultExpiryHours = 12,
            singleUseDefault = true,
            requireVerifiedKeys = true,
            requirePasscode = true,
            requireBiometric = true,
            ephemeralLocalCleanup = false,
            requireDualFactor = false,
            forbidInsecureFallback = false,
            requireContextPolicy = false
        ),
        SecurityProfileSpec(
            level = 7,
            title = "Ephemeral Handling",
            shortLabel = "L7 · Ephemeral",
            summary = "Level 6 plus minimized plaintext lifetime, best-effort memory zeroing, immediate deletion of temporary capture files, and 6h retention.",
            guarantees = listOf(
                "Immediate removal of temporary plaintext buffers",
                "Best-effort byte-array memory zeroing",
                "Zero persistent decrypted files left in app storage",
                "Aggressive 6-hour retention window"
            ),
            limitations = "Flash wear-leveling, OS swap, cloud backups, and recipient screenshots prevent absolute secure erasure guarantees.",
            stripExif = true,
            defaultExpiryHours = 6,
            singleUseDefault = true,
            requireVerifiedKeys = true,
            requirePasscode = true,
            requireBiometric = true,
            ephemeralLocalCleanup = true,
            requireDualFactor = false,
            forbidInsecureFallback = false,
            requireContextPolicy = false
        ),
        SecurityProfileSpec(
            level = 8,
            title = "High Sensitivity",
            shortLabel = "L8 · Sensitive",
            summary = "Level 7 plus mandatory dual-factor unlock (recipient X25519 key AND independent Argon2id secret), strict MIME redaction, 1h expiry, and no insecure fallback.",
            guarantees = listOf(
                "Dual-factor decryption: recipient private key + high-entropy secret",
                "Strict metadata & MIME type redaction",
                "Short 1-hour access window",
                "Disables automatic fallback to lower-trust channels"
            ),
            limitations = "Requires recipient to possess both their enrolled device key and the out-of-band secret before expiry.",
            stripExif = true,
            defaultExpiryHours = 1,
            singleUseDefault = true,
            requireVerifiedKeys = true,
            requirePasscode = true,
            requireBiometric = true,
            ephemeralLocalCleanup = true,
            requireDualFactor = true,
            forbidInsecureFallback = true,
            requireContextPolicy = false
        ),
        SecurityProfileSpec(
            level = 9,
            title = "Compartmentalized",
            shortLabel = "L9 · Compartmentalized",
            summary = "Level 8 plus independently wrapped recipient envelopes, active context-policy enforcement, restricted recovery paths, and key-rotation policy.",
            guarantees = listOf(
                "Compartmentalized per-recipient cryptographic envelopes",
                "Environmental context policy authorization checks",
                "Strict device enrollment & revocation verification",
                "Key-rotation lifecycle enforcement"
            ),
            limitations = "Environmental context checks (time/geofence/Wi-Fi) are authorization policies only and can be spoofed by a compromised OS; they are never used as encryption entropy.",
            stripExif = true,
            defaultExpiryHours = 1,
            singleUseDefault = true,
            requireVerifiedKeys = true,
            requirePasscode = true,
            requireBiometric = true,
            ephemeralLocalCleanup = true,
            requireDualFactor = true,
            forbidInsecureFallback = true,
            requireContextPolicy = true
        ),
        SecurityProfileSpec(
            level = 10,
            title = "Maximum Security Policy",
            shortLabel = "L10 · Maximum",
            summary = "Strictest operational posture: explicitly verified recipient identities, hardware-wrapped keys, dual independent factors, out-of-band secret, minimal retention, and zero fallback.",
            guarantees = listOf(
                "Explicitly verified recipient fingerprint required",
                "Hardware-backed key wrapping + biometric gate",
                "Dual independent factors (X25519 key + 140-bit Argon2id secret)",
                "Context policy + minimal retention + zero insecure fallback"
            ),
            limitations = "No cryptographic profile is mathematically unbreakable against endpoint malware, coerced recipients, or side-channel hardware attacks.",
            stripExif = true,
            defaultExpiryHours = 1,
            singleUseDefault = true,
            requireVerifiedKeys = true,
            requirePasscode = true,
            requireBiometric = true,
            ephemeralLocalCleanup = true,
            requireDualFactor = true,
            forbidInsecureFallback = true,
            requireContextPolicy = true
        )
    )

    fun get(level: Int): SecurityProfileSpec =
        profiles.firstOrNull { it.level == level.coerceIn(1, 10) } ?: profiles.first()
}
