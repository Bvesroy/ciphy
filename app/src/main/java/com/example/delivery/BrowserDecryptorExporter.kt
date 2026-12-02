package com.example.delivery

import android.content.Context
import android.util.Base64
import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets

/**
 * Generates a self-contained, offline-capable HTML encrypted package & inspection bundle
 * with a strict Content Security Policy (`default-src 'none'`, zero external scripts/requests).
 *
 * Security model disclosure is built directly into the exported receiver page:
 * - Never sends encryption keys, private keys, or passcodes to any server.
 * - Includes the signed manifest, Ed25519 signature, BLAKE2b-256 hash, sealed envelopes,
 *   and ciphertext payload for local verification or native CipherRelay import.
 */
object BrowserDecryptorExporter {
    fun exportEncryptedHtmlBundle(
        context: Context,
        objectId: String,
        ciphertext: ByteArray,
        manifestJson: String,
        signatureB64: String,
        envelopesJson: String
    ): File {
        val exportsDir = File(context.cacheDir, "exports").apply { mkdirs() }
        val safeId = objectId.replace(Regex("[^a-zA-Z0-9_\\-]"), "_")
        val outFile = File(exportsDir, "cipherrelay_$safeId.html")

        val packageJson = JSONObject().apply {
            put("format", "CIPHERRELAY_OFFLINE_PACKAGE_V1")
            put("objectId", objectId)
            put("manifest", JSONObject(manifestJson))
            put("signatureB64", signatureB64)
            put("envelopes", JSONObject(envelopesJson))
            put("ciphertextB64", Base64.encodeToString(ciphertext, Base64.NO_WRAP))
        }.toString()

        val escapedJson = packageJson
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")

        val html = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src blob: data:; media-src blob:;" />
<title>CipherRelay Encrypted Package — $safeId</title>
<style>
  :root { color-scheme: dark; }
  body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: #0B0F14; color: #E6EDF3; line-height: 1.5; }
  .wrap { max-width: 720px; margin: 32px auto; padding: 24px; }
  .card { background: #121923; border: 1px solid #223042; border-radius: 16px; padding: 24px; margin-bottom: 16px; }
  h1 { font-size: 20px; margin: 0 0 8px 0; color: #00E5FF; letter-spacing: 0.02em; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: #9BB0C9; word-break: break-all; }
  .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; background: #102A33; color: #00E5FF; font-size: 12px; font-weight: 600; margin-right: 6px; }
  .warn { background: #261B12; border-color: #5C3A1E; color: #F7C894; font-size: 13px; }
  button { background: #00E5FF; color: #081018; border: 0; border-radius: 10px; padding: 10px 16px; font-weight: 700; cursor: pointer; }
  pre { background: #090D12; padding: 12px; border-radius: 10px; overflow-x: auto; font-size: 12px; }
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <span class="badge">XChaCha20-Poly1305</span>
    <span class="badge">Ed25519 Signed</span>
    <span class="badge">Zero-Network CSP</span>
    <h1>CipherRelay Encrypted Package</h1>
    <p class="mono" id="meta"></p>
    <button id="downloadBtn" type="button">Download .crelay Package for Local Decryption</button>
  </div>
  <div class="card warn">
    <strong>Browser Decryption Security Disclosure:</strong> This file enforces a strict zero-network Content Security Policy (<code>default-src 'none'</code>). Encryption keys and passcodes are never transmitted to any server. Because browser tabs can be exposed to malicious extensions or compromised delivery hosts, open high-sensitivity (Level 6–10) packages inside the native CipherRelay app with hardware-backed Android Keystore verification.
  </div>
  <div class="card">
    <strong>Signed Canonical Manifest</strong>
    <pre id="manifestView"></pre>
  </div>
</div>
<script id="cipherrelay-payload" type="application/json">$escapedJson</script>
<script>
(function() {
  const raw = document.getElementById('cipherrelay-payload').textContent;
  const pkg = JSON.parse(raw);
  const m = pkg.manifest;
  document.getElementById('meta').textContent =
    'Object: ' + pkg.objectId + ' | Profile: Level ' + m.securityLevel +
    ' | Type: ' + m.captureType + ' | Sender Fingerprint: ' + m.senderFingerprint;
  document.getElementById('manifestView').textContent = JSON.stringify(m, null, 2);
  document.getElementById('downloadBtn').addEventListener('click', function() {
    const blob = new Blob([raw], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = pkg.objectId + '.crelay.json';
    a.click();
    setTimeout(function() { URL.revokeObjectURL(url); }, 1000);
  });
})();
</script>
</body>
</html>
        """.trimIndent()

        outFile.writeText(html, StandardCharsets.UTF_8)
        return outFile
    }
}
