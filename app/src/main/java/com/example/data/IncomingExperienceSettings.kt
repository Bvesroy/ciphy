package com.example.data

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

enum class IncomingWindowStyle(val label: String) {
    CENTERED("Centered"),
    FLOATING("Floating"),
    EXPANDED("Expanded")
}

enum class IncomingWindowSize(val label: String, val widthFraction: Float) {
    COMPACT("Compact", 0.82f),
    STANDARD("Standard", 0.92f),
    LARGE("Large", 0.98f)
}

enum class IncomingAnimationStyle(val label: String) {
    SPRING("Spring"),
    FADE("Fade"),
    SLIDE_UP("Slide Up")
}

enum class MediaCipherAlgorithm(val id: String, val displayName: String) {
    XCHACHA20_POLY1305("XCHACHA20_POLY1305", "XChaCha20-Poly1305"),
    AES_256_GCM("AES_256_GCM", "AES-256-GCM")
}

enum class ImageStegoMethod(val id: String, val displayName: String, val shortDesc: String) {
    ADAPTIVE_LSB("ADAPTIVE_LSB", "Adaptive Edge LSB", "Key-scattered texture-weighted PNG embedding"),
    STANDARD_LSB("STANDARD_LSB", "High-Capacity LSB", "Sequential 2-bit/channel PNG embedding"),
    DCT_MIDFREQ("DCT_MIDFREQ", "DCT Frequency", "8x8 luminance mid-frequency block embedding"),
    HAAR_DWT("HAAR_DWT", "Haar DWT Wavelet", "2D Haar wavelet detail subband embedding")
}

enum class AudioEncodingFormat(val id: String, val displayName: String, val isReversibleExact: Boolean) {
    WAV_LSB("WAV_LSB", "WAV PCM LSB Stego", true),
    IMAGE_MATRIX("IMAGE_MATRIX", "Audio → PNG Matrix", true),
    SPECTROGRAM_PNG("SPECTROGRAM_PNG", "Spectrogram Visual PNG", false),
    DTMF_WAV("DTMF_WAV", "DTMF Tone WAV", true),
    BFSK_WAV("BFSK_WAV", "BFSK Modem WAV", true),
    BPSK_WAV("BPSK_WAV", "BPSK Phase WAV", true),
    QAM4_WAV("QAM4_WAV", "4-QAM Carrier WAV", true),
    MORSE_TEXT("MORSE_TEXT", "Morse Code + Audio", true),
    HEX_TEXT("HEX_TEXT", "Hexadecimal", true),
    BINARY_TEXT("BINARY_TEXT", "Binary (0/1)", true),
    BASE64_TEXT("BASE64_TEXT", "Base64", true),
    ECHO_HIDING_WAV("ECHO_HIDING_WAV", "Echo Hiding WAV (Exp.)", false)
}

/**
 * Persistent user settings for Incoming Experience (automatic opened foreground windows),
 * Steganography, Multimedia Encryption, and Capture Protection.
 */
data class IncomingExperienceSettings(
    // Incoming Experience
    val autoOpenIncoming: Boolean = true,
    val trustedSendersOnly: Boolean = false,
    val autoOpenEncrypted: Boolean = true,
    val autoOpenStego: Boolean = true,
    val autoOpenPhotos: Boolean = true,
    val autoOpenAudio: Boolean = true,
    val autoOpenMessages: Boolean = true,
    val autoOpenFiles: Boolean = true,
    val windowStyle: IncomingWindowStyle = IncomingWindowStyle.CENTERED,
    val windowSize: IncomingWindowSize = IncomingWindowSize.STANDARD,
    val animationStyle: IncomingAnimationStyle = IncomingAnimationStyle.SPRING,
    val autoCloseAfterSeconds: Int = 0, // 0 = manual left-slide dismiss
    val groupMultipleIncoming: Boolean = true,

    // Encryption & Steganography
    val defaultMediaCipher: MediaCipherAlgorithm = MediaCipherAlgorithm.XCHACHA20_POLY1305,
    val autoSelectStegoEngine: Boolean = true,
    val preferredImageStego: ImageStegoMethod = ImageStegoMethod.ADAPTIVE_LSB,
    val preferredAudioFormat: AudioEncodingFormat = AudioEncodingFormat.WAV_LSB,
    val enableReedSolomonEcc: Boolean = true,
    val verifyExtractionBeforeSend: Boolean = true,

    // Privacy & Stego Capture Protection
    val flagSecureOnStego: Boolean = true,
    val revertToCoverOnCaptureAttempt: Boolean = true,
    val oneTimeStegoViewing: Boolean = false,
    val stegoViewExpirySeconds: Int = 0 // 0 = until dismissed or capture event
)

class IncomingSettingsStore(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val _settings = MutableStateFlow(load())
    val settings: StateFlow<IncomingExperienceSettings> = _settings.asStateFlow()

    fun update(transform: (IncomingExperienceSettings) -> IncomingExperienceSettings) {
        val next = transform(_settings.value)
        _settings.value = next
        save(next)
    }

    private fun load(): IncomingExperienceSettings = IncomingExperienceSettings(
        autoOpenIncoming = prefs.getBoolean("autoOpenIncoming", true),
        trustedSendersOnly = prefs.getBoolean("trustedSendersOnly", false),
        autoOpenEncrypted = prefs.getBoolean("autoOpenEncrypted", true),
        autoOpenStego = prefs.getBoolean("autoOpenStego", true),
        autoOpenPhotos = prefs.getBoolean("autoOpenPhotos", true),
        autoOpenAudio = prefs.getBoolean("autoOpenAudio", true),
        autoOpenMessages = prefs.getBoolean("autoOpenMessages", true),
        autoOpenFiles = prefs.getBoolean("autoOpenFiles", true),
        windowStyle = runCatching {
            IncomingWindowStyle.valueOf(prefs.getString("windowStyle", IncomingWindowStyle.CENTERED.name)!!)
        }.getOrDefault(IncomingWindowStyle.CENTERED),
        windowSize = runCatching {
            IncomingWindowSize.valueOf(prefs.getString("windowSize", IncomingWindowSize.STANDARD.name)!!)
        }.getOrDefault(IncomingWindowSize.STANDARD),
        animationStyle = runCatching {
            IncomingAnimationStyle.valueOf(prefs.getString("animationStyle", IncomingAnimationStyle.SPRING.name)!!)
        }.getOrDefault(IncomingAnimationStyle.SPRING),
        autoCloseAfterSeconds = prefs.getInt("autoCloseAfterSeconds", 0),
        groupMultipleIncoming = prefs.getBoolean("groupMultipleIncoming", true),
        defaultMediaCipher = runCatching {
            MediaCipherAlgorithm.valueOf(prefs.getString("defaultMediaCipher", MediaCipherAlgorithm.XCHACHA20_POLY1305.name)!!)
        }.getOrDefault(MediaCipherAlgorithm.XCHACHA20_POLY1305),
        autoSelectStegoEngine = prefs.getBoolean("autoSelectStegoEngine", true),
        preferredImageStego = runCatching {
            ImageStegoMethod.valueOf(prefs.getString("preferredImageStego", ImageStegoMethod.ADAPTIVE_LSB.name)!!)
        }.getOrDefault(ImageStegoMethod.ADAPTIVE_LSB),
        preferredAudioFormat = runCatching {
            AudioEncodingFormat.valueOf(prefs.getString("preferredAudioFormat", AudioEncodingFormat.WAV_LSB.name)!!)
        }.getOrDefault(AudioEncodingFormat.WAV_LSB),
        enableReedSolomonEcc = prefs.getBoolean("enableReedSolomonEcc", true),
        verifyExtractionBeforeSend = prefs.getBoolean("verifyExtractionBeforeSend", true),
        flagSecureOnStego = prefs.getBoolean("flagSecureOnStego", true),
        revertToCoverOnCaptureAttempt = prefs.getBoolean("revertToCoverOnCaptureAttempt", true),
        oneTimeStegoViewing = prefs.getBoolean("oneTimeStegoViewing", false),
        stegoViewExpirySeconds = prefs.getInt("stegoViewExpirySeconds", 0)
    )

    private fun save(s: IncomingExperienceSettings) {
        prefs.edit()
            .putBoolean("autoOpenIncoming", s.autoOpenIncoming)
            .putBoolean("trustedSendersOnly", s.trustedSendersOnly)
            .putBoolean("autoOpenEncrypted", s.autoOpenEncrypted)
            .putBoolean("autoOpenStego", s.autoOpenStego)
            .putBoolean("autoOpenPhotos", s.autoOpenPhotos)
            .putBoolean("autoOpenAudio", s.autoOpenAudio)
            .putBoolean("autoOpenMessages", s.autoOpenMessages)
            .putBoolean("autoOpenFiles", s.autoOpenFiles)
            .putString("windowStyle", s.windowStyle.name)
            .putString("windowSize", s.windowSize.name)
            .putString("animationStyle", s.animationStyle.name)
            .putInt("autoCloseAfterSeconds", s.autoCloseAfterSeconds)
            .putBoolean("groupMultipleIncoming", s.groupMultipleIncoming)
            .putString("defaultMediaCipher", s.defaultMediaCipher.name)
            .putBoolean("autoSelectStegoEngine", s.autoSelectStegoEngine)
            .putString("preferredImageStego", s.preferredImageStego.name)
            .putString("preferredAudioFormat", s.preferredAudioFormat.name)
            .putBoolean("enableReedSolomonEcc", s.enableReedSolomonEcc)
            .putBoolean("verifyExtractionBeforeSend", s.verifyExtractionBeforeSend)
            .putBoolean("flagSecureOnStego", s.flagSecureOnStego)
            .putBoolean("revertToCoverOnCaptureAttempt", s.revertToCoverOnCaptureAttempt)
            .putBoolean("oneTimeStegoViewing", s.oneTimeStegoViewing)
            .putInt("stegoViewExpirySeconds", s.stegoViewExpirySeconds)
            .apply()
    }

    companion object {
        private const val PREFS_NAME = "cipherrelay_incoming_prefs"
    }
}
