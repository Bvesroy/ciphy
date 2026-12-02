package com.example.crypto

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Matrix
import androidx.exifinterface.media.ExifInterface
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

/**
 * Strips EXIF metadata (GPS coordinates, camera make/model, timestamps, thumbnails,
 * software tags) from JPEG images by normalizing orientation and re-encoding clean pixel
 * data prior to local encryption.
 */
object ExifStripper {
    fun stripImageMetadata(rawBytes: ByteArray, mimeType: String): Pair<ByteArray, Boolean> {
        if (!mimeType.startsWith("image/")) {
            return rawBytes to false
        }
        return try {
            val orientation = try {
                val exif = ExifInterface(ByteArrayInputStream(rawBytes))
                exif.getAttributeInt(
                    ExifInterface.TAG_ORIENTATION,
                    ExifInterface.ORIENTATION_NORMAL
                )
            } catch (_: Exception) {
                ExifInterface.ORIENTATION_NORMAL
            }

            val decoded = BitmapFactory.decodeByteArray(rawBytes, 0, rawBytes.size)
                ?: return rawBytes to false

            val normalized = applyOrientation(decoded, orientation)
            if (normalized !== decoded) {
                decoded.recycle()
            }

            val out = ByteArrayOutputStream(rawBytes.size)
            val format = if (mimeType.contains("png", ignoreCase = true)) {
                Bitmap.CompressFormat.PNG
            } else {
                Bitmap.CompressFormat.JPEG
            }
            normalized.compress(format, 92, out)
            normalized.recycle()
            out.toByteArray() to true
        } catch (_: Exception) {
            rawBytes to false
        }
    }

    private fun applyOrientation(bitmap: Bitmap, orientation: Int): Bitmap {
        val matrix = Matrix()
        when (orientation) {
            ExifInterface.ORIENTATION_ROTATE_90 -> matrix.postRotate(90f)
            ExifInterface.ORIENTATION_ROTATE_180 -> matrix.postRotate(180f)
            ExifInterface.ORIENTATION_ROTATE_270 -> matrix.postRotate(270f)
            ExifInterface.ORIENTATION_FLIP_HORIZONTAL -> matrix.preScale(-1f, 1f)
            ExifInterface.ORIENTATION_FLIP_VERTICAL -> matrix.preScale(1f, -1f)
            else -> return bitmap
        }
        return Bitmap.createBitmap(bitmap, 0, 0, bitmap.width, bitmap.height, matrix, true)
    }
}
