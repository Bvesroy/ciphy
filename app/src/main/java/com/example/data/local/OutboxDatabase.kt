package com.example.data.local

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import kotlinx.coroutines.flow.Flow

enum class PipelineState {
    CAPTURED,
    ENCRYPTED,
    QUEUED,
    UPLOADING,
    STORED,
    DELIVERING,
    DELIVERED,
    FAILED,
    RETRYING,
    EXPIRED,
    REVOKED
}

/**
 * Durable local encrypted outbox entry.
 * NEVER stores plaintext media, DEKs, private keys, or plaintext passcodes.
 * Only holds the local path to ciphertext, signed manifest, sealed envelopes, and durable task state.
 */
@Entity(tableName = "encrypted_outbox")
data class OutboxItemEntity(
    @PrimaryKey val objectId: String,
    val userId: String,
    val captureType: String, // PHOTO, AUDIO, FILE
    val state: String, // PipelineState.name
    val securityLevel: Int,
    val ciphertextFilePath: String,
    val ciphertextHashB64: String,
    val ciphertextSizeBytes: Long,
    val manifestJson: String,
    val signatureB64: String,
    val envelopesJson: String,
    val recipientNamesCsv: String,
    val recipientUidsCsv: String,
    val recipientIdsCsv: String,
    val channelPolicy: String, // PRIMARY, FALLBACK, MULTI_CHANNEL
    val preferredChannelsCsv: String,
    val deliveredChannelsCsv: String,
    val channelTargetsJson: String,
    val storageMode: String, // LOCAL_OUTBOX, FIRESTORE_INLINE, S3_COMPATIBLE
    val storageUrl: String,
    val passcodeRequired: Boolean,
    val expiresAtMs: Long,
    val singleUse: Boolean,
    val retryCount: Int,
    val lastError: String,
    val idempotencyKey: String,
    val createdAtMs: Long,
    val updatedAtMs: Long
)

@Dao
interface OutboxDao {
    @Query("SELECT * FROM encrypted_outbox WHERE userId = :userId ORDER BY createdAtMs DESC")
    fun observeAllForUser(userId: String): Flow<List<OutboxItemEntity>>

    @Query("SELECT * FROM encrypted_outbox WHERE objectId = :objectId LIMIT 1")
    suspend fun getById(objectId: String): OutboxItemEntity?

    @Query("SELECT * FROM encrypted_outbox WHERE state IN ('QUEUED', 'RETRYING', 'UPLOADING', 'DELIVERING') ORDER BY createdAtMs ASC")
    suspend fun getPendingTasks(): List<OutboxItemEntity>

    @Query("SELECT * FROM encrypted_outbox WHERE expiresAtMs > 0 AND expiresAtMs < :nowMs AND state NOT IN ('EXPIRED', 'REVOKED')")
    suspend fun getExpiredItems(nowMs: Long): List<OutboxItemEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(item: OutboxItemEntity)

    @Query("UPDATE encrypted_outbox SET state = :state, updatedAtMs = :updatedAtMs, lastError = :lastError WHERE objectId = :objectId")
    suspend fun updateState(objectId: String, state: String, lastError: String, updatedAtMs: Long)

    @Query("DELETE FROM encrypted_outbox WHERE objectId = :objectId")
    suspend fun deleteById(objectId: String)
}

@Database(entities = [OutboxItemEntity::class], version = 1, exportSchema = false)
abstract class OutboxDatabase : RoomDatabase() {
    abstract fun outboxDao(): OutboxDao

    companion object {
        @Volatile
        private var INSTANCE: OutboxDatabase? = null

        fun getInstance(context: Context): OutboxDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    OutboxDatabase::class.java,
                    "cipherrelay_encrypted_outbox.db"
                ).fallbackToDestructiveMigration(dropAllTables = true)
                    .build()
                    .also { INSTANCE = it }
            }
        }
    }
}
