package np.cybersathi.app.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONObject
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Stores incident evidence in app-private preferences encrypted with an Android Keystore AES key.
 * The SMS body and sender are never written in plain text to the report history.
 */
object EncryptedEvidenceStore {
    private const val PREFS = "cybersathi_encrypted_evidence"
    private fun store(context: Context,id: String) = context.getSharedPreferences(if(id=="gmail-session") "cs_mail_v1" else PREFS,Context.MODE_PRIVATE)
    private const val KEY_ALIAS = "cybersathi_incident_evidence_v1"

    @Synchronized
    private fun secretKey(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = store.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    @Synchronized
    fun put(context: Context, id: String, evidence: JSONObject) {
        require(id.isNotBlank() && id.length <= 100)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, secretKey())
        val iv = cipher.iv
        val encrypted = cipher.doFinal(evidence.toString().toByteArray(Charsets.UTF_8))
        val packed = byteArrayOf(iv.size.toByte()) + iv + encrypted
        store(context,id)
            .edit()
            .putString(id, Base64.encodeToString(packed, Base64.NO_WRAP))
            .apply()
    }

    @Synchronized
    fun get(context: Context, id: String): JSONObject? {
        val encoded = store(context,id).getString(id, null) ?: return null
        return runCatching {
            val packed = Base64.decode(encoded, Base64.NO_WRAP)
            require(packed.size > 13)
            val ivLength = packed[0].toInt() and 0xff
            require(ivLength in 12..16 && packed.size > 1 + ivLength)
            val iv = packed.copyOfRange(1, 1 + ivLength)
            val payload = packed.copyOfRange(1 + ivLength, packed.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, secretKey(), GCMParameterSpec(128, iv))
            JSONObject(String(cipher.doFinal(payload), Charsets.UTF_8))
        }.getOrNull()
    }

    fun remove(context: Context, id: String) {
        store(context,id).edit().remove(id).apply()
    }

    fun clear(context: Context) {
        context.getSharedPreferences(PREFS,Context.MODE_PRIVATE).edit().clear().apply()
    }
}
