package np.cybersathi.app.monitor

import java.security.MessageDigest
import java.util.ArrayDeque

/** Retain only short-lived fingerprints of the last 250 distinct notifications. */
class RecentMessages {
    private data class Sample(val sender: String?, val pattern: String, val time: Long)
    private val entries = ArrayDeque<Sample>()

    private fun fingerprint(value: String): String {
        val bytes = MessageDigest.getInstance("SHA-256").digest(value.toByteArray())
        return String(bytes, Charsets.ISO_8859_1)
    }

    fun observe(sender: String, body: String, now: Long): Map<String,Double?> {
        while (entries.isNotEmpty() && now - entries.first.time > 600_000) entries.removeFirst()
        val source = sender.trim().takeIf { it.isNotEmpty() }?.let(::fingerprint)
        val pattern = fingerprint(body.lowercase().replace(Regex("[0-9०-९]+"),"#").trim())
        val same = entries.filter { it.pattern == pattern }
        val known = source != null && entries.any { it.sender == source }
        val comparable = same.filter { it.sender != null }
        val context = mapOf(
            "sender_history_available" to if (known) 1.0 else 0.0,
            "sender_message_frequency" to source?.let { id -> entries.count { it.sender == id }.toDouble() },
            "similar_message_repetition" to same.size.toDouble(),
            "sender_change_indicator" to when {
                source == null || comparable.isEmpty() -> null
                comparable.last().sender != source -> 1.0
                else -> 0.0
            },
            "message_burst_count" to entries.count { now - it.time <= 60_000 }.toDouble()
        )
        if (entries.size == 250) entries.removeFirst()
        entries.addLast(Sample(source,pattern,now))
        return context
    }
}
