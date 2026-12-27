package np.cybersathi.app.family

import android.content.Context
import android.content.ComponentName
import android.app.job.*
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

/** Persistent metadata-only outbox. Full SMS content is never stored or synced. */
object FamilyEventOutbox {
    private const val PREFS = "cybersathi_family_outbox"
    private const val KEY = "events"
    private const val CONSENT_KEY = "family_sharing_enabled"

    fun isSharingEnabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(CONSENT_KEY, false)

    fun setSharingEnabled(context: Context, enabled: Boolean) {
        val editor = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(CONSENT_KEY, enabled)
        if (!enabled) editor.remove(KEY) // Cancel queued, not-yet-sent family events when consent is withdrawn.
        editor.apply()
    }

    fun clear(context: Context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().remove(KEY).apply()
    }

    @Synchronized fun enqueue(context: Context, severity: String, category: String) {
        if (!isSharingEnabled(context) || !SupabaseApi.hasSession(context)) return
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val existing = try { JSONArray(prefs.getString(KEY, "[]")) } catch (_: Exception) { JSONArray() }
        existing.put(JSONObject().put("id", UUID.randomUUID().toString())
            .put("severity", severity).put("category", category).put("source", "SMS"))
        while (existing.length() > 100) existing.remove(0)
        prefs.edit().putString(KEY, existing.toString()).apply()
        schedule(context)
    }

    @Synchronized internal fun first(context: Context): JSONObject? {
        val array = read(context)
        return if (array.length() == 0) null else array.optJSONObject(0)
    }

    @Synchronized internal fun remove(context: Context, id: String) {
        val old = read(context)
        val next = JSONArray()
        for (index in 0 until old.length()) {
            val item = old.optJSONObject(index) ?: continue
            if (item.optString("id") != id) next.put(item)
        }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(KEY, next.toString()).apply()
    }

    private fun read(context: Context): JSONArray = try {
        JSONArray(context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY, "[]"))
    } catch (_: Exception) { JSONArray() }

    fun schedule(context: Context) {
        val job = JobInfo.Builder(820, ComponentName(context, FamilySyncWorker::class.java))
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).build()
        context.getSystemService(JobScheduler::class.java)?.schedule(job)
    }
}

class FamilySyncWorker : JobService() {
    private val worker = java.util.concurrent.Executors.newSingleThreadExecutor()
    override fun onStartJob(params: JobParameters): Boolean {
        worker.execute {
            val retry = try {
                while (FamilyEventOutbox.isSharingEnabled(this) && SupabaseApi.hasSession(this)) {
                    val item = FamilyEventOutbox.first(this) ?: break
                    SupabaseApi.invoke(this,"submit-event",item)
                    FamilyEventOutbox.remove(this,item.getString("id"))
                }
                false
            } catch (e: SupabaseApi.ApiException) {
                e.status == 0 || e.status >= 500 || e.status == 429
            } catch (_: Exception) { true }
            jobFinished(params,retry)
        }
        return true
    }
    override fun onStopJob(params: JobParameters) = true
    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }
}
