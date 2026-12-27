package np.cybersathi.app

import android.app.job.*
import android.content.ComponentName
import android.content.Context
import np.cybersathi.app.family.SupabaseApi
import org.json.JSONObject
import java.util.concurrent.Executors

/** Pull a bounded quorum feed. Only explicitly confirmed incidents can cast votes. */
object Community {
    private fun prefs(c:Context) = c.getSharedPreferences("cs_community",Context.MODE_PRIVATE)
    private val worker = Executors.newSingleThreadExecutor()
    @Volatile private var generation = 0
    fun enabled(c:Context) = prefs(c).getBoolean("enabled",false) && SupabaseApi.hasSession(c)
    fun count(c:Context,key:String):Int {
        val p=prefs(c)
        if (!enabled(c) || key.isEmpty() || System.currentTimeMillis()-p.getLong("synced",0) !in 0..86_400_000L) return 0
        return p.getInt("f$key",0)
    }
    fun state(c:Context):JSONObject {
        val p=prefs(c)
        return JSONObject().put("enabled",enabled(c)).put("pending",p.all.keys.count { it.startsWith("q") })
            .put("synced",p.getLong("synced",0)).put("error",p.getBoolean("error",false))
    }
    @Synchronized fun toggle(c:Context,on:Boolean) {
        generation++
        val scheduler = c.getSystemService(JobScheduler::class.java)
        if (!on || !SupabaseApi.hasSession(c)) {
            scheduler?.cancel(822)
            prefs(c).edit().clear().apply()
            return
        }
        prefs(c).edit().putBoolean("enabled",true).apply()
        scheduler?.schedule(JobInfo.Builder(822,ComponentName(c,FeedJob::class.java))
            .setPeriodic(900000).setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).build())
        sync(c)
    }
    fun voted(c:Context,key:String) = prefs(c).getBoolean("v$key",false)
    @Synchronized fun vote(c:Context,key:String,on:Boolean) {
        if (!enabled(c) || !key.matches(Regex("[0-9a-f]{64}"))) return
        prefs(c).edit().putBoolean("q$key",on).putBoolean("v$key",on).apply()
        sync(c)
    }
    fun sync(context:Context,done:()->Unit={}) {
        val c=context.applicationContext
        val version=generation
        worker.execute {
            val p=prefs(c)
            fun active() = version==generation && enabled(c)
            try {
                if (!active()) return@execute
                for ((name,value) in p.all.filterKeys { it.startsWith("q") }) {
                    if (!active()) return@execute
                    val response=SupabaseApi.rpc(c,"campaign_report",JSONObject()
                        .put("p_key",name.drop(1)).put("p_remove",value==false))
                    check(response.optBoolean("accepted"))
                    synchronized(this) {
                        if (active() && p.all[name]==value) p.edit().remove(name).apply()
                    }
                }
                if (!active()) return@execute
                val result=SupabaseApi.rpc(c,"campaign_feed",JSONObject())
                synchronized(this) {
                    if (!active()) return@execute
                    val edit=p.edit()
                    p.all.keys.filter { it.startsWith("f") }.forEach { edit.remove(it) }
                    result.keys().forEach { edit.putInt("f$it",result.getInt(it)) }
                    edit.putLong("synced",System.currentTimeMillis()).putBoolean("error",false).apply()
                }
            } catch (_:Exception) {
                if (active()) p.edit().putBoolean("error",true).apply()
            } finally { done() }
        }
    }
}

class FeedJob : JobService() {
    override fun onStartJob(params: JobParameters):Boolean {
        Community.sync(this) { jobFinished(params,false) }
        return true
    }
    override fun onStopJob(params:JobParameters) = true
}
