package np.cybersathi.app.gmail

import android.accounts.Account
import android.app.*
import android.app.job.*
import android.content.*
import android.text.Html
import com.google.android.gms.auth.api.identity.*
import com.google.android.gms.common.api.Scope
import com.google.android.gms.tasks.Tasks
import np.cybersathi.app.MainActivity
import np.cybersathi.app.R
import np.cybersathi.app.data.EncryptedEvidenceStore
import np.cybersathi.app.data.AlertHistoryStore
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.*
import java.util.concurrent.atomic.AtomicLong

object GmailSync {
    private const val KEY="gmail-session"
    private const val JOB=47219
    const val CHANNEL="cs_private_inbox"
    const val SCOPE="https://www.googleapis.com/auth/gmail.readonly"
    private val executor=Executors.newSingleThreadExecutor()
    private val generation=AtomicLong()
    @Volatile var busy=false
        private set
    private fun prefs(c:Context)=c.getSharedPreferences("cs_mail_status",Context.MODE_PRIVATE)
    fun connected(c:Context)=prefs(c).getBoolean("on",false)
    fun request(email:String=""):AuthorizationRequest {
        val builder=AuthorizationRequest.builder().setRequestedScopes(listOf(Scope(SCOPE)))
        if(email.isNotEmpty())builder.setAccount(Account(email,"com.google"))
        return builder.build()
    }
    fun channel(c:Context){
        c.getSystemService(NotificationManager::class.java)?.createNotificationChannel(
            NotificationChannel(CHANNEL,"CyberSathi private email alerts",NotificationManager.IMPORTANCE_HIGH)
                .apply { lockscreenVisibility=Notification.VISIBILITY_SECRET })
    }
    private fun allowed(c:Context):Boolean {
        val n=c.getSystemService(NotificationManager::class.java)?:return false
        return n.areNotificationsEnabled() && n.getNotificationChannel(CHANNEL)?.importance!=NotificationManager.IMPORTANCE_NONE
    }
    private fun schedule(c:Context):Boolean = runCatching {
        c.getSystemService(JobScheduler::class.java)!!.schedule(JobInfo.Builder(JOB,ComponentName(c,GmailJob::class.java))
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).setPersisted(true)
            .setPeriodic(15*60_000L).build())==JobScheduler.RESULT_SUCCESS
    }.getOrDefault(false)
    fun status(c:Context):JSONObject {
        val p=prefs(c)
        val box=if(connected(c))EncryptedEvidenceStore.get(c,KEY) else null
        return JSONObject().put("on",connected(c)).put("busy",busy)
            .put("status",if(busy)"busy" else p.getString("status","off"))
            .put("all",p.getBoolean("all",true)).put("allowed",allowed(c))
            .put("scheduled",c.getSystemService(JobScheduler::class.java)?.getPendingJob(JOB)!=null)
            .put("account",box?.optString("account").orEmpty())
            .put("items",box?.optJSONArray("items")?:JSONArray())
            .put("last",box?.optLong("last")?:0L)
            .put("gap",box?.optBoolean("gap")?:false)
    }
    fun toggle(c:Context)=prefs(c).edit().putBoolean("all",!prefs(c).getBoolean("all",true)).apply()
    fun mark(c:Context,status:String)=prefs(c).edit().putString("status",status).apply()
    @Synchronized fun stop(c:Context) {
        generation.incrementAndGet()
        c.getSystemService(JobScheduler::class.java)?.cancel(JOB)
        prefs(c).edit().clear().apply()
        EncryptedEvidenceStore.remove(c,KEY)
        val n=c.getSystemService(NotificationManager::class.java)
        n?.cancel(JOB)
        n?.cancel(JOB+1)
    }
    private fun notify(c:Context,warn:Boolean) {
        if(!allowed(c))return
        val open=Intent(c,MainActivity::class.java).putExtra("open_mail",true)
            .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        val tap=PendingIntent.getActivity(c,JOB,open,PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val notification=Notification.Builder(c,CHANNEL).setSmallIcon(R.drawable.ic_cybersathi)
            .setContentTitle(if(warn)"Email needs review • इमेल जाँच्नुहोस्" else "New mail • नयाँ इमेल")
            .setContentText("Open CyberSathi privately • साइबरसाथी खोल्नुहोस्")
            .setVisibility(Notification.VISIBILITY_SECRET).setContentIntent(tap).setAutoCancel(true).build()
        c.getSystemService(NotificationManager::class.java)?.notify(if(warn)JOB else JOB+1,notification)
    }
    private class Reauth:Exception()
    private fun access(c:Context,email:String):String {
        val result=try {
            Tasks.await(Identity.getAuthorizationClient(c).authorize(request(email)),30,TimeUnit.SECONDS)
        }catch(_:ExecutionException){throw Reauth()}
        if(result.hasResolution() || SCOPE !in result.grantedScopes)throw Reauth()
        return result.accessToken?:throw Reauth()
    }
    @Synchronized fun check(context:Context,grant:String?=null,cancelled:()->Boolean={false},done:()->Unit={}) {
        val c=context.applicationContext
        if(busy || grant==null && !connected(c)){done();return}
        busy=true
        val epoch=generation.get()
        executor.execute {
            fun guard(){if(cancelled() || generation.get()!=epoch)throw CancellationException()}
            var status="ok"
            try {
                val previous=if(connected(c))EncryptedEvidenceStore.get(c,KEY) else null
                val token=grant?:access(c,previous?.getString("account")?:throw Reauth())
                val api=GmailApi(token)
                guard()
                val email=api.get("profile").getString("emailAddress")
                if(previous!=null && previous.getString("account")!=email)throw Reauth()
                val box=previous?:JSONObject().put("account",email)
                val first=!box.has("start")
                val checked=mutableListOf<Pair<String,GmailAnalysis.Review>>()
                val page=GmailPage { path -> guard();api.get(path) }
                val next=page.fetch(box,email){ message ->
                    guard()
                    checked.add(message.getString("id") to GmailAnalysis.review(message){
                        Html.fromHtml(it,Html.FROM_HTML_MODE_COMPACT).toString()
                    })
                }
                synchronized(this){
                    guard()
                    val items=box.optJSONArray("items")?:JSONArray()
                    for((id,review) in checked){
                        if(review.result.shouldWarn)AlertHistoryStore.recordPrivateMail(c,id,review.result)
                        items.put(review.status)
                    }
                    while(items.length()>25)items.remove(0)
                    next.put("items",items).put("last",System.currentTimeMillis())
                    EncryptedEvidenceStore.put(c,KEY,next)
                    prefs(c).edit().putBoolean("on",true).apply()
                    if(c.getSystemService(JobScheduler::class.java)?.getPendingJob(JOB)==null)schedule(c)
                    if(next.optString("page").isNotEmpty())status="more"
                    val warning=checked.any{it.second.result.shouldWarn}
                    if(warning || (!first && checked.isNotEmpty() && prefs(c).getBoolean("all",true)))
                        runCatching{notify(c,warning)}.onFailure{status="muted"}
                }
            } catch(e:Exception) {
                status=when(e){
                    is CancellationException->"paused"
                    is Reauth->"auth"
                    is GmailHttp->when(e.status){401->"auth";403->"config";429->"quota";else->"network"}
                    is java.io.IOException,is TimeoutException->"network"
                    else->"error"
                }
            } finally {
                synchronized(this){
                    if(generation.get()==epoch)mark(c,status)
                    busy=false
                }
                done()
            }
        }
    }
}

class GmailJob:JobService(){
    @Volatile private var current:JobParameters?=null
    override fun onStartJob(params:JobParameters):Boolean {
        if(!GmailSync.connected(this) || GmailSync.busy)return false
        current=params
        GmailSync.check(this,cancelled={current!==params}){
            mainExecutorCompat { if(current===params){current=null;jobFinished(params,false)} }
        }
        return true
    }
    private fun mainExecutorCompat(task:()->Unit){android.os.Handler(mainLooper).post{task()}}
    override fun onStopJob(params:JobParameters):Boolean{current=null;return true}
}
