package np.cybersathi.app.monitor

import android.app.Notification
import android.os.Bundle
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import np.cybersathi.app.alerts.AlertNotifier
import np.cybersathi.app.data.AlertHistoryStore
import np.cybersathi.app.family.FamilyEventOutbox
import np.cybersathi.app.*
import com.example.digitalsathi.detection.RiskLevel
import java.security.MessageDigest
import java.util.concurrent.Executors

/** Process only the selected SMS app and opt-in email notification previews. */
class SmsMonitor : NotificationListenerService() {
    private val worker = Executors.newSingleThreadExecutor()
    private val recent = RecentMessages()
    private val mailApps = setOf("com.google.android.gm","com.microsoft.office.outlook","com.samsung.android.email.provider","com.yahoo.mobile.client.android.mail","net.thunderbird.android","com.fsck.k9","ch.protonmail.android")
    private val seen = DeliveryWindow()

    companion object {
        @Volatile private var active:SmsMonitor?=null
        val connected get()=active!=null

        fun recheck(done:(String)->Unit) {
            val service=active
            if(service==null) { done("disconnected");return }
            val pkg=SmsSource.source(service)
            if(pkg.isBlank()){done("noSource");return}
            val current=runCatching { service.activeNotifications }.getOrNull()
            if(current==null){done("disconnected");return}
            val sms=current.filter { it.packageName==pkg && !it.isOngoing }
                .sortedByDescending { it.postTime }.take(20)
            if(sms.isEmpty()){done("empty");return}
            if(!service.submit {
                val outcomes=sms.sortedBy { it.notification.flags and Notification.FLAG_GROUP_SUMMARY }.map { service.inspect(it,false,true) }
                val result=service.best(outcomes).ifBlank { "skipped" }
                service.status(result)
                done(result)
            })done("disconnected")
        }
    }

    override fun onListenerConnected() {
        super.onListenerConnected()
        active=this
    }

    override fun onCreate() {
        super.onCreate()
        AlertNotifier.ensureChannel(applicationContext)
    }

    private fun submit(task:()->Unit):Boolean = try {
        worker.execute(task)
        true
    } catch (_:java.util.concurrent.RejectedExecutionException){false}

    override fun onNotificationPosted(sbn: StatusBarNotification) {
        if(sbn.isOngoing || sbn.packageName==packageName)return
        val email=sbn.packageName in mailApps
        val settings=getSharedPreferences("cs_options",MODE_PRIVATE)
        if(email) {
            if(sbn.packageName=="com.google.android.gm" && np.cybersathi.app.gmail.GmailSync.connected(this))return
            if(!settings.getBoolean("mail",false))return
        } else if(!settings.getBoolean("smsOn",true) || sbn.packageName!=SmsSource.source(this))return
        val summary=sbn.notification.flags and Notification.FLAG_GROUP_SUMMARY!=0
        val handle=Runnable {
            submit {
                val last=inspect(sbn,email,false)
                if(!email && last.isNotEmpty()) {
                    status(last)
                    if(last in setOf("hidden","partial","error","unreadable"))AlertNotifier.showIncomplete(this)
                }
            }
        }
        // Prefer the attributable child notification when Android sends both.
        if(summary && !email) android.os.Handler(mainLooper).postDelayed(handle,1200) else handle.run()
    }

    private fun best(outcomes:List<String>)=listOf("unsaved","silent","flagged","error","unreadable","hidden","partial","checked","skipped")
        .firstOrNull { it in outcomes }.orEmpty()

    private fun inspect(sbn:StatusBarNotification,email:Boolean,recheck:Boolean):String {
        val settings=getSharedPreferences("cs_options",MODE_PRIVATE)
        if(!settings.getBoolean(if(email) "mail" else "smsOn",!email))return ""
        if(!email && sbn.packageName!=SmsSource.source(this))return ""
        val source=if(email)"Email" else "SMS"
        val notification=sbn.notification
        val summary=notification.flags and Notification.FLAG_GROUP_SUMMARY!=0
        val previews=runCatching { extract(notification,email,sbn.postTime) }.getOrElse { return "unreadable" }
        if(previews.isEmpty())return if(summary) "" else "skipped"
        val outcomes=mutableListOf<String>()
        for(item in previews){
            val token=if(item.time>0) item.time.toString() else sbn.key+"|"+sbn.postTime
            val fingerprint=digest("$source\u0000$token\u0000${item.sender}\u0000${item.body}")
            val bodyKey=digest("summary|$source|${item.body}")
            val now=android.os.SystemClock.elapsedRealtime()
            val prior=seen.prior(fingerprint,now,900000L) ?: if(summary)seen.prior(bodyKey,now,5000L) else null
            if(prior!=null){
                if(summary && recheck)seen.remember(fingerprint,now,prior)
                if(recheck)outcomes.add(prior)
                continue
            }
            val outcome=runCatching { process(item,source,sbn.postTime) }.getOrElse { "error" }
            seen.remember(fingerprint,now,outcome)
            if(!summary)seen.remember(bodyKey,now,outcome)
            outcomes.add(outcome)
        }
        return best(outcomes)
    }

    private fun status(value:String) {
        getSharedPreferences("cs_options",MODE_PRIVATE).edit()
            .putString("smsResult",value).putLong("smsAt",System.currentTimeMillis()).apply()
    }

    private fun process(item:VisibleMessages.Preview,source:String,posted:Long):String {
        if(item.body.isBlank())return "hidden"
        val key=Inspection.key(source,item.body)
        val initial=if(source=="Email") Inspection.email(item.sender,"",item.body,item.incomplete)
            else MessageRisk.check(item.sender,item.body,item.incomplete,posted,
                recent.observe(item.sender,item.body,android.os.SystemClock.elapsedRealtime()))
        val result=if(AlertHistoryStore.match(this,key)) initial.copy(
            risk=if(initial.highRisk) initial.risk else RiskLevel.MEDIUM,
            reasons=listOf("Matches a previously reported pattern")+initial.reasons.filterNot { it.startsWith("No obvious") }
        ) else initial
        if(result.shouldWarn) {
            val postedAlert=runCatching { AlertNotifier.show(this,result,source) }.getOrDefault(false)
            val saved=runCatching { AlertHistoryStore.record(this,result,item.sender,item.body,source,key) }
            if(saved.isFailure)return "unsaved"
            if(source=="SMS" && result.highRisk) {
                val severity=if(result.risk==RiskLevel.KNOWN_THREAT) "known_threat" else "high"
                runCatching { FamilyEventOutbox.enqueue(this,severity,result.category.name) }
            }
            return if(postedAlert) "flagged" else "silent"
        }
        return if(result.incomplete) "partial" else "checked"
    }

    override fun onListenerDisconnected() {
        if(active===this)active=null
        super.onListenerDisconnected()
        AlertNotifier.showProtectionInactive(applicationContext)
        runCatching { NotificationListenerService.requestRebind(android.content.ComponentName(this, SmsMonitor::class.java)) }
    }

    override fun onDestroy() {
        if(active===this)active=null
        worker.shutdown()
        super.onDestroy()
    }

    private fun extract(n:Notification,email:Boolean,posted:Long):List<VisibleMessages.Preview>{
        val extras=n.extras ?: Bundle.EMPTY
        fun read(key:String)=extras.getCharSequence(key)?.toString().orEmpty()
        val title=read(Notification.EXTRA_TITLE)
        val summary=n.flags and Notification.FLAG_GROUP_SUMMARY!=0
        val lines=extras.getCharSequenceArray(Notification.EXTRA_TEXT_LINES)?.map { it.toString() }.orEmpty()
        val big=read(Notification.EXTRA_BIG_TEXT)
        val regular=read(Notification.EXTRA_TEXT)
        val messages=runCatching { extras.getParcelableArray(Notification.EXTRA_MESSAGES).orEmpty().filterIsInstance<Bundle>() }.getOrDefault(emptyList())
        if(email){
            if(summary)return emptyList()
            val body=listOf(messages.lastOrNull()?.getCharSequence("text")?.toString().orEmpty(),
                big,lines.joinToString(" "),regular).firstOrNull { it.isNotBlank() }.orEmpty()
            return listOf(VisibleMessages.Preview(title.take(120),body.take(6000),0,
                body.length>=6000 || body.trimEnd().endsWith("…") || body.trimEnd().endsWith("...")))
        }
        val group=extras.getBoolean("android.isGroupConversation",false)
        val items=messages.map { m ->
            val person=if(android.os.Build.VERSION.SDK_INT>=28)
                runCatching { m.getParcelable<android.app.Person>("sender_person") }.getOrNull() else null
            val legacy=m.getCharSequence("sender")?.toString()
            val who=SmsSender.choose(person?.uri?.let(android.net.Uri::decode),person?.name?.toString(),legacy)
            // In MessagingStyle a null sender denotes the phone user's own response.
            VisibleMessages.Item(who,m.getCharSequence("text")?.toString().orEmpty(),m.getLong("time"),
                person!=null || !legacy.isNullOrBlank())
        }
        return VisibleMessages.select(title,items,big,regular,lines,summary,posted,group)
    }

    private fun digest(value: String): String {
        val bytes = MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))
        return bytes.joinToString("") { byte -> "%02x".format(byte) }
    }

}
