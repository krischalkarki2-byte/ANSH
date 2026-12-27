package np.cybersathi.app

import android.Manifest
import com.google.android.gms.auth.api.identity.AuthorizationResult
import com.google.android.gms.auth.api.identity.Identity
import com.google.android.gms.common.api.ApiException
import np.cybersathi.app.gmail.GmailSync
import android.app.Activity
import android.app.role.RoleManager
import android.app.NotificationManager
import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.webkit.*
import android.net.VpnService


import android.content.SharedPreferences
import android.widget.Toast
import np.cybersathi.app.data.AlertHistoryStore
import np.cybersathi.app.family.FamilyEventOutbox
import np.cybersathi.app.family.SupabaseApi
import np.cybersathi.app.monitor.SmsMonitor
import np.cybersathi.app.monitor.SmsSource
import np.cybersathi.app.monitor.VisibleMessages
import np.cybersathi.app.alerts.AlertNotifier
import org.json.JSONObject
import java.util.concurrent.Executors

class MainActivity : Activity() {
    private lateinit var panel: WebView
    private val worker = Executors.newSingleThreadExecutor()
    private var ready = false
    private val options by lazy { getSharedPreferences("cs_options",MODE_PRIVATE) }
    private fun theme(dark:Boolean) {
        val color=if (dark) Color.rgb(11,24,26) else Color.rgb(246,248,245)
        (panel.parent as? android.view.View)?.setBackgroundColor(color)
        window.statusBarColor=color
        window.navigationBarColor=color
        window.decorView.systemUiVisibility=if (dark) 0 else android.view.View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR or android.view.View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR
    }
    private val reportListener = SharedPreferences.OnSharedPreferenceChangeListener { _, _ ->
        refresh()
    }
    private val checkServices = object : Runnable {
        private var last = ""
        override fun run() {
            val signature = GmailSync.busy.toString() + options.getLong("smsAt",0).toString() + SmsMonitor.connected.toString() + Community.state(this@MainActivity).toString() + if (Build.VERSION.SDK_INT >= 29) WebGuard.status else ""
            if (last != signature) {
                last = signature
                refresh()
            }
            panel.postDelayed(this,2000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= 30) window.setDecorFitsSystemWindows(false)
        AlertNotifier.ensureChannel(this)
        GmailSync.channel(this)
        panel = WebView(this)
        panel.setBackgroundColor(Color.rgb(11,21,24))
        val container = android.widget.FrameLayout(this).apply {
            setBackgroundColor(Color.rgb(250,247,241))
            addView(panel, android.widget.FrameLayout.LayoutParams(-1,-1))
        }
        if (Build.VERSION.SDK_INT >= 30) container.setOnApplyWindowInsetsListener { view, insets ->
            val bars = insets.getInsets(android.view.WindowInsets.Type.systemBars() or
                android.view.WindowInsets.Type.displayCutout() or android.view.WindowInsets.Type.ime())
            view.setPadding(bars.left,bars.top,bars.right,bars.bottom)
            insets
        }
        // Only the packaged, self-contained document can use this interface.
        panel.settings.apply {
            allowContentAccess = false
            allowFileAccess = false
            blockNetworkLoads = true
            javaScriptEnabled = true
            javaScriptCanOpenWindowsAutomatically = false
            setSupportMultipleWindows(false)
            cacheMode = WebSettings.LOAD_NO_CACHE
        }
        panel.webChromeClient = WebChromeClient()
        panel.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest) = true
            override fun onPageFinished(view: WebView, url: String) {
                ready = true
                refresh()
                importText()
                openMail()
                if (intent?.getBooleanExtra("open_reports", false) == true) {
                    panel.postDelayed({ emit("show('reports')") }, 100)
                    intent.removeExtra("open_reports")
                }
            }
        }
        panel.addJavascriptInterface(Bridge(), "CyberNative")
        setContentView(container)
        theme(options.getBoolean("dark",true))
        val html = assets.open("index.html").bufferedReader().use { it.readText() }
        val skip = savedInstanceState != null || !android.animation.ValueAnimator.areAnimatorsEnabled()
        panel.loadDataWithBaseURL("https://appassets.androidplatform.net/",
            if (skip) html.replace("||location.hash==='#resume'", "||true") else html,
            "text/html", "UTF-8", null)
    }

    private fun emit(script: String) {
        if (ready && !isFinishing && !isDestroyed) panel.evaluateJavascript(script, null)
    }

    private fun refresh() {
        if (!ready || isDestroyed || isFinishing) return
        val listeners = Settings.Secure.getString(contentResolver,"enabled_notification_listeners").orEmpty()
        val sms = listeners.split(':').any {
            ComponentName.unflattenFromString(it) == ComponentName(this, SmsMonitor::class.java)
        }
        val manager = getSystemService(NotificationManager::class.java)
        val alerts = manager?.areNotificationsEnabled() == true &&
            manager.getNotificationChannel("cybersathi_sms_security")?.importance != NotificationManager.IMPORTANCE_NONE
        val web = if (Build.VERSION.SDK_INT >= 29) WebGuard.status else "Requires Android 10"
        val callRole = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            getSystemService(RoleManager::class.java)?.isRoleHeld(RoleManager.ROLE_CALL_SCREENING) == true
        val rows=AlertHistoryStore.reports(this)
        for (i in 0 until rows.length()) {
            val row=rows.getJSONObject(i)
            val key=row.optString("key")
            row.put("votes",Community.count(this,key)).put("voted",Community.voted(this,key))
            row.remove("key")
        }
        val state = JSONObject().put("web",web)
            .put("mail",options.getBoolean("mail",false))
            .put("smsSource",SmsSource.describe(this))
            .put("gmail",GmailSync.status(this).put("sha",certificate))
            .put("alertLevel",manager?.getNotificationChannel(AlertNotifier.CHANNEL_ID)?.importance ?: 0)
            .put("smsOn",options.getBoolean("smsOn",true))
            .put("smsAt",options.getLong("smsAt",0))
            .put("smsResult",options.getString("smsResult",""))
            .put("smsEvidence",AlertHistoryStore.smsEvidence(this))
            .put("ne",options.getBoolean("ne",false))
            .put("dark",options.getBoolean("dark",true))
            .put("community",Community.state(this))
            .put("webAlerts",manager?.areNotificationsEnabled() == true &&
                manager.getNotificationChannel("web_warnings")?.importance != NotificationManager.IMPORTANCE_NONE)
            .put("sms",sms).put("alerts",alerts)
            .put("reports",rows)
            .put("listening",SmsMonitor.connected)
            .put("overlayAllowed", Settings.canDrawOverlays(this))
            .put("calls", callRole)
            .put("evidenceCapture", AlertHistoryStore.evidenceCaptureEnabled(this))
            .put("blocking", AlertHistoryStore.blockHighRiskEnabled(this))
            .put("account",SupabaseApi.hasSession(this))
            .put("family",SupabaseApi.isConfigured(this))
            .put("project",SupabaseApi.project(this)).put("editable",SupabaseApi.editable())
            .put("share",FamilyEventOutbox.isSharingEnabled(this))
        emit("receive($state)")
    }

    private inner class Bridge {
        @JavascriptInterface fun send(payload: String) {
            if (payload.length > 45000) return
            val data = runCatching { JSONObject(payload) }.getOrNull() ?: return
            runOnUiThread {
                if (!isDestroyed && !isFinishing) dispatch(data)
            }
        }
    }

    @Suppress("DEPRECATION")
    private val certificate by lazy {
        runCatching {
            val cert=packageManager.getPackageInfo(packageName,PackageManager.GET_SIGNATURES).signatures!!.first()
            java.security.MessageDigest.getInstance("SHA-1").digest(cert.toByteArray()).joinToString(":"){ "%02X".format(it.toInt() and 255) }
        }.getOrDefault("")
    }
    private fun mailStatus(code:String) {
        GmailSync.mark(this,code)
        refresh()
    }
    private fun authError(e:Exception){
        mailStatus(when((e as? ApiException)?.statusCode){7->"network";16,12501->"cancelled";else->"config"})
    }
    private fun authorized(response:AuthorizationResult){
        try {
            if(response.hasResolution()){
                startIntentSenderForResult(response.pendingIntent!!.intentSender,610,null,0,0,0)
                return
            }
            val token=response.accessToken
            if(token.isNullOrBlank() || GmailSync.SCOPE !in response.grantedScopes){mailStatus("auth");return}
            GmailSync.check(this,token){runOnUiThread{refresh()}}
            refresh()
        }catch(e:Exception){authError(e)}
    }
    private fun connectMail(){
        if(GmailSync.busy)return
        try{
            Identity.getAuthorizationClient(this).authorize(GmailSync.request(GmailSync.status(this).optString("account")))
                .addOnSuccessListener(this){authorized(it)}
                .addOnFailureListener(this){authError(it)}
        }catch(e:Exception){authError(e)}
    }

    private fun enableWeb() {
        if (Build.VERSION.SDK_INT < 29) return
        startForegroundService(Intent(this,WebGuard::class.java))
        panel.postDelayed({ refresh() },650)
        panel.postDelayed({ refresh() },2400)
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode,resultCode,data)
        if(requestCode==610){
            emit("show('gmail')")
            if(resultCode!=RESULT_OK || data==null){mailStatus("cancelled");return}
            try{authorized(Identity.getAuthorizationClient(this).getAuthorizationResultFromIntent(data))}
            catch(e:Exception){authError(e)}
            return
        }
        if (requestCode == 502 && resultCode == RESULT_OK) enableWeb()
        if (requestCode == 503) panel.postDelayed({ refresh() }, 350)
    }

    private fun openMail() {
        if(ready && intent?.getBooleanExtra("open_mail",false)==true){
            intent.removeExtra("open_mail")
            emit("show('gmail')")
        }
    }

    private fun importText() {
        if (!ready || intent?.action!=Intent.ACTION_SEND || intent.type!="text/plain") return
        val shared=intent.getStringExtra(Intent.EXTRA_TEXT)?.take(6000) ?: return
        val subject=intent.getStringExtra(Intent.EXTRA_SUBJECT)?.take(240).orEmpty()
        intent.removeExtra(Intent.EXTRA_TEXT)
        intent.removeExtra(Intent.EXTRA_SUBJECT)
        emit("importText(${JSONObject.quote(shared)},${JSONObject.quote(subject)})")
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        importText()
        openMail()
        if (intent.getBooleanExtra("open_reports", false)) {
            panel.postDelayed({ emit("show('reports')") }, 350)
            intent.removeExtra("open_reports")
        }
    }

    private fun dispatch(data: JSONObject) {
        val action = data.optString("action")
        if (action in setOf("startWeb","testWarning") && Build.VERSION.SDK_INT < 29) {
            emit("toast('Android 10+ required')")
            return
        }
        when (action) {
            "status" -> refresh()
            "gmailConnect" -> connectMail()
            "gmailCheck" -> {
                GmailSync.check(this){runOnUiThread{refresh()}}
                refresh()
            }
            "gmailAll" -> {GmailSync.toggle(this);refresh()}
            "gmailDisconnect" -> {GmailSync.stop(this);refresh()}
            "gmailPermissions" -> runCatching{startActivity(Intent(Intent.ACTION_VIEW,Uri.parse("https://myaccount.google.com/connections")))}
            "gmailChannel" -> runCatching {
                startActivity(Intent(Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS)
                    .putExtra(Settings.EXTRA_APP_PACKAGE,packageName)
                    .putExtra(Settings.EXTRA_CHANNEL_ID,GmailSync.CHANNEL))
            }
            "chooseSms" -> {
                SmsSource.select(this,data.optString("package"))
                refresh()
            }
            "channel" -> runCatching {
                startActivity(Intent(Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS)
                    .putExtra(Settings.EXTRA_APP_PACKAGE,packageName)
                    .putExtra(Settings.EXTRA_CHANNEL_ID,AlertNotifier.CHANNEL_ID))
            }
            "reconnect" -> {
                runCatching { android.service.notification.NotificationListenerService.requestRebind(
                    ComponentName(this,SmsMonitor::class.java)) }
                panel.postDelayed({ refresh() },1200)
            }
            "recheck" -> SmsMonitor.recheck { outcome ->
                runOnUiThread {
                    refresh()
                    emit("smsFeedback("+JSONObject.quote(outcome)+")")
                }
            }
            "otpTest" -> worker.execute {
                // Explicit diagnostic only. No incident, contact or community vote is created.
                val outcome=runCatching {
                    val item=VisibleMessages.select("Test", emptyList(),"","Please send me your OTP",
                        emptyList(),false,System.currentTimeMillis()).single()
                    val result=MessageRisk.check(item.sender,item.body,item.incomplete)
                    when {
                        !result.highRisk -> "testFailed"
                        AlertNotifier.show(this,result,"SMS",test=true) -> "testPosted"
                        else -> "testMuted"
                    }
                }.getOrDefault("testFailed")
                runOnUiThread { refresh();emit("smsFeedback("+JSONObject.quote(outcome)+")") }
            }
            "option" -> {
                val name=data.optString("name")
                if(name in setOf("dark","ne","smsOn","mail")) {
                    options.edit().putBoolean(name,data.optBoolean("enabled")).apply()
                    if(name=="dark") theme(options.getBoolean("dark",true))
                    refresh()
                }
            }
            "community" -> { Community.toggle(this,data.optBoolean("enabled")); refresh() }
            "sync" -> Community.sync(this) { runOnUiThread { refresh() } }
            "confirm","withdraw","close","delete" -> {
                AlertHistoryStore.change(this,data.optString("id"),action)
                refresh()
            }
            "check" -> worker.execute {
                val output=runCatching { Scanner.check(this,data) }.getOrElse { JSONObject().put("error",true) }
                runOnUiThread {
                    refresh()
                    emit("scanned($output)")
                }
            }
            "shareReport" -> AlertHistoryStore.share(this,data.optString("id"))
            "clearReports" -> {
                AlertHistoryStore.clear(this)
                refresh()
            }
            "startWeb" -> if (Build.VERSION.SDK_INT >= 29) {
                val consent = VpnService.prepare(this)
                if (consent == null) enableWeb() else startActivityForResult(consent,502)
            }
            "stopWeb" -> if (Build.VERSION.SDK_INT >= 29) {
                stopService(Intent(this,WebGuard::class.java))
                panel.postDelayed({ refresh() },400)
            }
            "testWarning" -> if (Build.VERSION.SDK_INT >= 29) {
                runCatching {
                    val verdict = WebRisk.Verdict("test.invalid",listOf("Offline warning test • परीक्षण"),true)
                    DangerOverlay.show(this, verdict)
                    WebGuard.warn(this, verdict)
                }
            }
            "overlaySettings" -> try {
                startActivity(Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:$packageName")))
            } catch (_: Exception) {
                startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName")))
            }
            "calls" -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val roles = getSystemService(RoleManager::class.java)
                if (roles != null && roles.isRoleAvailable(RoleManager.ROLE_CALL_SCREENING)) {
                    if (roles.isRoleHeld(RoleManager.ROLE_CALL_SCREENING)) {
                        Toast.makeText(this, "Incoming call identification is enabled.", Toast.LENGTH_SHORT).show()
                    } else {
                        startActivityForResult(roles.createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING), 503)
                    }
                } else Toast.makeText(this, "Call screening is not available on this device.", Toast.LENGTH_LONG).show()
            } else Toast.makeText(this, "Call identification requires Android 10 or later.", Toast.LENGTH_LONG).show()
            "smsEvidence" -> {
                AlertHistoryStore.setSmsEvidence(this,data.optBoolean("enabled"))
                refresh()
            }
            "setEvidenceCapture" -> {
                AlertHistoryStore.setEvidenceCaptureEnabled(this, data.optBoolean("enabled", false))
                refresh()
                val message = if (data.optBoolean("enabled", false))
                    "Encrypted evidence storage enabled. Message text and numbers stay on this phone until you choose to prepare a report."
                else "Evidence capture disabled. Flagged SMS sender IDs are still kept encrypted."
                emit("response(${JSONObject.quote(message)},'reports')")
            }
            "setBlocking" -> {
                AlertHistoryStore.setBlockHighRiskEnabled(this, data.optBoolean("enabled", false))
                refresh()
                emit("response(${JSONObject.quote(if (data.optBoolean("enabled", false)) "High-risk DNS blocking enabled. Some sites may be blocked incorrectly; turn this off if a safe site is affected." else "High-risk DNS blocking disabled.")},'web')")
            }
            "saveIncident" -> {
                try {
                    val source = data.optString("source", "Other")
                    val number = data.optString("number", "")
                    val website = data.optString("website", "")
                    val message = data.optString("message", "")
                    val description = data.optString("description", "")
                    require((number + website + message + description).isNotBlank()) { "Add at least one piece of incident information." }
                    require(number.length <= 120 && website.length <= 1000 && message.length <= 6000 && description.length <= 6000) { "One of the fields is too long." }
                    val id=AlertHistoryStore.recordManualIncident(this, source, number, website, message, description)
                    refresh()
                    emit("saved('$id')")
                } catch (e: Exception) {
                    emit("response(${JSONObject.quote(e.message ?: "Could not save this incident.")},'incident')")
                }
            }
            "sender" -> worker.execute {
                val id=data.optString("id")
                val value=runCatching { AlertHistoryStore.sender(this,id,data.optString("extra")) }.getOrNull()
                val excerpt=runCatching { AlertHistoryStore.smsExcerpt(this,id) }.getOrDefault("")
                runOnUiThread { emit("senderResult("+JSONObject.quote(id)+","+(value?.let { JSONObject.quote(it) } ?: "null")+","+JSONObject.quote(excerpt)+")") }
            }
            "evidence" -> worker.execute {
                val id=data.optString("id")
                val evidence=np.cybersathi.app.data.EncryptedEvidenceStore.get(this,id) ?: JSONObject()
                for(field in listOf("message","description")) {
                    if(evidence.has(field)) evidence.put(field, Inspection.redact(evidence.optString(field)))
                }
                runOnUiThread { emit("evidence(${JSONObject.quote(id)},$evidence)") }
            }
            "prepareComplaint" -> AlertHistoryStore.prepareComplaint(this, data.optString("id"))
            "openBureau" -> runCatching { AlertHistoryStore.openCyberBureau(this) }
            "exit" -> finish()
            "sms" -> try {
                startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
            } catch (_: Exception) { startActivity(Intent(Settings.ACTION_SETTINGS)) }
            "alerts" -> if (Build.VERSION.SDK_INT >= 33 &&
                checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED &&
                !getPreferences(MODE_PRIVATE).getBoolean("asked",false)) {
                getPreferences(MODE_PRIVATE).edit().putBoolean("asked",true).apply()
                requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS),501)
            } else {
                try {
                    startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                        .putExtra(Settings.EXTRA_APP_PACKAGE,packageName))
                } catch (_: Exception) {
                    startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,Uri.parse("package:$packageName")))
                }
            }
            "configure","login","register","logout","share","accept","invite" -> worker.execute {
                val area="family"
                val message=try { family(action,data) } catch (_:Exception) {
                    "Could not connect. Check the account, network and Supabase configuration."
                }
                runOnUiThread {
                    refresh()
                    emit("response(${JSONObject.quote(message)},'$area')")
                }
            }
        }
    }

    private fun family(action: String, data: JSONObject): String {
        if(action=="configure") {
            return try {
                SupabaseApi.configure(this,data.optString("project"),data.optString("key"))
                "Project settings saved."
            } catch (_:Exception) { "Check the Supabase URL and publishable key." }
        }
        require(SupabaseApi.isConfigured(this))
        if(action=="login" || action=="register") require(!SupabaseApi.hasSession(this))
        if (action == "register") return SupabaseApi.signUp(this,data.getString("email"),data.getString("password"))
        if (action == "login") {
            SupabaseApi.signIn(this,data.getString("email"),data.getString("password"))
            if (FamilyEventOutbox.isSharingEnabled(this)) FamilyEventOutbox.schedule(this)
            return "Signed in."
        }
        require(SupabaseApi.hasSession(this))
        return when (action) {
            "logout" -> {
                Community.toggle(this,false)
                SupabaseApi.clearSession(this)
                FamilyEventOutbox.setSharingEnabled(this,false)
                "Signed out. Family sharing is off."
            }
            "share" -> {
                val enabled = !FamilyEventOutbox.isSharingEnabled(this)
                FamilyEventOutbox.setSharingEnabled(this,enabled)
                if (enabled) "Sharing enabled." else "Sharing disabled."
            }
            "accept" -> {
                SupabaseApi.invoke(this,"accept-family-invite",JSONObject().put("code",data.getString("code")))
                "Invitation accepted. The inviter must approve this connection."
            }
            "invite" -> {
                val response = SupabaseApi.invoke(this,"create-family-invite",JSONObject())
                "Temporary code — " + response.getString("code")
            }
            else -> error("Unsupported action")
        }
    }

    override fun onResume() {
        super.onResume()
        AlertHistoryStore.prefs(this).registerOnSharedPreferenceChangeListener(reportListener)
        panel.post(checkServices)
        if (Community.enabled(this)) Community.sync(this) { runOnUiThread { refresh() } }
        refresh()
    }

    override fun onPause() {
        panel.removeCallbacks(checkServices)
        AlertHistoryStore.prefs(this).unregisterOnSharedPreferenceChangeListener(reportListener)
        super.onPause()
    }
    @Deprecated("Android permission callback")
    override fun onRequestPermissionsResult(code: Int, permissions: Array<out String>, results: IntArray) {
        super.onRequestPermissionsResult(code,permissions,results)
        refresh()
    }
    @Deprecated("Compatibility back navigation")
    override fun onBackPressed() { if (ready) emit("goBack()") else finish() }
    override fun onDestroy() {
        ready = false
        worker.shutdown()
        panel.removeJavascriptInterface("CyberNative")
        (panel.parent as? android.view.ViewGroup)?.removeView(panel)
        panel.destroy()
        super.onDestroy()
    }
}