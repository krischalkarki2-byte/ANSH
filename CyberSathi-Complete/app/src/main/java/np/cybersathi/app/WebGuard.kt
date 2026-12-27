package np.cybersathi.app

import android.app.*
import np.cybersathi.app.data.AlertHistoryStore
import android.content.Intent
import android.net.*
import android.os.*
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.Executor
import java.util.concurrent.Executors

@android.annotation.TargetApi(29)
class WebGuard : VpnService() {
    companion object {
        const val WARN = "web_warnings"
        const val STOP = "np.cybersathi.app.STOP_WEB"
        @Volatile var status = "Off"
        fun warn(context: android.content.Context, verdict: WebRisk.Verdict) {
            val manager = context.getSystemService(NotificationManager::class.java) ?: return
            manager.createNotificationChannel(NotificationChannel(WARN,"Website warnings",NotificationManager.IMPORTANCE_HIGH))
            val message = verdict.domain + " • " + verdict.reasons.first() + " Close the page."
            val open = PendingIntent.getActivity(context,603,
                Intent(context,MainActivity::class.java).putExtra("open_reports",true).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
            val notification = Notification.Builder(context,WARN)
                .setContentIntent(open)
                .setSmallIcon(R.drawable.ic_cybersathi)
                .setContentTitle("Possible phishing website")
                .setContentText(message)
                .setStyle(Notification.BigTextStyle().bigText(message))
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setAutoCancel(true)
                .build()
            manager.notify(603,notification)
        }
    }

    private var tunnel: ParcelFileDescriptor? = null
    private val reader = Executors.newSingleThreadExecutor()
    private val callbacks = Executor { it.run() }
    private var previous = ""
    private var lastTime = 0L
    @Volatile private var upstream: Network? = null
    @Volatile private var closed = false
    private val networks = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            upstream = network
            if (!closed) status = "On"
        }
        override fun onLost(network: Network) {
            if (upstream == network) {
                upstream = null
                if (!closed) status = "Waiting for network"
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP) {
            stopSelf()
            return START_NOT_STICKY
        }
        if (tunnel != null) return START_NOT_STICKY
        val manager = getSystemService(NotificationManager::class.java)!!
        manager.createNotificationChannel(NotificationChannel("dns","Web protection",NotificationManager.IMPORTANCE_LOW))
        val stop = PendingIntent.getService(this,1,Intent(this,WebGuard::class.java).setAction(STOP),PendingIntent.FLAG_IMMUTABLE)
        val notification = Notification.Builder(this,"dns").setSmallIcon(R.drawable.ic_cybersathi)
            .setContentTitle("CyberSathi web protection")
            .setContentText("Checking supported DNS lookups on this device")
            .setOngoing(true).addAction(Notification.Action.Builder(null,"Stop",stop).build()).build()
        startForeground(602,notification)
        try {
            status = "Waiting for network"
            val request = NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build()
            getSystemService(ConnectivityManager::class.java)!!.requestNetwork(request,networks)
            val descriptor = Builder().setSession("CyberSathi DNS checks")
                .addAddress("10.71.255.1",32).addDnsServer("10.71.255.2")
                .addRoute("10.71.255.2",32).allowFamily(android.system.OsConstants.AF_INET6)
                .setBlocking(true).setMtu(32768).establish() ?: error("VPN consent required")
            tunnel = descriptor
            reader.execute { pump(descriptor) }
        } catch (_: Exception) { stopSelf() }
        return START_NOT_STICKY
    }

    private fun pump(descriptor: ParcelFileDescriptor) {
        val input = FileInputStream(descriptor.fileDescriptor)
        val output = FileOutputStream(descriptor.fileDescriptor)
        val bytes = ByteArray(32768)
        try {
            while (!closed) {
                val length = input.read(bytes)
                if (length < 0) break
                val question = DnsPacket.parse(bytes, length) ?: continue
                fun reply(answer: ByteArray?) {
                    if (!closed) synchronized(output) {
                        runCatching { output.write(question.response(answer)) }
                    }
                }

                if (!question.domain.matches(Regex("[a-zA-Z0-9.-]+"))) {
                    forward(question, ::reply)
                    continue
                }

                val base = runCatching { WebRisk.assess(question.domain) }.getOrNull()
                val matched = base != null && AlertHistoryStore.match(this,Inspection.domainKey(base.domain))
                if (base != null && (base.alert || matched)) {
                    val verdict=if (matched) base.copy(reasons=listOf("Matches a previously reported pattern")+base.reasons) else base
                    val now = SystemClock.elapsedRealtime()
                    if (previous != verdict.domain || now - lastTime > 2500) {
                        previous = verdict.domain
                        lastTime = now
                        AlertHistoryStore.recordWeb(this, verdict)
                        runCatching { DangerOverlay.show(this, verdict) }
                        runCatching { warn(this, verdict) }
                    }
                    if (base.alert && AlertHistoryStore.blockHighRiskEnabled(this)) {
                        // Reply with DNS SERVFAIL so a fresh connection cannot resolve this flagged domain.
                        reply(null)
                        continue
                    }
                }
                forward(question, ::reply)
            }
        } catch (_: java.io.IOException) {
            // Closing the VPN releases the blocking read.
        } finally {
            if (!closed) stopSelf()
        }
    }

    private fun forward(question: DnsPacket, reply: (ByteArray?) -> Unit) {
        val network = upstream
        if (network == null) {
            reply(null)
            return
        }
        try {
            DnsResolver.getInstance().rawQuery(
                network,
                question.query,
                DnsResolver.FLAG_EMPTY,
                callbacks,
                null,
                object : DnsResolver.Callback<ByteArray> {
                    override fun onAnswer(answer: ByteArray, rcode: Int) = reply(answer)
                    override fun onError(error: DnsResolver.DnsException) = reply(null)
                }
            )
        } catch (_: Exception) {
            reply(null)
        }
    }

    override fun onDestroy() {
        closed = true
        runCatching { getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(networks) }
        runCatching { tunnel?.close() }
        reader.shutdownNow()
        DangerOverlay.dismiss(this)
        status = "Off"
        super.onDestroy()
    }
}
