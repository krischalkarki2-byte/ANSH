package np.cybersathi.app.alerts

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.app.Notification

import com.example.digitalsathi.detection.DetectionResult
import com.example.digitalsathi.detection.RiskLevel
import np.cybersathi.app.MainActivity
import np.cybersathi.app.R

object AlertNotifier {
    const val CHANNEL_ID = "cybersathi_sms_security"

    fun ensureChannel(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = context.getSystemService(NotificationManager::class.java)
            manager?.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    "CyberSathi message warnings",
                    NotificationManager.IMPORTANCE_HIGH
                ).apply {
                    description = "Warnings when an incoming message looks suspicious"
                    lockscreenVisibility = Notification.VISIBILITY_PRIVATE
                    setShowBadge(true)
                }
            )
        }
    }

    fun show(context: Context, result: DetectionResult, source:String, test:Boolean=false):Boolean {
        ensureChannel(context)
        val otp=np.cybersathi.app.OtpRisk.REQUEST in result.reasons
        val title = if(test) "CyberSathi • OTP warning test" else if(otp) "High risk • Someone is asking for your code" else when (result.risk) {
            RiskLevel.KNOWN_THREAT -> "CyberSathi: Known scam indicator"
            RiskLevel.HIGH -> "CyberSathi: High-risk $source"
            else -> "CyberSathi: Suspicious $source"
        }
        val reasons = result.reasons.take(3).joinToString("\n")
        val body = "सावधान! यो सन्देश ठगी हुन सक्छ। OTP, PIN वा पासवर्ड नदिनुहोस्।\n" +
            "Do not open unfamiliar links. Verify using a number you already trust."
        val expanded = if (reasons.isBlank()) body else "$body\n\nWhy it was flagged:\n$reasons"

        val notification = Notification.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_cybersathi)
            .setContentTitle(title)
            .setContentText(if(otp) "Do not share your OTP. ओटीपी कसैलाई नदिनुहोस्।" else "यो सन्देश शंकास्पद देखिएको छ। विवरण जाँच गर्नुहोस्।")
            .setStyle(Notification.BigTextStyle().bigText(expanded))
            .setPriority(Notification.PRIORITY_HIGH)
            .setCategory(Notification.CATEGORY_ERROR)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setAutoCancel(true)
            .setContentIntent(openApp(context))
            .build()

        return notifySafely(context, notification, if(test) 91003 else nextId())
    }

    fun showIncomplete(context: Context) {
        ensureChannel(context)
        val notification = Notification.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_cybersathi)
            .setContentTitle("CyberSathi could not fully inspect this SMS")
            .setContentText("Some message content is hidden or incomplete. Do not assume it is safe.")
            .setStyle(
                Notification.BigTextStyle().bigText(
                    "Android or the messaging app did not provide the full SMS notification. " +
                        "CyberSathi cannot classify it. Be careful with links and requests for OTPs, money or passwords."
                )
            )
            .setPriority(Notification.PRIORITY_DEFAULT)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setAutoCancel(true)
            .setContentIntent(openApp(context))
            .build()
        notifySafely(context, notification, INCOMPLETE_ID)
    }

    fun showProtectionInactive(context: Context) {
        ensureChannel(context)
        val notification = Notification.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_cybersathi)
            .setContentTitle("CyberSathi message protection disconnected")
            .setContentText("Open CyberSathi and check Notification Access.")
            .setPriority(Notification.PRIORITY_DEFAULT)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setAutoCancel(true)
            .setContentIntent(openApp(context))
            .build()
        notifySafely(context, notification, INACTIVE_ID)
    }

    private fun openApp(context: Context): PendingIntent {
        val intent = Intent(context, MainActivity::class.java).putExtra("open_reports",true)
            .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        return PendingIntent.getActivity(
            context,
            10,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
    }

    private fun notifySafely(context: Context, notification: android.app.Notification, id: Int):Boolean {
        try {
            val manager=context.getSystemService(NotificationManager::class.java) ?: return false
            if(!manager.areNotificationsEnabled() ||
                manager.getNotificationChannel(CHANNEL_ID)?.importance==NotificationManager.IMPORTANCE_NONE)return false
            manager.notify(id,notification)
            return true
        } catch (_: SecurityException) {
            return false
        }
    }

    private fun nextId(): Int = (System.currentTimeMillis() % Int.MAX_VALUE).toInt()

    private const val INCOMPLETE_ID = 91001
    private const val INACTIVE_ID = 91002
}
