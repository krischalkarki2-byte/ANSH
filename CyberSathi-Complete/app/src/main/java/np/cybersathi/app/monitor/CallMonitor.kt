package np.cybersathi.app.monitor

import android.os.Build
import android.telecom.Call
import android.telecom.CallScreeningService
import np.cybersathi.app.data.AlertHistoryStore

/**
 * Optional Android call-screening integration.
 * It only records the incoming caller ID supplied by Android; it does not record call audio,
 * automatically label a call as spam, reject calls, or silence them.
 */
class CallMonitor : CallScreeningService() {
    override fun onScreenCall(callDetails: Call.Details) {
        try {
            val incoming = Build.VERSION.SDK_INT < Build.VERSION_CODES.Q ||
                callDetails.callDirection == Call.Details.DIRECTION_INCOMING
            if (incoming) {
                val number = callDetails.handle?.schemeSpecificPart
                    ?.takeIf { it.isNotBlank() }
                    ?: "Private or unavailable number"
                AlertHistoryStore.recordIncomingCall(applicationContext, number)
            }
        } catch (_: Exception) {
            // A call-screening service must always respond promptly, even if local logging fails.
        } finally {
            val allowCall = CallScreeningService.CallResponse.Builder()
                .setDisallowCall(false)
                .setRejectCall(false)
                .setSkipCallLog(false)
                .setSkipNotification(false)
                .build()
            respondToCall(callDetails, allowCall)
        }
    }
}
