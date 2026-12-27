package np.cybersathi.app.monitor

import android.content.Context
import android.content.Intent
import android.provider.Telephony
import android.content.pm.PackageManager
import org.json.JSONArray
import org.json.JSONObject

/** Only Android's current default or an explicitly chosen SMS-capable receiver. */
object SmsSource {
    fun defaultApp(c:Context)=runCatching { Telephony.Sms.getDefaultSmsPackage(c) }.getOrNull().orEmpty()
    private fun candidates(c:Context)=runCatching {
        c.packageManager.queryBroadcastReceivers(Intent(Telephony.Sms.Intents.SMS_DELIVER_ACTION),PackageManager.MATCH_ALL)
            .map { it.activityInfo }.filter { it.enabled && it.permission=="android.permission.BROADCAST_SMS" }
            .distinctBy { it.packageName }
    }.getOrDefault(emptyList())
    fun source(c:Context):String {
        val manual=c.getSharedPreferences("cs_options",Context.MODE_PRIVATE).getString("smsPackage","").orEmpty()
        return manual.ifBlank { defaultApp(c) }
    }
    fun select(c:Context,value:String) {
        if(value.isEmpty() || candidates(c).any { it.packageName==value })
            c.getSharedPreferences("cs_options",Context.MODE_PRIVATE).edit().putString("smsPackage",value).apply()
    }
    fun describe(c:Context):JSONObject {
        val choices=JSONArray()
        for(entry in candidates(c)) {
            val label=runCatching { entry.applicationInfo.loadLabel(c.packageManager).toString() }.getOrDefault(entry.packageName)
            choices.put(JSONObject().put("id",entry.packageName).put("name",label))
        }
        return JSONObject().put("default",defaultApp(c)).put("apps",choices)
            .put("chosen",c.getSharedPreferences("cs_options",Context.MODE_PRIVATE).getString("smsPackage",""))
    }
}
