package np.cybersathi.app.data

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.text.format.DateFormat
import android.widget.Toast
import com.example.digitalsathi.detection.DetectionResult
import np.cybersathi.app.*
import org.json.JSONArray
import org.json.JSONObject
import java.util.Date
import java.util.UUID

object AlertHistoryStore {
    const val PREFS = "cybersathi_local_alerts"
    private const val SETTINGS = "cybersathi_report_settings"
    private const val CYBER_BUREAU_EMAIL = "cyberbureau@nepalpolice.gov.np"
    private const val CYBER_BUREAU_URL = "https://cyberbureau.nepalpolice.gov.np/report-cyber-crime/"

    fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun evidenceCaptureEnabled(context: Context): Boolean =
        context.getSharedPreferences(SETTINGS, Context.MODE_PRIVATE).getBoolean("save_evidence", false)

    // Preserve an existing explicit opt-out. SMS excerpts are controlled separately from call and email evidence.
    fun smsEvidence(context:Context):Boolean {
        val settings=context.getSharedPreferences(SETTINGS,Context.MODE_PRIVATE)
        return settings.getBoolean("sms_excerpt",settings.getBoolean("save_evidence",true))
    }
    fun setSmsEvidence(context:Context,enabled:Boolean){
        context.getSharedPreferences(SETTINGS,Context.MODE_PRIVATE).edit().putBoolean("sms_excerpt",enabled).apply()
    }

    fun setEvidenceCaptureEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(SETTINGS, Context.MODE_PRIVATE).edit()
            .putBoolean("sms_excerpt",smsEvidence(context)).putBoolean("save_evidence", enabled).apply()
    }

    fun blockHighRiskEnabled(context: Context): Boolean =
        context.getSharedPreferences(SETTINGS, Context.MODE_PRIVATE).getBoolean("block_high_risk", false)

    fun setBlockHighRiskEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(SETTINGS, Context.MODE_PRIVATE).edit()
            .putBoolean("block_high_risk", enabled).apply()
    }

    fun reports(context: Context): JSONArray {
        val store = prefs(context)
        val saved = store.getString("reports", null)
        if (saved != null) return runCatching { JSONArray(saved) }.getOrDefault(JSONArray())
        val time = store.getLong("last_at", 0L)
        if (time == 0L) return JSONArray()
        return JSONArray().put(
            JSONObject().put("id", "legacy-$time").put("time", time).put("source", "SMS")
                .put("title", store.getString("last_risk", "Warning"))
                .put("details", store.getString("last_reasons", ""))
        )
    }

    private var snapshot:String?=null
    private var confirmed=emptySet<String>()
    @Synchronized fun match(c:Context,key:String):Boolean {
        if (key.isBlank()) return false
        val saved=prefs(c).getString("reports",null)
        if (saved!=snapshot) {
            val rows=reports(c)
            confirmed=(0 until rows.length()).map { rows.getJSONObject(it) }
                .filter { it.optBoolean("confirmed") }.map { it.optString("key") }.toSet()
            snapshot=saved
        }
        return key in confirmed || Community.count(c,key)>=2
    }

    @Synchronized
    private fun add(context:Context,event:JSONObject,evidence:JSONObject?=null):String {
        val rows=Grouping.merge(reports(context),event,System.currentTimeMillis())
        val id=event.getString("id")
        if (evidence!=null) {
            // Keep manually added notes and the first captured sender on repeated alerts.
            val old=EncryptedEvidenceStore.get(context,id) ?: JSONObject()
            evidence.keys().forEach { field ->
                val v=evidence.optString(field)
                if(field=="number" && event.optString("source")=="SMS" && v.isNotBlank())
                    old.put(field,SmsSender.merge(old.optString(field),v))
                else if (v.isNotBlank() && (old.optString(field).isBlank() || event.optBoolean("manual")))
                    old.put(field,v)
            }
            if (old.length()>0) runCatching { EncryptedEvidenceStore.put(context,id,old) }
                .onFailure { event.put("storageError",true) }
        }
        while (rows.length()>200) {
            val removed=rows.remove(rows.length()-1) as JSONObject
            EncryptedEvidenceStore.remove(context,removed.optString("id"))
        }
        prefs(context).edit().putString("reports",rows.toString()).apply()
        return id
    }

    @Synchronized fun change(c:Context,id:String,action:String) {
        val rows=reports(c)
        for (i in 0 until rows.length()) {
            val row=rows.getJSONObject(i)
            if (row.optString("id")!=id) continue
            when(action) {
                "delete" -> { rows.remove(i); EncryptedEvidenceStore.remove(c,id) }
                "close" -> row.put("closed",!row.optBoolean("closed"))
                "confirm","withdraw" -> {
                    val confirm=action=="confirm"
                    row.put("confirmed",confirm)
                    if(row.optBoolean("eligible")) Community.vote(c,row.optString("key"),confirm)
                }
            }
            prefs(c).edit().putString("reports",rows.toString()).apply()
            break
        }
    }

    // Never place Gmail-derived fingerprints, addresses or excerpts on the community feed.
    @Synchronized fun recordPrivateMail(c:Context,id:String,result:DetectionResult) {
        val key=Inspection.privateMailKey(id)
        if(Grouping.find(reports(c),key)!=null)return
        add(c,JSONObject().put("source","Email").put("title","Private Gmail alert")
            .put("risk",if(result.highRisk)"high" else "review").put("key",key)
            .put("eligible",false).put("details",result.reasons.take(5).joinToString("\n")))
    }

    fun record(context:Context,result:DetectionResult,sender:String,message:String,source:String,key:String):String {
        val privateSender=if (source=="Email" && '@' !in sender) Inspection.redact(sender) else sender
        val retain=if(source=="SMS") smsEvidence(context) else evidenceCaptureEnabled(context)
        val evidence=if(retain) JSONObject()
            .put("number",privateSender.take(120)).put("message",Inspection.redact(message))
            else if(source=="SMS" && sender.isNotBlank()) JSONObject().put("number",sender.take(120))
            else null
        val title=if(result.highRisk) "High-risk message" else "Suspicious message"
        return add(context,JSONObject().put("source",source).put("title",title)
            .put("risk",if(result.highRisk) "high" else "review").put("key",key)
            .put("eligible",message.trim().length>=20 && !result.incomplete)
            .put("details",result.reasons.take(6).joinToString("\n")),evidence)
    }

    @Synchronized fun smsExcerpt(context:Context,id:String):String {
        val rows=reports(context)
        if((0 until rows.length()).none {
            val row=rows.getJSONObject(it)
            row.optString("id")==id && row.optString("source")=="SMS"
        })return ""
        return Inspection.redact(EncryptedEvidenceStore.get(context,id)?.optString("message").orEmpty())
    }

    fun recordWeb(context:Context,result:WebRisk.Verdict):String =
        add(context,JSONObject().put("source","Web").put("title","Possible phishing domain")
            .put("risk",if(result.alert) "high" else "review").put("domain",result.domain)
            .put("key",Inspection.domainKey(result.domain)).put("eligible",true)
            .put("details",result.reasons.joinToString("\n")))

    @Synchronized fun sender(c:Context,id:String,extra:String):String {
        val rows=reports(c)
        require((0 until rows.length()).any {
            val row=rows.getJSONObject(it)
            row.optString("id")==id && row.optString("source")=="SMS"
        })
        val data=EncryptedEvidenceStore.get(c,id) ?: JSONObject()
        if(extra.isNotBlank()){
            data.put("number",SmsSender.merge(data.optString("number"),extra))
            EncryptedEvidenceStore.put(c,id,data)
        }
        return data.optString("number")
    }

    fun recordIncomingCall(context:Context,number:String) {
        val key=Inspection.key("Call","",number)
        val repeated=match(context,key)
        val evidence=if(evidenceCaptureEnabled(context)) JSONObject().put("number",number.take(80)) else null
        add(context,JSONObject().put("source","Call").put("key",key)
            .put("risk",if(repeated) "review" else "info")
            .put("title",if(repeated) "Previously reported caller" else "Incoming call")
            .put("details",if(repeated) "Matches a previous report on this device" else "Caller ID only. Call audio was not inspected."),evidence)
    }

    fun recordManualIncident(context:Context,source:String,number:String,website:String,message:String,description:String):String {
        val kind=source.takeIf { it in setOf("Call","SMS","Email","Web","Other") } ?: "Other"
        val domain=if(website.isNotBlank()) WebRisk.assess(website).domain else ""
        require(kind!="Web" || domain.isNotEmpty())
        val key=Inspection.key(kind,if(kind=="Web") domain else message.ifBlank { description },number)
        val eligible=kind=="Web" || (kind in setOf("SMS","Email") && message.trim().length>=20)
        val evidence=JSONObject().put("number",number.take(120)).put("website",domain)
            .put("message",Inspection.redact(message)).put("description",Inspection.redact(description))
        val row=JSONObject().put("source",kind).put("title","User-reported incident")
            .put("risk","review").put("confirmed",true).put("manual",true)
            .put("eligible",eligible).put("key",key).put("domain",domain)
            .put("details","Reported by you. Verify independently.")
        val id=add(context,row,evidence)
        if (eligible) Community.vote(context,key,true)
        return id
    }

    @Synchronized
    fun clear(context: Context) {
        EncryptedEvidenceStore.clear(context)
        context.getSharedPreferences("cs_options",Context.MODE_PRIVATE).edit().remove("smsAt").remove("smsResult").apply()
        prefs(context).edit().clear().apply()
    }

    fun share(context: Context, reportId: String) {
        val event = findEvent(context, reportId) ?: return
        val whenSeen = formattedDate(context, event.getLong("time"))
        val body = listOf(
            "CyberSathi · ${event.optString("source")}", whenSeen,
            event.optString("title"), event.optString("details"),
            "Automated warning. Please verify independently."
        ).joinToString("\n")
        val send = Intent(Intent.ACTION_SEND).setType("text/plain")
            .putExtra(Intent.EXTRA_TEXT, body)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        context.startActivity(Intent.createChooser(send, "Share warning summary").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }

    /** Opens a reviewable email draft. It never sends or files a complaint automatically. */
    fun prepareComplaint(context: Context, reportId: String) {
        val event = findEvent(context, reportId) ?: run {
            Toast.makeText(context, "Report not found.", Toast.LENGTH_SHORT).show()
            return
        }
        val id = event.optString("id")
        val evidence = EncryptedEvidenceStore.get(context, id)
        val source = event.optString("source", "Other")
        val subject = "Cyber incident report draft – ${event.optString("title", "CyberSathi report")}".take(150)
        val number = evidence?.optString("number").orEmpty().ifBlank { "Not captured / not provided" }
        val website = evidence?.optString("website").orEmpty().ifBlank { event.optString("domain").ifBlank { "Not captured / not provided" } }
        val message = evidence?.optString("message").orEmpty()
        val description = evidence?.optString("description").orEmpty()
        val safeMessage = Inspection.redact(message)

        val body = buildString {
            appendLine("To: Nepal Police, Central Cyber Bureau")
            appendLine("Incident summary prepared with CyberSathi")
            appendLine("Date/time observed: ${formattedDate(context, event.getLong("time"))}")
            appendLine("First observed: ${formattedDate(context,event.optLong("first", event.getLong("time")))}")
            appendLine("Occurrences on device: ${event.optInt("count",1)}")
            appendLine("Incident type: $source")
            appendLine("CyberSathi report title: ${event.optString("title")}")
            appendLine()
            if(source=="SMS") appendLine(SmsSender.complaint(evidence?.optString("number").orEmpty()))
            else appendLine("Phone number / sender ID: $number")
            appendLine("Website / domain: $website")
            appendLine()
            appendLine("Message content (where available; likely code values are redacted):")
            appendLine(safeMessage.ifBlank { "Not captured. Add the message text or refer to the attached original screenshot." })
            appendLine()
            appendLine("What happened (user-provided details):")
            appendLine(Inspection.redact(description).ifBlank { "Please add a factual account of what happened, what the caller/message asked you to do, and whether any money or account access was lost." })
            appendLine()
            appendLine("CyberSathi's automated notes (not proof of a crime):")
            appendLine(event.optString("details", "No additional notes."))
            appendLine()
            appendLine("Evidence checklist before sending:")
            appendLine("• Select the appropriate current application form from the official Cyber Bureau page.")
            appendLine("• Attach clear, unedited screenshots and the relevant website/profile/message URLs.")
            appendLine("• Attach the identity document required by the Bureau. For a child applicant, check the Bureau's current birth-registration requirement and involve a parent/guardian or trusted adult.")
            appendLine("• Review every detail and remove anything inaccurate. A number/domain match or an automated warning does not prove who contacted you or that an offence occurred.")
            appendLine()
            appendLine("Official instructions and forms: $CYBER_BUREAU_URL")
            appendLine("Cyber Bureau email: $CYBER_BUREAU_EMAIL")
            appendLine()
            appendLine("This is a draft only. CyberSathi has not submitted this complaint. Sending is your decision after review and after attaching required evidence.")
        }

        val mailUri = Uri.parse("mailto:$CYBER_BUREAU_EMAIL?subject="+Uri.encode(subject)+"&body="+Uri.encode(body))
        val intent = Intent(Intent.ACTION_SENDTO, mailUri).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        try {
            context.startActivity(Intent.createChooser(intent, "Review email to Nepal Police Cyber Bureau").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        } catch (_: Exception) {
            Toast.makeText(context, "No email app found. Opening the official complaint instructions.", Toast.LENGTH_LONG).show()
            runCatching {
                context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(CYBER_BUREAU_URL)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            }
        }
    }

    fun openCyberBureau(context: Context) {
        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(CYBER_BUREAU_URL)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }

    private fun findEvent(context: Context, reportId: String): JSONObject? {
        val list = reports(context)
        return (0 until list.length()).map { list.optJSONObject(it) }
            .filterNotNull().firstOrNull { it.optString("id") == reportId }
    }

    private fun formattedDate(context: Context, timestamp: Long): String {
        val date = Date(timestamp)
        return DateFormat.getMediumDateFormat(context).format(date) + " " + DateFormat.getTimeFormat(context).format(date)
    }

}
