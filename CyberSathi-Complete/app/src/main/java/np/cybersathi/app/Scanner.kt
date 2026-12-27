package np.cybersathi.app

import android.content.Context
import np.cybersathi.app.data.AlertHistoryStore as Store
import org.json.JSONObject
import com.example.digitalsathi.detection.RiskLevel

object Scanner {
    fun check(c:Context,data:JSONObject):JSONObject {
        val source=data.getString("source")
        require(source in listOf("Email","SMS","Web"))
        val text=data.getString("text").trim()
        require(text.length in 1..6000)
        val sender=data.optString("number").take(120).ifBlank {
            if (source=="Email") Regex("(?im)^From:[ \\t]*(.+)$").find(text)?.groupValues?.get(1)?.take(120).orEmpty()
            else ""
        }
        val subject=data.optString("subject").take(240)
        val key=Inspection.key(source,text)
        val match=Store.match(c,key)
        val response=JSONObject().put("source",source).put("votes",Community.count(c,key))
        if (source=="Web") {
            val web=WebRisk.assess(text)
            val dns=if(data.optBoolean("online")) LiveDns.lookup(web.domain) else "off"
            val feed=if(data.optBoolean("online")) WebIntel.lookup(text) else WebIntel.Result("off",0)
            response.put("feed",feed.status).put("entries",feed.size).put("root",WebRisk.root(web.domain))
            val notes=web.reasons.toMutableList()
            if(feed.status=="exact") notes.add("URL matches OpenPhish community feed")
            if(feed.status=="host") notes.add("Different URL on this host appears in OpenPhish")
            if (dns=="filtered") notes.add("Security DNS returned a blocking address")
            if (match) notes.add("Matches a previously reported pattern")
            val verdict=web.copy(alert=web.alert || dns=="filtered" || feed.status=="exact",reasons=notes)
            val risk=when {
                verdict.alert -> "high"
                notes.isNotEmpty() -> "review"
                feed.status=="unavailable" || dns in setOf("empty","missing","unavailable","skipped") -> "unknown"
                else -> "low"
            }
            response.put("risk",risk).put("domain",web.domain).put("dns",dns).put("details", notes.joinToString("\n"))
            if (verdict.alert || match || notes.isNotEmpty()) response.put("id",Store.recordWeb(c,verdict))
        } else {
            val base=if(source=="Email") Inspection.email(sender,subject,text,false) else MessageRisk.check(sender,text,false)
            val result=if(match) base.copy(risk=if(base.highRisk) base.risk else RiskLevel.MEDIUM,
                reasons=listOf("Matches a previously reported pattern")+base.reasons.filterNot { it.startsWith("No obvious") }) else base
            response.put("risk",when {
                result.highRisk -> "high"
                result.shouldWarn -> "review"
                result.incomplete -> "unknown"
                else -> "low"
            }).put("details",result.reasons.distinct().take(7).joinToString("\n"))
            if(result.shouldWarn) response.put("id",Store.record(c,result,sender,text,source,key))
        }
        return response
    }
}
