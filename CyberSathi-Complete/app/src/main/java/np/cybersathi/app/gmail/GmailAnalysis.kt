package np.cybersathi.app.gmail

import com.example.digitalsathi.detection.*
import np.cybersathi.app.*
import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64

/** Parse only the Gmail API response. No WebView, network loads or attachment fetches. */
object GmailAnalysis {
    data class Review(val status:JSONObject,val result:DetectionResult)
    private val address=Regex("""(?i)^[^@\s<>,;"]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+)$""")
    private fun domain(raw:String):String {
        val addr=if('<' in raw) {
            if(raw.count{it=='<'}!=1 || !raw.endsWith(">"))return ""
            raw.substringAfter('<').dropLast(1)
        } else raw
        return address.matchEntire(addr.trim())?.groupValues?.get(1)?.lowercase().orEmpty()
    }
    fun review(message:JSONObject, htmlText:(String)->String):Review {
        val payload=message.optJSONObject("payload")?:JSONObject()
        val headers=payload.optJSONArray("headers")?:JSONArray()
        fun values(key:String)=(0 until headers.length()).mapNotNull {
            val h=headers.optJSONObject(it)
            if(h?.optString("name").equals(key,true))
                h?.optString("value")?.take(4096)?.replace(Regex("""[\r\n]+""")," ")?.trim()
            else null
        }
        val from=values("From").singleOrNull().orEmpty()
        val origin=domain(from)
        val reply=domain(values("Reply-To").singleOrNull().orEmpty())
        val subject=values("Subject").firstOrNull().orEmpty().take(400)
        // Never promote a pass to proof of identity. Use only the first result,
        // and reject ambiguous duplicate Google headers or mismatched From domains.
        val results=values("Authentication-Results").map{it.lowercase()}
        val auth=results.firstOrNull()?.takeIf{it.startsWith("mx.google.com;") &&
            results.count{v->v.startsWith("mx.google.com;")}==1}.orEmpty()
            .replace(Regex("""\([^()]*\)""")," ")
        fun field(key:String):String {
            val part=auth.split(';').map{it.trim()}.filter{it.startsWith("$key=")}.singleOrNull() ?: return "unknown"
            val value=part.substringAfter('=').takeWhile { it.isLetter() }
            if(key=="dmarc" && value=="pass"){
                val match=Regex("""\bheader\.from=([a-z0-9.-]+)(?:\s|$)""").find(part)
                if(origin.isBlank() || match?.groupValues?.get(1)!=origin)return "unknown"
            }
            return when(value){"pass"->"pass";"fail","softfail"->"fail";else->"unknown"}
        }
        val dmarc=field("dmarc")
        val spf=field("spf")
        val dkim=field("dkim")
        var partial=message.optBoolean("limited")
        var dangerous=false
        var parts=0
        val plain=StringBuilder()
        val rich=StringBuilder()
        val targets=linkedSetOf<String>()
        fun read(p:JSONObject,depth:Int){
            if(++parts>60 || depth>10){partial=true;return}
            val file=p.optString("filename")
            if(file.isNotBlank()) {
                if(Regex("""(?i)\.(exe|scr|apk|bat|vbs|js|cmd|iso|docm|xlsm)\s*$""").containsMatchIn(file))dangerous=true
                return
            }
            val mime=p.optString("mimeType").lowercase()
            if(mime=="text/plain" || mime=="text/html"){
                val data=p.optJSONObject("body")?.optString("data").orEmpty()
                if(data.isEmpty()){partial=true;return}
                val decoded=runCatching { String(Base64.getUrlDecoder().decode(data.take(64000)),Charsets.UTF_8) }.getOrNull()
                if(decoded==null){partial=true;return}
                if(data.length>64000 || '\uFFFD' in decoded)partial=true
                if(mime=="text/plain")plain.appendLine(decoded) else {
                    Regex("""(?i)\bhref\s*=\s*["']?(https?://[^\s"'<>]+)""").findAll(decoded).take(20).forEach {
                        if(targets.size<20)targets.add(it.groupValues[1].take(500))
                    }
                    rich.appendLine(htmlText(decoded))
                }
            }
            val children=p.optJSONArray("parts")?:return
            for(i in 0 until minOf(60,children.length()))read(children.getJSONObject(i),depth+1)
            if(children.length()>60)partial=true
        }
        read(payload,0)
        if(plain.isBlank() && rich.isBlank()){partial=true;plain.append(message.optString("snippet"))}
        val content=listOf(plain.toString().trim(),rich.toString().trim()).distinct().filter{it.isNotEmpty()}
        val visible=content.joinToString("\n")
        if(visible.length>5500)partial=true
        val flags=mutableListOf<String>()
        if(dmarc=="fail")flags.add("DMARC failed for this email")
        if(spf=="fail" && dkim=="fail" && dmarc!="pass")flags.add("SPF and DKIM both failed")
        if(reply.isNotEmpty() && origin.isNotEmpty() && reply!=origin)flags.add("From and Reply-To use different domains")
        if(dangerous)flags.add("Potentially executable attachment or download")
        if(origin.isNotEmpty() && runCatching{WebRisk.assess(origin).alert}.getOrDefault(false)) flags.add("Sender domain has phishing indicators")
        val riskyTarget=targets.any{runCatching{WebRisk.assess(it).alert}.getOrDefault(false)}
        if(riskyTarget)flags.add("Suspicious link in the HTML email")
        val base=MessageRisk.check(from,"$subject\n"+visible.take(5500),partial)
        val otp=content.any{OtpRisk.reason(it.take(6000))==OtpRisk.REQUEST}
        if(otp)flags.add(0,OtpRisk.REQUEST)
        val risk=when{
            base.highRisk || otp || riskyTarget || dangerous -> RiskLevel.HIGH
            flags.isNotEmpty() || base.shouldWarn -> RiskLevel.MEDIUM
            partial -> RiskLevel.UNKNOWN
            else -> base.risk
        }
        val reasons=(flags + base.reasons.filterNot{it.startsWith("Sender is outside") || it.startsWith("No obvious")}).distinct()
        val result=base.copy(risk=risk,reasons=reasons,incomplete=partial)
        val band=when{result.highRisk->"high";result.shouldWarn->"review";risk==RiskLevel.LOW->"low";else->"unknown"}
        return Review(JSONObject().put("time",message.optLong("internalDate")).put("domain",origin)
            .put("dmarc",dmarc).put("spf",spf).put("dkim",dkim).put("risk",band)
            .put("partial",partial).put("reasons",JSONArray(reasons.take(4))),result)
    }
}
