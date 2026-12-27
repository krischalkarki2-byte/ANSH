package np.cybersathi.app

import com.example.digitalsathi.detection.*
import org.json.JSONObject
import java.net.URL
import java.security.MessageDigest
import java.text.Normalizer
import javax.net.ssl.HttpsURLConnection

object Inspection {
    private val bank = Regex("""\b(?:bank(?: account)? (?:ko )?(?:details?|info(?:rmation)?|credentials?)|account (?:number|no|details?)|(?:credit |debit |atm )?card (?:number|details?|info(?:rmation)?)|atm ko details|cvv|cvc|otp|pin|mpin|password|passcode|khata (?:number|ko details))\b|(?:बैंक|खाता|कार्ड)(?:को)?\s*(?:विवरण|नम्बर|जानकारी)|गोप्य कोड|ओटीपी|पिन|पासवर्ड""")
    private val ask = Regex("""\b(?:send|share|give|provide|tell|reply with|confirm|enter|submit|supply|forward|need|patha\w*|dinu\w*|deu|bhana)\b|पठा|दिनु|बताउ|भन्नु|भर्नु""")
    private val advice = Regex("""\b(?:never|do not|don't|dont|will not|avoid|won't|nobody|napathau\w*|nadinu\w*|nagar\w*|nahos)\b|नपठा|नदिनु|नगर्नु|नभन्नु|नबताउ""")
    private fun clean(value:String) = Normalizer.normalize(value, Normalizer.Form.NFKC)
        .lowercase().replace(Regex("""\p{Cf}"""), "").replace('’','\'').replace(Regex("""\s+""")," ").trim()

    fun requestsSecrets(text:String):Boolean = clean(text).split(Regex("""[.?!;।]|,\s*(?:but|however)\s+""")).any {
        bank.containsMatchIn(it) && ask.containsMatchIn(it) && !advice.containsMatchIn(it) &&
            !Regex("""\b(?:we (?:have )?sent|we (?:will )?send|we (?:will )?never|no need to|did not|not to|will be sent|not share|magdaina)\b|माग्दैन""").containsMatchIn(it)
    }

    fun redact(value:String) = ScamDetector.maskSensitive(value.take(6000)
        .replace(Regex("""\p{Cf}"""),"")
        .replace(Regex("""\p{Nd}(?:[. _-]?\p{Nd}){2,}+"""),"••••"))
        .replace(Regex("""\p{Nd}(?:[ \-]?\p{Nd}){2,}"""),"••••")

    private const val hex="0123456789abcdef"
    fun privateMailKey(id:String)=hash("private-gmail|$id")
    fun domainKey(domain:String) = hash("cs1|Web|$domain")
    private fun hash(value:String) = MessageDigest.getInstance("SHA-256").digest(value.toByteArray())
        .let { bytes -> buildString(64) {
            bytes.forEach { b -> append(hex[(b.toInt() ushr 4) and 15]); append(hex[b.toInt() and 15]) }
        } }

    // Group across senders without disclosing their addresses or recipient-specific codes.
    fun key(source:String, body:String, sender:String = ""):String {
        val token = when(source) {
            "Web" -> WebRisk.assess(body).domain
            "Call" -> sender.filter(Char::isDigit).let { if (it.length==13) it.removePrefix("977") else it }.takeIf { it.length >= 7 } ?: return ""
            else -> clean(body).replace(Regex("""\p{Nd}{3,}"""),"#").ifBlank { return "" }
        }
        return hash("cs1|$source|$token")
    }

    fun email(sender:String, subject:String, body:String, partial:Boolean):DetectionResult {
        val lines = body.replace("\r","").split("\n\n",limit=2)
        val headers = lines[0].replace(Regex("""\n[ \t]+""")," ")
        fun header(name:String) = Regex("(?im)^$name:[ \\t]*(.*)$").find(headers)?.groupValues?.get(1).orEmpty().trim()
        fun domain(field:String) = Regex("""(?i)@([a-z0-9.-]+\.[a-z]{2,})\b""").findAll(field).lastOrNull()?.groupValues?.get(1)?.lowercase()
        val from = sender.ifBlank { header("From") }
        val origin = domain(from)
        val reply = domain(header("Reply-To"))
        val title = subject.ifBlank { header("Subject") }
        val content = if (lines.size == 2 && header("From").isNotBlank()) lines[1] else body
        val text = "$title\n$content".trim()
        val base = MessageRisk.check(from,text,partial || content.isBlank())
        val flags = mutableListOf<String>()
        if (reply != null && origin != null && reply != origin)
            flags += "From and Reply-To use different domains"
        val auth = header("Authentication-Results")
        if (Regex("""(?i)\b(?:spf|dkim|dmarc)\s*=\s*(?:soft)?fail\b""").containsMatchIn(auth))
            flags += "Supplied header reports an email authentication failure"
        if (Regex("""(?i)\.(?:exe|scr|apk|bat|vbs|js|cmd|iso|docm|xlsm)\b""").containsMatchIn(text))
            flags += "Potentially executable attachment or download"
        if (Regex("""(?i)\b(?:unsubscribe|opt out)\b""").containsMatchIn(text) &&
            Regex("""(?i)\b(?:earn|offer|discount|winner|free|prize)\b""").containsMatchIn(text))
            flags += "Bulk promotional language"
        if (origin != null && runCatching { WebRisk.assess(origin).alert }.getOrDefault(false))
            flags += "Sender domain has phishing indicators"
        val notes = listOf(if (origin == null) "Sender address unavailable or incomplete" else "Sender identity unverified",
            if (auth.isEmpty()) "Authentication headers unavailable" else "Pasted headers cannot prove authenticity")
        val risk = when {
            base.highRisk || flags.size > 1 -> RiskLevel.HIGH
            flags.isNotEmpty() -> RiskLevel.MEDIUM
            else -> base.risk
        }
        return base.copy(risk=risk, reasons=(flags + base.reasons.filterNot { it.startsWith("No obvious") || it.startsWith("Sender is outside") } + notes).distinct())
    }
}

// The only remote host contacted by this check is the user's chosen security resolver.
// Never request the pasted URL, send its path, follow a redirect or fetch a page.
object LiveDns {
    fun parse(json:JSONObject, domain:String):String {
        require(json.getJSONArray("Question").getJSONObject(0).getString("name").trimEnd('.').equals(domain,true))
        if (json.optBoolean("TC")) return "unavailable"
        when (json.getInt("Status")) {
            3 -> return "missing"
            0 -> Unit
            else -> return "unavailable"
        }
        val answers = json.optJSONArray("Answer") ?: return "empty"
        val ips = (0 until answers.length()).map { answers.getJSONObject(it) }
            .filter { it.optInt("type")==1 }.map { it.getString("data") }
        return when {
            "0.0.0.0" in ips -> "filtered"
            ips.isEmpty() -> "empty"
            else -> "resolved"
        }
    }
    fun lookup(domain:String):String {
        if (domain.all { it == '.' || it.isDigit() } || domain.substringAfterLast('.') in
            setOf("test","local","internal","example","invalid","localhost","onion","lan","home")) return "skipped"
        return runCatching {
            val connection = URL("https://security.cloudflare-dns.com/dns-query?name=$domain&type=A").openConnection() as HttpsURLConnection
            try {
                connection.connectTimeout=4500
                connection.readTimeout=4500
                connection.instanceFollowRedirects=false
                connection.setRequestProperty("Accept","application/dns-json")
                require(connection.responseCode==200)
                parse(JSONObject(connection.inputStream.bufferedReader().use { it.readText() }),domain)
            } finally { connection.disconnect() }
        }.getOrDefault("unavailable")
    }
}
