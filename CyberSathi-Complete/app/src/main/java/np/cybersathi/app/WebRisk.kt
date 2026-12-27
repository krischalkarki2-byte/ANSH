package np.cybersathi.app

import com.example.digitalsathi.detection.ScamDetector
import java.net.IDN
import java.net.URI
import com.example.digitalsathi.detection.PublicSuffixes
import java.util.Locale

object WebRisk {
    private val pressure = Regex("(^|[.-])(verify|login|unlock|kyc|reset|secure|signin|otp|claim|reward|prize)([.-]|$)")
    private val services = mapOf("esewa" to "esewa.com.np", "khalti" to "khalti.com",
        "paypal" to "paypal.com", "nabilbank" to "nabilbank.com")
    private fun belongs(host: String, domain: String) = host == domain || host.endsWith(".$domain")

    data class Verdict(val domain: String, val reasons: List<String>, val alert: Boolean) {
        fun report(): String {
            val title = when {
                alert -> "Possible phishing website"
                reasons.isEmpty() -> "No warning signs found"
                else -> "Review this link"
            }
            val advice = if (alert) "Close the page. Do not enter passwords, codes or payment details."
                else "Check the address with the organization. Local checks can miss scams."
            return listOf(title,domain,reasons.joinToString("\n"),advice).filter { it.isNotEmpty() }.joinToString("\n\n")
        }
    }

    fun root(host:String)=PublicSuffixes.registrable(host) ?: host

    fun assess(input: String): Verdict {
        val value = input.trim()
        val url = if (value.contains("://")) value else "https://$value"
        val uri = URI(url)
        require(uri.scheme.lowercase(Locale.ROOT) in listOf("http","https"))
        val authority = requireNotNull(uri.rawAuthority)
        val address = authority.substringAfterLast('@')
        if (':' in address) require((address.substringAfter(':').toIntOrNull() ?: 0) in 1..65535)
        val rawHost = address.substringBefore(':').removeSuffix(".")
        val host = IDN.toASCII(rawHost,IDN.USE_STD3_ASCII_RULES).lowercase(Locale.ROOT)
        require(host.length <= 253 && host.split(".").size >= 2 && host.split(".").all { it.isNotEmpty() })
        if (host.all { it.isDigit() || it == '.' }) require(host.split(".").size == 4 && host.split(".").all { (it.toIntOrNull() ?: -1) in 0..255 })
        val reasons = linkedSetOf<String>()
        val flags = ScamDetector.analyzeUrl(url).warnings
        reasons.addAll(flags)
        var alert = flags.any { it == "Listed destination" || it.contains("lookalike",true) }
        if ('@' in authority) {
            reasons.add("The address contains a misleading sign-in prefix.")
            alert = true
        }
        val sensitive = pressure.containsMatchIn(host)
        val path=uri.path.orEmpty().lowercase()
        val action=Regex("login|password|verify|payment|signin|kyc|wallet|reset|otp").containsMatchIn(path)
        val unicode=IDN.toUnicode(host)
        val folded=unicode.map { when(it) {
            'а' -> 'a'; 'е' -> 'e'; 'о','0' -> 'o'; 'р' -> 'p'; 'у' -> 'y'
            'і' -> 'i'; 'с' -> 'c'; 'ѕ' -> 's'; '1' -> 'l'; else -> it
        } }.joinToString("")
        if (unicode.split('.').any { label -> label.any { it in 'a'..'z' } && label.any { it.code in 880..1327 } })
            reasons.add("Mixed writing systems in one domain label")
        if (path.endsWith(".apk") || path.endsWith(".exe") || path.endsWith(".scr"))
            reasons.add("Direct application download")
        if (host.count { it=='.' }>=5 && (action || sensitive))
            reasons.add("Deep subdomains with an account request")
        if (action && host.all { it.isDigit() || it=='.' }) {
            reasons.add("Account action at a numeric address")
            alert=true
        }
        if (Regex("""(?i)(?:^|&)(?:password|pin|otp|cvv|passcode)=[^&]+""").containsMatchIn(uri.query.orEmpty())){
            reasons.add("Sensitive value in the query string")
            alert=true
        }
        for(part in uri.rawQuery.orEmpty().split('&').take(64)){
            val target=runCatching { URI(java.net.URLDecoder.decode(part.substringAfter('=',""),"UTF-8")) }.getOrNull() ?: continue
            val other=target.host?.lowercase() ?: continue
            if(root(other)!=root(host)){
                reasons.add("Link contains an external destination")
                if(target.rawUserInfo!=null || (action && target.scheme.equals("http",true))) alert=true
            }
        }
        for ((brand,official) in services) {
            if (belongs(host,official)) continue
            if(folded!=host && folded.split('.','-').contains(brand)){
                reasons.add("Lookalike characters in a financial brand")
                alert=true
            }
            if (host.split('.','-').contains(brand) && action) {
                reasons.add("Brand outside its reference domain with account action")
                alert=true
            }
            val normalized = host.replace('0','o').replace('1','l').replace("-","")
            if (normalized.contains(brand) && (sensitive || host.contains("$official."))) {
                reasons.add("Possible $brand impersonation. Expected $official.")
                alert = true
            }
        }
        if (host.contains(".gov.np.") || (sensitive && (host.contains("xn--") ||
                host.endsWith(".top") || host.endsWith(".buzz") || host.endsWith(".click")))) {
            reasons.add("Suspicious domain structure or account request.")
            alert = true
        }
        if (uri.scheme.equals("http",true) && Regex("login|password|verify|payment",RegexOption.IGNORE_CASE).containsMatchIn(uri.path.orEmpty())) {
            reasons.add("Sensitive action over an unencrypted connection.")
            alert = true
        }
        return Verdict(host,reasons.toList(),alert)
    }
}
