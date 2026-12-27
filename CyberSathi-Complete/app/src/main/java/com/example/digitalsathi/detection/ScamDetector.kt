package com.example.digitalsathi.detection

import java.net.IDN
import java.net.URI
import java.text.Normalizer
import java.util.Locale
import java.util.UUID

enum class RiskLevel { LOW, MEDIUM, HIGH, KNOWN_THREAT, UNKNOWN }
enum class DomainType { GOVERNMENT, BANK, WALLET, TELECOM, UNKNOWN }
enum class OriginStatus { UNVERIFIED }
enum class Category { BANK, GOVERNMENT, CREDENTIAL, REWARD, OTHER }
enum class DomainStatus { REFERENCE_ONLY, APPROVED, UNRECOGNIZED }
enum class Signal(val points: Int, val description: String) {
    CREDENTIAL_REQUEST(35, "Requests a one-time code, password or PIN"),
    DOMAIN_MISMATCH(30, "Link does not match the named institution"),
    URGENCY(15, "Threatens account loss or pressures you to act quickly"),
    REWARD(20, "Promises a prize or refund, or asks for an advance fee"),
    SHORT_LINK(10, "Shortened link conceals the destination"),
    UNVERIFIED_SENDER(5, "Sender is outside the confirmed directory"),
    PAYMENT(25, "Requests a money transfer"),
    IMPERSONATION(40, "Possible family impersonation. Call a number you already know."),
    UNSAFE_LINK(30, "Suspicious link structure or lookalike domain"),
    THREAT_LIST(100, "Matches a URL in the offline threat list"),
    INCOMPLETE(0, "Message is hidden or incomplete"),
    OPAQUE_LINK(0, "Link uses an unrecognized destination with an account or prize request")
}

data class LinkAssessment(
    val domainType: DomainType,
    val warnings: List<String>,
    val status: DomainStatus = DomainStatus.UNRECOGNIZED
)

data class MinimalEvent(val id: String, val severity: String, val category: String)

data class DetectionResult(
    val risk: RiskLevel,
    val score: Int,
    val reasons: List<String>,
    val maskedMessage: String,
    val links: List<LinkAssessment>,
    val signals: Set<Signal> = emptySet(),
    val category: Category = Category.OTHER,
    val incomplete: Boolean = false,
    val featureValues: Map<String, Double?> = emptyMap()
) {
    // Even a confirmed sender label can be spoofed.
    val origin = OriginStatus.UNVERIFIED
    val highRisk get() = risk == RiskLevel.HIGH || risk == RiskLevel.KNOWN_THREAT
    val shouldWarn get() = highRisk || risk == RiskLevel.MEDIUM
    val level get() = when (risk) {
        RiskLevel.LOW -> "low_observed_risk"
        RiskLevel.MEDIUM -> "suspicious"
        else -> risk.name.lowercase(Locale.ROOT)
    }

    // Create once after consent. Reuse this ID when the caller retries delivery.
    fun toMinimalEvent(familyEnabled: Boolean, id: UUID = UUID.randomUUID()): MinimalEvent? {
        if (!familyEnabled || !highRisk) return null
        return MinimalEvent(id.toString(), level, category.name)
    }

    override fun toString() = "DetectionResult(risk=$risk, score=$score, category=$category)"
}

private val invisible = Regex("""[\p{Cf}\uFE0F]""")
private val whitespace = Regex("""[\p{Z}\s]+""")
private val digits = Regex("""\p{Nd}""")

private fun normalize(input: String): String {
    val clean = Normalizer.normalize(input, Normalizer.Form.NFKC).replace(invisible, "")
    return digits.replace(clean) { Character.digit(it.value.codePointAt(0), 10).toString() }
}

private fun words(text: String) = text.lowercase(Locale.ROOT).replace('’', '\'')
    .replace(whitespace, " ").trim()

private fun phrases(vararg values: String): Regex {
    val alternatives = values.sortedByDescending { it.length }.joinToString("|") { Regex.escape(it) }
    return Regex("""(?<![\p{L}\p{M}\p{Nd}])(?:$alternatives)(?![\p{L}\p{M}\p{Nd}])""")
}

private object Redaction {
    // Process email and link spans together so edits never split a URL containing an address.
    private val address = Regex(
        """(?<![\p{L}\p{M}\d._%+-])([\p{L}\p{M}\d._%+-]+@[\p{L}\d.-]+\.[\p{L}]{2,})|(?:${WebLinks.pattern.pattern})"""
    )
    private val secret = """otp|o[. -]?t[. -]?p|one[ -]time (?:password|code|pin)|verification code|security code|login code|passcode|pin|cvv|mpin|ओटीपी|ओटिपी|प्रमाणीकरण कोड|कोड|पिन"""
    private val label = """account(?: (?:number|no\.?|id))?|a/c(?: no\.?)?|खाता(?: नम्बर| नंबर)?|card(?: number)?|citizenship(?: (?:number|no\.?))?|नागरिकता नम्बर|phone|mobile|wallet id"""
    private val join = """[\s:=#\-]*(?:(?:is|ho|हो|number|no\.?)\s*[:=#-]?\s*)?"""
    private val passwordProse = setOf("with", "has", "was", "and", "or", "to", "reset", "is", "हो", "anyone")
    private val passwordNames = setOf("password", "passphrase", "pwd", "पासवर्ड")
    private val password = Regex("""(?i)(?<![\p{L}\p{M}])((?:password|पासवर्ड|passphrase|pwd)(?:\s+(?:is|ho|हो)\s*[:=]?|\s*[:=]\s*|\s+)\s*)(\[(?:email|link) hidden\]|"[^"]*"|'[^']*'|\S+)""")
    private val labeledNumber = Regex("""(?i)(?<![\p{L}\p{M}])((?:$secret|$label)$join)(?:\+?\d(?:[ .()-]?\d){2,23})""")
    private val codeBefore = Regex("""(?i)(?<!\d)\d(?:[ -]?\d){2,7}(?=\s+(?:(?:is )?(?:your |the )?)?(?:$secret)(?![\p{L}\p{M}]))""")
    private val mixedCode = Regex("""(?i)(?<![\p{L}\p{M}])((?:$secret)$join)(?=[a-z0-9-]{4,16}\b)(?=[a-z-]*\d)(?=[0-9-]*[a-z])[a-z0-9-]+""")
    private val longNumber = Regex("""(?<!\d)\+?\d(?:[ ()-]?\d){8,}+(?!\d)""")
    private val possibleCode = Regex("""(?<!\d)\d(?:[ -]?\d){3,7}(?!\d)""")
    private val secretContext = Regex("""(?i)(?<![\p{L}\p{M}])(?:$secret|code|password|पासवर्ड)(?![\p{L}\p{M}])""")

    fun mask(text: String): String {
        var result = password.replace(text) { match ->
            val value = match.groupValues[2].lowercase(Locale.ROOT).trimEnd('.', ',')
            if (value in passwordProse && match.groupValues[1].trim().lowercase(Locale.ROOT) in passwordNames) {
                match.value
            } else match.groupValues[1] + "••••"
        }
        result = address.replace(result) {
            if (it.groups[1] != null) "[email hidden]" else "[link hidden]"
        }
        result = mixedCode.replace(result) { it.groupValues[1] + "••••" }
        result = labeledNumber.replace(result) { it.groupValues[1] + "••••" }
        result = codeBefore.replace(result, "••••")
        result = longNumber.replace(result, "••••")
        if (secretContext.containsMatchIn(text)) result = possibleCode.replace(result, "••••")
        return result
    }
}

/** A reference is a comparison target, never an attestation of ownership. */
data class Institution(
    val name: String,
    val aliases: Set<String>,
    val type: DomainType,
    val domain: String,
    val sourceUrl: String,
    val reviewedOn: String,
    val allowSubdomains: Boolean = false,
    val confirmedSenders: Set<String> = emptySet(),
    val approved: Boolean = false
)

private fun reference(name: String, type: DomainType, host: String, vararg aliases: String) =
    Institution(name, aliases.toSet(), type, host, "https://$host/", "2026-12-26", allowSubdomains = true)

private val references = listOf(
    reference("Nepal Rastra Bank", DomainType.BANK, "nrb.org.np", "nrb", "नेपाल राष्ट्र बैंक"),
    reference("Nabil Bank", DomainType.BANK, "nabilbank.com", "nabil", "नबिल", "nabilbank"),
    reference("NIC Asia Bank", DomainType.BANK, "nicasiabank.com", "nic asia", "nicasia", "एनआईसी एशिया"),
    reference("Inland Revenue Department", DomainType.GOVERNMENT, "ird.gov.np", "ird", "आन्तरिक राजस्व विभाग"),
    reference("Ministry of Foreign Affairs", DomainType.GOVERNMENT, "mofa.gov.np", "mofa", "परराष्ट्र मन्त्रालय"),
    reference("Nepal Telecom", DomainType.TELECOM, "ntc.net.np", "ntc", "नेपाल टेलिकम"),
    reference("eSewa", DomainType.WALLET, "esewa.com.np", "इसेवा", "ईसेवा")
)

// Public Suffix List rules include both private suffixes and ICANN suffixes.
// Compare whole registrable labels for lookalikes. Never grant approval via the PSL.
internal object PublicSuffixes {
    private val rules by lazy {
        val stream = javaClass.getResourceAsStream("/cybersathi/public_suffix_list.dat")
        stream?.bufferedReader()?.useLines { lines ->
            lines.filter { it.isNotBlank() && !it.startsWith("//") }.toHashSet()
        } ?: emptySet()
    }

    fun registrable(host: String): String? {
        if (rules.isEmpty()) return null
        val labels = IDN.toUnicode(host).lowercase(Locale.ROOT).split('.')
        var suffixSize = 1
        for (index in labels.indices) {
            val suffix = labels.drop(index).joinToString(".")
            if ("!$suffix" in rules) {
                suffixSize = labels.size - index - 1
                break
            }
            if (suffix in rules) suffixSize = maxOf(suffixSize, labels.size - index)
            if (index > 0 && "*.$suffix" in rules) suffixSize = maxOf(suffixSize, labels.size - index + 1)
        }
        if (labels.size <= suffixSize) return null
        return IDN.toASCII(labels.takeLast(suffixSize + 1).joinToString("."))
    }
}

private fun canonicalDomain(raw: String): String? {
    val ascii = try {
        IDN.toASCII(raw, IDN.USE_STD3_ASCII_RULES).lowercase(Locale.ROOT).removeSuffix(".")
    } catch (_: IllegalArgumentException) {
        return null
    }
    if (ascii.length !in 1..253 || ascii.split('.').any { it.isEmpty() || it.length > 63 }) return null
    return ascii
}

private fun matches(host: String, domain: String, subdomains: Boolean = true) =
    host == domain || (subdomains && host.endsWith(".$domain"))

private data class ParsedLink(
    val info: LinkAssessment,
    val institution: Institution? = null,
    val short: Boolean = false,
    val unsafe: Boolean = false,
    val listed: Boolean = false
)

private object WebLinks {
    val pattern = Regex(
        """(?i)(?<![\p{L}\p{Nd}@._/-])(?:[a-z][a-z0-9+.-]*://[^\s<>“”"']*|www\.[^\s<>“”"']+|(?:[\p{L}\p{Nd}][\p{L}\p{M}\p{Nd}-]*[.。．｡]){1,126}(?:[\p{L}]{2,}|xn--[a-z0-9-]+)(?=[^\p{L}\p{Nd}_-]|$)(?::[^\s/]+)?(?:[/?#@][^\s<>“”"']*)?|(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:[/?#][^\s<>“”"']*)?)"""
    )
    val shorteners = setOf("bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "shorturl.at", "rb.gy")
    val numericHost = Regex("""(?i)(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}""")
    val brandSeparators = Regex("[.-]")

    fun malformed() = ParsedLink(
        LinkAssessment(DomainType.UNKNOWN, listOf("Malformed link")), unsafe = true
    )
}

private class Directory(records: List<Institution>) {
    private val entries = records.map { row ->
        val domain = requireNotNull(canonicalDomain(row.domain))
        require(domain.contains('.') && row.sourceUrl.startsWith("https://") && row.reviewedOn.isNotBlank())
        if (row.approved) require(PublicSuffixes.registrable(domain) != null)
        row.copy(domain = domain, aliases = row.aliases.toSet(),
            confirmedSenders = row.confirmedSenders.map { words(normalize(it)) }.toSet())
    }.sortedByDescending { it.domain.length }

    private val names = entries.associateWith { row ->
        phrases(*(row.aliases + row.name).map { words(normalize(it)) }.toTypedArray())
    }

    fun confirmedSender(sender: String) = entries.firstOrNull {
        it.approved && sender.isNotBlank() && sender in it.confirmedSenders
    }

    fun claim(sender: String, body: String): Institution? =
        confirmedSender(sender) ?: names.entries.firstOrNull { it.value.containsMatchIn(sender) }?.key
            ?: names.entries.firstOrNull { it.value.containsMatchIn(body) }?.key

    fun parse(raw: String, threats: Set<String>): ParsedLink {
        val value = raw.trim()
        if (value.length > 8192) return WebLinks.malformed()
        val uri = try {
            URI(if ("://" in value) value else "https://$value")
        } catch (_: java.net.URISyntaxException) {
            return WebLinks.malformed()
        }
        val authority = uri.rawAuthority ?: return WebLinks.malformed()
        val scheme = uri.scheme?.lowercase(Locale.ROOT) ?: return WebLinks.malformed()
        val address = authority.substringAfterLast('@')
        val rawHost = if (address.startsWith("[")) address.substringBefore(']') + "]" else address.substringBefore(':')
        val ipv6 = rawHost.startsWith("[")
        val host = if (ipv6) rawHost.lowercase(Locale.ROOT) else canonicalDomain(rawHost)
            ?: return WebLinks.malformed()
        val ip = ipv6 || WebLinks.numericHost.matches(host)
        val port = address.removePrefix(rawHost)
        val standardPort = port.isEmpty() || (scheme == "https" && port == ":443") || (scheme == "http" && port == ":80")
        val warnings = mutableListOf<String>()
        if (scheme !in setOf("http", "https")) warnings += "Unusual protocol"
        if ('@' in authority) warnings += "User information obscures the destination"
        if (!standardPort) warnings += "Invalid or unusual port"
        if (ip) warnings += "Numeric address"
        if ('.' !in host && !ip) warnings += "Single-label host"
        if (host.split('.').any { it.startsWith("xn--") }) warnings += "Internationalized domain needs review"
        val row = if (warnings.isEmpty()) entries.firstOrNull {
            matches(host, it.domain, it.allowSubdomains)
        } else null
        if (scheme == "http") warnings += "Unencrypted HTTP"
        if (row == null && !ip) {
            val registered = PublicSuffixes.registrable(host)
            val labels = host.split(WebLinks.brandSeparators)
            val mimic = entries.any { entry ->
                val brand = entry.domain.substringBefore('.')
                (brand.length >= 4 && brand in labels && registered != entry.domain) ||
                    host.startsWith(entry.domain + ".") || host.endsWith(entry.domain)
            }
            if (mimic || "gov.np." in host) warnings += "Possible institution lookalike"
        }
        val unsafe = warnings.isNotEmpty()
        val short = WebLinks.shorteners.any { matches(host, it) }
        if (short) warnings += "Shortened URL"
        val status = when {
            row == null -> DomainStatus.UNRECOGNIZED
            row.approved && scheme == "https" -> DomainStatus.APPROVED
            else -> DomainStatus.REFERENCE_ONLY
        }
        val path = uri.normalize().rawPath.orEmpty().ifEmpty { "/" }
        val query = uri.rawQuery?.let { "?$it" }.orEmpty()
        val key = "$scheme://$host$path$query"
        val listed = standardPort && key in threats
        if (listed) warnings += "Listed destination"
        return ParsedLink(LinkAssessment(row?.type ?: DomainType.UNKNOWN, warnings, status), row, short, unsafe, listed)
    }
}

// Keep vocabularies separate, but allow mixed-language requests in one sentence.
private data class Vocabulary(
    val secret: String, val disclose: String, val negative: String, val urgent: String,
    val account: String, val reward: String, val payment: String, val family: String,
    val changedNumber: String, val secrecy: String
)

private val english = Vocabulary(
    "otp|one time password|one-time password|one-time code|verification code|security code|login code|password|pin|mpin|cvv|passcode",
    "send|share|tell|provide|forward|give me|give us|reply with|reply your|reveal|disclose|read out|text me|confirm your|enter|submit",
    "do not|don't|never|will not|won't|would never|shouldn't|cannot|can't|must not|avoid|no need to",
    "urgent|urgently|immediately|right now|at once|within minutes|emergency|last chance|today only",
    "account will close|account will be blocked|account will be suspended|account blocked|account suspended|account is locked|account is suspended|account has been suspended|account will be closed|account will be locked|verify your account|update kyc|update your kyc|kyc expired|kyc will expire|service will be blocked",
    "you won|you have won|claim your prize|claim your reward|lottery winner|won a prize|won a lottery|free gift|advance fee|processing fee|release fee|claim your refund|refund pending",
    "send money|send me money|transfer money|pay now|pay the fee|pay a fee|pay an advance fee|send cash|send funds|transfer funds|deposit money|lend me money",
    "mom|mum|mummy|mommy|dad|daddy|son|daughter|brother|sister|mother|father|uncle|aunt",
    "new number|lost my phone|my phone broke|new sim|phone is broken|changed my number|new mobile number",
    "don't call|do not call|keep this secret|don't tell anyone|don't tell dad|can't talk"
)
private val nepali = Vocabulary(
    "ओटीपी|ओटिपी|ओ टि पि|पिन|पासवर्ड|गोप्य कोड|प्रमाणीकरण कोड|कोड|सिभिभी",
    "पठाउनुहोस्|पठाउनुहोस|पठाउनुस्|पठाउनुस|पठाउनु|पठाऊ|पठाउ|पठाइदिनु|पठाइदिनुस्|दिनुहोस्|दिनुस्|दिनु|देऊ|साझा गर्नुहोस्|सेयर गर्नुहोस्|शेयर गर्नुहोस्|भन्नुहोस्|बताउनुहोस्|हाल्नुहोस्",
    "नदिनुहोस्|नपठाउनुहोस्|नदिनु|नपठाउनु|नभन्नुहोस्|नगर्नुहोस्|नगर्नु|नदिनुस्|दिँदैन|माग्दैन",
    "तुरुन्त|तुरुन्तै|अहिले नै|तत्काल|छिटो|जरुरी|आपतकालीन|आपत् पर्यो",
    "खाता बन्द हुनेछ|खाता बन्द हुन्छ|खाता रोक्का हुनेछ|खाता रोक्का|खाता प्रमाणित गर्नुहोस्|केवाईसी अपडेट|केवाइसी अपडेट|kyc अपडेट|खाता निलम्बन",
    "चिठ्ठा पर्यो|चिठ्ठा परेको छ|चिठ्ठा पर्नुभयो|चिठ्ठा पर्‍यो|लटरी पर्यो|पुरस्कार जित्नुभयो|पुरस्कार जित्नु भएको छ|पुरस्कार पाउन|अग्रिम शुल्क|रकम फिर्ता लिन",
    "पैसा पठाऊ|पैसा पठाउ|पैसा पठाउनु|पैसा पठाउनुहोस्|पैसा पठाइदिनु|पैसा पठाइदिनुस्|रकम पठाउनुहोस्|शुल्क तिर्नुहोस्|पैसा हालिदिनु|पैसा पठाइदेऊ",
    "आमा|बुबा|बाबा|ममी|दाइ|दाई|दिदी|भाइ|बहिनी|छोरा|छोरी|मामा",
    "नयाँ नम्बर|नया नम्बर|नयाँ सिम|फोन हरायो|मोबाइल हरायो|फोन बिग्रियो",
    "फोन नगर्नु|कसैलाई नभन्नु|फोन गर्न मिल्दैन"
)
private val romanized = Vocabulary(
    "otipi|o t p|gopya code|otp code",
    "pathau|pathauna|pathaunu|pathaunus|pathaunuhos|pathaunuhosna|pathaideu|pathaidinu|pathaidinus|pathaideuna|pathao|dinu|dinus|dinuhos|deu|bhana|bhanana|bhannus|bataunu|share garnu",
    "nagarnu|nagarnus|nagarnuhos|napathaunu|napathau|napathaunus|napathaunuhos|nadinu|nadinus|nadinuhos|na garnu|na pathau|magdaina",
    "ahile nai|aile nai|turuntai|turunta|chadai|chhito|chito|chitto|jaruri|emergency cha",
    "khata banda huncha|khata banda hunchha|khata block huncha|account block huncha|account banda huncha|kyc update garnus|kyc update garnu|kyc update garnuhos",
    "lottery paryo|lottery pareko cha|chittha paryo|chittha pareko cha|puraskar jitnu bhayo|inaam paryo|agrim sulka|refund lina",
    "paisa pathau|paisa pathaunu|paisa pathaidinu|paisa pathaideu|paisa pathaideuna|paisa pathauna|paisa pathaunus|paisa pathao|paisa haldinu|paisa deu|rakam pathaunu|paisa halideu",
    "mummy|mamu|mami|baba|aama|ama|buwa|bua|dai|didi|bhai|bahini|chhora|chhori|chora|chori",
    "naya number|naya no|naya mobile number|naya sim|naya numbar|phone harayo|mobile harayo|phone bigriyo",
    "phone nagarnu|call nagarnu|kasailai nabhannu|call garna mildaina"
)

private object Language {
    private fun lexicon(field: (Vocabulary) -> String): Regex {
        val terms = listOf(english, nepali, romanized).flatMap { field(it).split('|') }
        return phrases(*terms.map { words(normalize(it)) }.distinct().toTypedArray())
    }
    private val secret = lexicon { it.secret }
    private val disclose = lexicon { it.disclose }
    private val negative = lexicon { it.negative }
    private val urgent = lexicon { it.urgent }
    private val account = lexicon { it.account }
    private val reward = lexicon { it.reward }
    private val payment = lexicon { it.payment }
    private val family = lexicon { it.family }
    private val changed = lexicon { it.changedNumber }
    private val secrecy = lexicon { it.secrecy }
    private val amount = Regex("""(?i)(?:rs\.?|npr|रु\.?|रुपैयाँ|\$)\s*[\d,]+|(?<![\d,])[\d,]++\s*(?:rs|npr|रुपैयाँ|रुपिया)""")
    private val transfer = phrases("send", "transfer", "pay", "deposit", "send me", "pathau", "pathaunu",
        "pathaideu", "pathaideuna", "pathaidinu", "पठाऊ", "पठाउ", "पठाउनुहोस्", "पठाइदिनु", "तिर्नुहोस्")
    private val currencyDot = Regex("""\brs\.\s*(?=\d)""")
    private val thousandsComma = Regex("""(?<=\d),(?=\d)""")
    private val clauseBreak = Regex("""[!?।;\n]+|\.(?:\s+|$)|,\s*|\b(?:but|however|instead|tara)\b""")
    private val punctuation = Regex("""[:"'“”‘’()\[\]]""")
    private val reminder = phrases("we never ask", "we will never ask", "will never call", "do not respond",
        "beware of", "beware", "avoid sharing", "fraud awareness", "scam example", "don't respond")
    private val codeRequest = phrases("reply with the code", "send me the code", "share the code with me", "tell me the code")
    private val serviceNotice = phrases("we will send you", "we send you", "was sent", "has been sent", "successfully sent", "we sent", "you sent")
    private val obfuscatedOtp = Regex("""(?i)(?<!\p{L})o[. -]+t[. -]+p(?!\p{L})""")

    fun assess(body: String, hasLink: Boolean): MutableSet<Signal> {
        val found = linkedSetOf<Signal>()
        val text = obfuscatedOtp.replace(body, "otp")
            .replace(currencyDot, "rs ").replace(thousandsComma, "")
            .replace(secrecy, " ")
        val relation = family.containsMatchIn(text)
        val identityChange = changed.containsMatchIn(text) || secrecy.containsMatchIn(body)
        var pressure = false
        var secretNearby = false
        for (part in text.split(clauseBreak)) {
            val clause = words(part)
            if (clause.isEmpty()) continue
            val clean = clause.replace(punctuation, " ").replace(whitespace, " ")
            if (negative.containsMatchIn(clause) || reminder.containsMatchIn(clause)) {
                secretNearby = false
                continue
            }
            val hasSecret = secret.containsMatchIn(clean) || codeRequest.containsMatchIn(clean)
            val followUp = secretNearby && phrasesForFollowUp.containsMatchIn(clean)
            if ((hasSecret || followUp) && disclose.containsMatchIn(clean) &&
                !serviceNotice.containsMatchIn(clause)) {
                found += Signal.CREDENTIAL_REQUEST
            }
            secretNearby = hasSecret
            if (payment.containsMatchIn(clean) || (transfer.containsMatchIn(clean) && amount.containsMatchIn(clean))) {
                found += Signal.PAYMENT
            }
            if (reward.containsMatchIn(clean)) found += Signal.REWARD
            if (account.containsMatchIn(clean)) found += Signal.URGENCY
            if (urgent.containsMatchIn(clean)) pressure = true
        }
        val sensitive = Signal.PAYMENT in found || Signal.CREDENTIAL_REQUEST in found
        if (relation && sensitive && (identityChange || pressure)) found += Signal.IMPERSONATION
        if (pressure && (found.isNotEmpty() || hasLink)) found += Signal.URGENCY
        return found
    }

    private val phrasesForFollowUp = phrases("send it", "share it", "tell me the code", "forward it", "send this code")
}

/**
 * Supply one reviewed snapshot per instance. Threats are exact canonical URL strings,
 * with no fragments. Expired snapshots lose approved status and threat overrides.
 */
class LocalDetector(
    institutions: List<Institution> = references,
    knownThreats: Set<String> = emptySet(),
    private val validUntilMillis: Long = Long.MAX_VALUE,
    private val clock: () -> Long = System::currentTimeMillis
) {
    private val directory = Directory(institutions)
    private val threats = knownThreats.toSet()
    val stale get() = clock() >= validUntilMillis

    fun analyzeUrl(link: String): LinkAssessment {
        val expired = stale
        return directory.parse(normalize(link), if (expired) emptySet() else threats).info.forSnapshot(expired)
    }

    private fun LinkAssessment.forSnapshot(expired: Boolean): LinkAssessment =
        if (expired && status == DomainStatus.APPROVED) copy(status = DomainStatus.REFERENCE_ONLY) else this

    fun evaluate(sender: String, rawText: String, truncated: Boolean = false): DetectionResult {
        val display = normalize(rawText)
        val senderKey = words(normalize(sender))
        val expired = stale
        val activeThreats = if (expired) emptySet() else threats
        val urls = WebLinks.pattern.findAll(display).map {
            directory.parse(it.value.trimEnd('.', ',', '!', ')', '।', ';', '”'), activeThreats)
        }.toList()
        val body = WebLinks.pattern.replace(display, " ").lowercase(Locale.ROOT).replace('’', '\'')
        val claim = directory.claim(senderKey, words(body))
        val signals = Language.assess(body, urls.isNotEmpty())
        val incomplete = truncated || display.isBlank() || display.trimEnd().endsWith("...") ||
            words(display) in hidden || display.all { it in "•*… " }
        if (incomplete) signals += Signal.INCOMPLETE
        if (expired || directory.confirmedSender(senderKey) == null) signals += Signal.UNVERIFIED_SENDER
        if (urls.any { it.listed }) signals += Signal.THREAT_LIST
        if (urls.any { it.short }) signals += Signal.SHORT_LINK
        if (urls.any { it.unsafe }) signals += Signal.UNSAFE_LINK
        if (claim != null && urls.any { it.institution?.name != claim.name }) {
            signals += Signal.DOMAIN_MISMATCH
        }
        if (urls.any { it.institution == null } && (Signal.URGENCY in signals || Signal.REWARD in signals)) {
            signals += Signal.OPAQUE_LINK
        }
        val score = signals.sumOf { it.points }.coerceAtMost(100)
        val level = when {
            Signal.THREAT_LIST in signals -> RiskLevel.KNOWN_THREAT
            score >= 70 || strongCombination(signals) -> RiskLevel.HIGH
            score >= 30 || Signal.OPAQUE_LINK in signals -> RiskLevel.MEDIUM
            incomplete -> RiskLevel.UNKNOWN
            else -> RiskLevel.LOW
        }
        val category = when {
            claim?.type == DomainType.BANK -> Category.BANK
            claim?.type == DomainType.GOVERNMENT -> Category.GOVERNMENT
            Signal.CREDENTIAL_REQUEST in signals -> Category.CREDENTIAL
            Signal.REWARD in signals -> Category.REWARD
            else -> Category.OTHER
        }
        val reasons = signals.map { it.description }.toMutableList()
        if (expired) reasons += "Offline directory and threat list have expired"
        if (level == RiskLevel.LOW) reasons += "No obvious risk. Origin unverified."
        val extracted = SmsFeatureExtractor.extract(sender, display, incomplete).toMutableMap()
        extracted["known_malicious_url"] = if (Signal.THREAT_LIST in signals) 1.0 else 0.0
        extracted["known_campaign_indicator"] = if (Signal.THREAT_LIST in signals) 1.0 else 0.0
        return DetectionResult(level, score, reasons, Redaction.mask(display),
            urls.map { it.info.forSnapshot(expired) }, signals, category, incomplete, extracted)
    }

    private fun strongCombination(signals: Set<Signal>): Boolean {
        val disclosure = Signal.CREDENTIAL_REQUEST in signals
        return (disclosure && (Signal.URGENCY in signals || Signal.REWARD in signals)) ||
            (Signal.PAYMENT in signals && Signal.REWARD in signals)
    }

    private companion object {
        val hidden = setOf("content hidden", "sensitive content hidden", "notification content hidden",
            "new message", "hidden content", "sensitive notification content hidden", "[hidden]", "[redacted]", "message hidden", "सन्देश लुकाइएको छ")
    }
}

object ScamDetector {
    private val engine = LocalDetector()

    fun analyze(message: String) = evaluate("", message)
    fun evaluate(sender: String, rawText: String, truncated: Boolean = false) =
        engine.evaluate(sender, rawText, truncated)
    fun analyzeUrl(link: String) = engine.analyzeUrl(link)
    fun maskSensitive(message: String) = Redaction.mask(normalize(message))
}
