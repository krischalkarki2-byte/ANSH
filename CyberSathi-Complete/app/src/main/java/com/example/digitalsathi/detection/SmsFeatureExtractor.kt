package com.example.digitalsathi.detection

import java.net.IDN
import java.net.URI
import java.util.Locale
import kotlin.math.max

/**
 * Extracts the 100 proposed SMS-safety attributes. Values are numeric:
 * 0 = absent, positive = count/ratio/present, null = unavailable from local inputs.
 * This is feature extraction, not a claim that any single feature proves fraud.
 */
object SmsFeatureExtractor {
    const val FEATURE_COUNT = 100

    private val urlPattern = Regex(
        """(?i)(?:https?://|www\.)[^\s<>"']+|(?:[\p{L}\p{Nd}-]+\.)+[a-z]{2,}(?:/[^\s<>"']*)?"""
    )
    private val emailPattern = Regex("""[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}""")
    private val phonePattern = Regex("""(?<!\d)(?:\+?977[- ]?)?(?:9[678]\d{8}|0\d{1,2}[- ]?\d{6,8})(?!\d)""")
    private val amountPattern = Regex("""(?i)(?:rs\.?|npr|रु\.?|रुपैयाँ|रुपिया|\$)\s*[\d,]+|[\d,]+\s*(?:rs|npr|रुपैयाँ|रुपिया)""")
    private val digitPattern = Regex("\\d")
    private val whitespace = Regex("\\s+")
    private val urgency = listOf("urgent", "urgently", "immediately", "right now", "at once", "तुरुन्त", "तुरुन्तै", "ahile nai", "turuntai")
    private val fear = listOf("blocked", "suspended", "arrest", "police case", "account will close", "बन्द हुनेछ", "रोक्का", "legal action")
    private val reward = listOf("you won", "winner", "claim your prize", "lottery", "free gift", "पुरस्कार", "चिठ्ठा", "inaam paryo")
    private val payment = listOf("send money", "transfer money", "pay now", "deposit", "send me money", "paisa pathau", "paisa pathaunu", "रकम पठाउनु", "शुल्क तिर्नु")
    private val secrets = listOf("otp", "one time password", "verification code", "security code", "password", "passcode", "pin", "mpin", "cvv", "पासवर्ड", "ओटीपी", "पिन")
    private val disclose = listOf("send", "share", "tell me", "provide", "forward", "reply with", "pathau", "pathaunu", "पठाउनु", "दिनुहोस्")
    private val negation = listOf("do not", "don't", "never", "not share", "avoid sharing", "नदिनुहोस्", "नपठाउनुहोस्", "nadinu", "napathau")
    private val family = listOf("mom", "mum", "mother", "dad", "father", "brother", "sister", "son", "daughter", "आमा", "बुबा", "दाइ", "दिदी", "भाइ", "बहिनी", "aama", "buwa", "dai", "didi", "bhai")
    private val changedNumber = listOf("new number", "new sim", "lost my phone", "phone broke", "changed my number", "naya number", "naya sim", "phone harayo", "मोबाइल हरायो")
    private val secrecy = listOf("don't tell anyone", "keep this secret", "do not tell", "don't call", "kasailai nabhannu", "कसैलाई नभन्नु")
    private val officialClaims = listOf("bank", "government", "police", "tax office", "telecom", "esewa", "khalti", "नेपाल राष्ट्र बैंक", "नेपाल टेलिकम", "सरकार")
    private val shorteners = setOf("bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "shorturl.at")
    private val knownBrandRoots = setOf("nabilbank.com", "nicasiabank.com", "nrb.org.np", "ird.gov.np", "ntc.net.np", "esewa.com.np", "khalti.com")

    private fun count(text: String, terms: List<String>): Int = terms.sumOf { term ->
        Regex("(?i)" + Regex.escape(term)).findAll(text).count()
    }
    private fun has(text: String, terms: List<String>) = count(text, terms) > 0
    private fun ratio(n: Int, d: Int) = if (d == 0) 0.0 else n.toDouble() / d
    private fun hostOf(raw: String): String? {
        return try {
            val candidate = if (raw.startsWith("www.", true)) "https://$raw" else if (raw.contains("://")) raw else "https://$raw"
            val host = URI(candidate).host ?: return null
            IDN.toASCII(host).lowercase(Locale.ROOT).removeSuffix(".")
        } catch (_: Exception) { null }
    }
    private fun registrable(host: String): String = host.split('.').takeLast(2).joinToString(".")

    fun extract(sender: String, message: String, truncated: Boolean = false): Map<String, Double?> {
        val text = message.lowercase(Locale.ROOT)
        val compact = whitespace.replace(text, " ").trim()
        val words = compact.split(' ').filter { it.isNotBlank() }
        val urls = urlPattern.findAll(message).map { it.value.trimEnd('.', ',', '!', ')', ']') }.toList()
        val hosts = urls.mapNotNull(::hostOf)
        val clauses = Regex("[!?।;\\n]+|\\.(?:\\s+|$)").split(text)
        val secretIntent = has(text, secrets) && has(text, disclose) && !has(text, negation)
        val familyIntent = has(text, family) && has(text, changedNumber)
        val chars = message.length.coerceAtLeast(1)
        val digits = digitPattern.findAll(message).count()
        val uppercase = message.count { it.isUpperCase() }
        val special = message.count { !it.isLetterOrDigit() && !it.isWhitespace() }
        val exclamations = message.count { it == '!' }
        val questionMarks = message.count { it == '?' }
        val repeated = Regex("(.)\\1{2,}").findAll(message).sumOf { it.value.length }
        val allHosts = hosts.distinct()
        val rawClaim = has(text, officialClaims)
        val fakeBrand = allHosts.any { h -> knownBrandRoots.any { root -> h != root && registrable(h) != root && (h.contains(root.substringBefore('.')) || root.substringBefore('.') in h) } }
        val noNegation = !has(text, negation)
        val feature = linkedMapOf<String, Double?>()
        fun put(name: String, value: Number?) { feature[name] = value?.toDouble() }
        fun flag(name: String, value: Boolean) = put(name, if (value) 1 else 0)

        // 1–10: message structure
        put("character_count", message.length); put("word_count", words.size)
        put("average_word_length", if (words.isEmpty()) 0.0 else words.sumOf { it.length }.toDouble() / words.size)
        put("sentence_count", max(1, clauses.size)); put("uppercase_ratio", ratio(uppercase, chars))
        put("digit_ratio", ratio(digits, chars)); put("special_character_ratio", ratio(special, chars))
        put("exclamation_count", exclamations); put("question_mark_count", questionMarks)
        put("repeated_character_ratio", ratio(repeated, chars))
        // 11–25: social engineering language
        flag("urgency_language", has(text, urgency)); flag("fear_language", has(text, fear))
        flag("account_suspension_language", has(text, listOf("account blocked", "account suspended", "account will close", "खाता बन्द", "khata banda")))
        flag("prize_claim_language", has(text, reward)); flag("refund_claim_language", has(text, listOf("refund", "cashback", "रकम फिर्ता")))
        flag("advance_fee_language", has(text, listOf("advance fee", "processing fee", "release fee", "पहिले शुल्क", "agrim sulka")))
        flag("credential_request", secretIntent); flag("otp_disclosure_request", has(text, listOf("otp", "ओटीपी", "otipi")) && has(text, disclose) && noNegation)
        flag("pin_request", has(text, listOf("pin", "mpin", "पिन")) && has(text, disclose) && noNegation)
        flag("cvv_request", has(text, listOf("cvv", "card security code")) && has(text, disclose) && noNegation)
        flag("kyc_request", has(text, listOf("kyc", "know your customer", "केवाईसी", "केवाइसी")))
        flag("service_loss_threat", has(text, listOf("service will be blocked", "service suspended", "सेवा बन्द", "sim block")))
        flag("secrecy_instruction", has(text, secrecy)); flag("authority_impersonation_language", rawClaim)
        flag("emotional_manipulation", has(text, fear + reward + secrecy))
        // 26–35: language / obfuscation
        flag("english_scam_vocabulary", Regex("[a-z]{3,}").containsMatchIn(text) && has(text, urgency + fear + reward + payment))
        flag("nepali_scam_vocabulary", has(text, listOf("तुरुन्त", "खाता बन्द", "पैसा पठाउ", "पुरस्कार", "चिठ्ठा", "ओटीपी")))
        flag("romanized_nepali_vocabulary", has(text, listOf("paisa pathau", "paisa pathaunu", "khata banda", "turuntai", "naya number", "kasailai nabhannu")))
        flag("mixed_language", Regex("[\\p{IsLatin}]").containsMatchIn(text) && Regex("[\\p{IsDevanagari}]").containsMatchIn(text))
        flag("spaced_out_words", Regex("(?i)o\\s+t\\s+p|p\\s+i\\s+n").containsMatchIn(text))
        flag("obfuscated_otp", Regex("(?i)o[.\\- ]+t[.\\- ]+p").containsMatchIn(text))
        flag("leetspeak", Regex("(?i)(?:0tp|0fficial|c1aim|pr1ze|v3rify)").containsMatchIn(text))
        flag("unicode_lookalikes", message.any { it.code in 0x0400..0x04FF || it.code in 0xFF00..0xFFEF })
        flag("invisible_unicode", message.any { Character.getType(it) == Character.FORMAT.toInt() })
        flag("misspelling_or_variant_markers", Regex("(?i)fr[e3]{2}|cl[a4]im|v[e3]rify|acc[o0]unt").containsMatchIn(text))
        // 36–55: URL / domain attributes
        flag("url_present", urls.isNotEmpty()); put("url_count", urls.size)
        put("url_length_max", urls.maxOfOrNull { it.length } ?: 0)
        flag("shortened_url", hosts.any { it in shorteners })
        flag("http_not_https", urls.any { it.startsWith("http://", true) })
        flag("ip_address_url", hosts.any { Regex("^(?:\\d{1,3}\\.){3}\\d{1,3}$").matches(it) })
        flag("punycode_domain", hosts.any { "xn--" in it })
        flag("brand_name_lookalike", fakeBrand)
        flag("government_domain_claim", has(text, listOf("government", "gov.np", "सरकारी", "सरकार")) && urls.isNotEmpty())
        flag("suspicious_subdomain", hosts.any { it.split('.').size > 3 })
        flag("embedded_url_credentials", urls.any { it.substringAfter("://", "").substringBefore('/').contains('@') })
        flag("unusual_port", urls.any { Regex(":\\d{2,5}$").containsMatchIn(it.substringBefore('/').substringAfter("://", "")) })
        flag("suspicious_url_parameters", urls.any { it.contains("redirect=", true) || it.contains("return=", true) || it.contains("next=", true) })
        put("redirect_count", null) // Requires making a network request; intentionally not fetched on-device in this pass.
        flag("known_malicious_url", false) // Populated by the reviewed offline threat-list matcher in LocalDetector.
        put("domain_age_days", null); put("domain_reputation_score", null)
        flag("official_domain_mismatch", fakeBrand || (rawClaim && urls.isNotEmpty() && hosts.none { h -> knownBrandRoots.any { h == it || h.endsWith(".$it") } }))
        flag("homograph_domain", hosts.any { it.any { ch -> ch.code > 127 } || "xn--" in it })
        flag("unknown_destination", urls.isNotEmpty() && hosts.any { h -> knownBrandRoots.none { h == it || h.endsWith(".$it") } })
        // 56–65: sender attributes. No sender trust list is supplied to this extractor.
        put("unknown_sender", null); flag("sender_id_format_numeric", sender.isNotBlank() && sender.all { it.isDigit() || it in "+- ()" })
        flag("sender_name_impersonation", sender.isNotBlank() && has(sender.lowercase(Locale.ROOT), officialClaims))
        put("trusted_contact_mismatch", null); flag("new_number_claim", has(text, changedNumber))
        flag("family_identity_claim", has(text, family)); flag("sender_history_available", false)
        put("sender_consistency_score", null); flag("unusual_sender_format", sender.length > 0 && sender.length > 20)
        put("sender_verification_status", null)
        // 66–75: financial fraud
        flag("money_transfer_request", has(text, payment)); flag("payment_request", has(text, listOf("pay", "payment", "fee", "deposit", "तिर्नु", "शुल्क")))
        flag("deposit_request", has(text, listOf("deposit", "जम्मा गर्नु", "paisa halnu")))
        flag("advance_payment_request", has(text, listOf("advance", "processing fee", "release fee", "पहिले पैसा")))
        flag("unexpected_refund_claim", has(text, listOf("refund", "cashback", "रकम फिर्ता")))
        flag("lottery_payment_pattern", has(text, reward) && has(text, listOf("fee", "pay", "deposit", "शुल्क", "तिर्नु")))
        flag("wallet_impersonation_claim", has(text, listOf("esewa", "e-sewa", "khalti", "ime pay")) && urls.isNotEmpty())
        flag("bank_impersonation_claim", has(text, listOf("bank", "nabil", "nic asia", "global ime", "राष्ट्र बैंक")) && urls.isNotEmpty())
        put("financial_amount_count", amountPattern.findAll(message).count())
        flag("account_unlock_payment", has(text, listOf("unlock account", "reactivate account", "खाता खोल्न")) && has(text, payment))
        // 76–85: context / intent
        flag("negative_language", has(text, negation)); flag("protective_advice", has(text, listOf("never share", "do not share", "don't share", "beware", "नदिनुहोस्", "napathaunu")))
        flag("credential_request_intent", secretIntent); flag("informational_intent", !secretIntent && !has(text, payment + reward) && text.endsWith("."))
        flag("urgency_plus_money", has(text, urgency) && has(text, payment))
        flag("urgency_plus_credential", has(text, urgency) && secretIntent)
        flag("family_plus_new_number", familyIntent); flag("family_plus_secrecy", has(text, family) && has(text, secrecy))
        flag("reward_plus_payment", has(text, reward) && has(text, payment + listOf("fee", "pay", "deposit", "शुल्क")))
        flag("incomplete_message", truncated || text.endsWith("...") || text.isBlank())
        // 86–90: delivery / timing; unavailable unless the Android caller supplies a history context.
        put("received_timestamp_epoch", null); put("sender_message_frequency", null)
        put("similar_message_repetition", null); put("sender_change_indicator", null); put("message_burst_count", null)
        // 91–95: sensitive-data patterns (detection only; actual masking remains in Redaction)
        flag("possible_otp_pattern", Regex("(?i)\\b(?:otp|verification code|security code)\\b.{0,20}\\d{4,8}|\\d{4,8}.{0,20}\\b(?:otp|verification code)\\b").containsMatchIn(text))
        put("phone_number_count", phonePattern.findAll(message).count())
        flag("bank_account_number_pattern", Regex("(?i)(?:account|a/c|खाता)\\s*(?:no|number|नम्बर)?\\s*[:#-]?\\s*\\d{8,20}").containsMatchIn(message))
        put("email_address_count", emailPattern.findAll(message).count())
        flag("identity_number_pattern", Regex("(?i)(?:citizenship|national id|नागरिकता)\\s*(?:no|number|नम्बर)?\\s*[:#-]?\\s*[a-z0-9/-]{5,20}").containsMatchIn(message))
        // 96–100: evasion / threat intelligence
        flag("hidden_unicode_indicator", message.any { Character.getType(it) == Character.FORMAT.toInt() })
        put("character_entropy_bits", entropy(message))
        put("repeated_link_pattern_count", if (urls.size < 2) 0 else urls.groupingBy { hostOf(it) ?: it }.eachCount().values.sumOf { max(0, it - 1) })
        put("threat_list_age_days", null); flag("known_campaign_indicator", false)

        check(feature.size == FEATURE_COUNT) { "Expected $FEATURE_COUNT features, got ${feature.size}" }
        return feature.toMap()
    }

    private fun entropy(text: String): Double {
        if (text.isEmpty()) return 0.0
        val frequencies = text.groupingBy { it }.eachCount().values
        return frequencies.sumOf { n -> val p = n.toDouble() / text.length; -p * (kotlin.math.ln(p) / kotlin.math.ln(2.0)) }
    }
}
