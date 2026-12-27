package np.cybersathi.app

import com.example.digitalsathi.detection.DetectionResult
import com.example.digitalsathi.detection.RiskLevel
import com.example.digitalsathi.detection.ScamDetector

object MessageRisk {
    private val links = Regex("""(?i)(?:https?://|www\.)[^\s<>]+|(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>]*)?""")
    private val promotions = Regex("""(?i)\b(?:free gift|instant loan|cash prize|guaranteed income|special offer|betting bonus|limited offer|jackpot|free recharge)\b|नि:शुल्क उपहार|निःशुल्क रिचार्ज""")
    private val solicit = Regex("""(?i)\b(?:claim|apply now|sign up|click|call now|reply yes|register now)\b|दाबी गर्नुहोस्""")
    private val nepaliSecret = Regex("""(?i)(?:otp|pin|password|ओटीपी|पासवर्ड)\s*(?:malai\s*)?(?:pathau|dinus|bhana|पठाउ|दिनु)""")
    private val family = Regex("""(?i)(aama|buwa|mummy|baba|didi|dai|आमा|बुबा)""")
    private val request = Regex("""(?i)(paisa|रकम|पैसा).{0,24}(patha|पठा)""")

    fun check(sender: String, text: String, incomplete: Boolean, posted: Long? = null,
              delivery: Map<String,Double?> = emptyMap()): DetectionResult {
        // Run the disclosure rule independently so optional feature extraction cannot suppress alerts.
        val otp=OtpRisk.reason(text)
        val base = try {
            ScamDetector.evaluate(sender,text,incomplete)
        } catch (failure:Exception) {
            if(otp!=OtpRisk.REQUEST) throw failure
            DetectionResult(RiskLevel.HIGH,0,listOf(otp),"",emptyList(),incomplete=true)
        }
        val values = base.featureValues.toMutableMap()
        values.putAll(delivery)
        if (posted != null) values["received_timestamp_epoch"] = posted.toDouble()
        if(OtpRisk.unavailable(text)) return base.copy(risk=RiskLevel.UNKNOWN, incomplete=true,
            reasons=listOf(OtpRisk.HIDDEN),featureValues=values)
        fun present(key: String) = values[key] == 1.0
        val threat = links.findAll(text).mapNotNull {
            runCatching { WebRisk.assess(it.value.trimEnd('.',',',')','!','।')) }.getOrNull()
        }.firstOrNull { it.alert }
        val reasons = mutableListOf<String>()
        if(otp!=null) reasons.add(otp)
        val sensitive = otp==OtpRisk.REQUEST || Inspection.requestsSecrets(text)
        if (sensitive && otp==null) reasons.add("Request for confidential banking details or a private code")
        if (threat != null) reasons.add("Possible phishing link. " + threat.reasons.first())
        if (!present("protective_advice") && !present("negative_language")) {
            if ((values["similar_message_repetition"] ?: 0.0) >= 2 && present("sender_change_indicator") &&
                present("url_present") && (present("urgency_language") || present("prize_claim_language")))
                reasons.add("Similar urgent or prize links arriving from different senders")
            if (promotions.containsMatchIn(text) && (present("url_present") || solicit.containsMatchIn(text)))
                reasons.add("Possible promotional spam requesting action")
            if (nepaliSecret.containsMatchIn(text) || present("urgency_plus_credential"))
                reasons.add("Request for a private code or password")
            if (family.containsMatchIn(text) && request.containsMatchIn(text) &&
                (present("new_number_claim") || present("secrecy_instruction")))
                reasons.add("Family impersonation pattern with a money request")
            if (present("reward_plus_payment") || present("lottery_payment_pattern"))
                reasons.add("Prize linked to a payment request")
        }
        if (reasons.isEmpty()) return base.copy(featureValues = values,
            reasons=if(OtpRisk.mentions(text) && !base.shouldWarn) listOf(OtpRisk.NOTICE)+base.reasons else base.reasons)
        val risk = when {
            base.highRisk -> base.risk
            sensitive || threat != null || present("urgency_plus_credential") || present("reward_plus_payment") -> RiskLevel.HIGH
            else -> RiskLevel.MEDIUM
        }
        return base.copy(risk = risk, category = if (otp!=null) com.example.digitalsathi.detection.Category.CREDENTIAL else if (sensitive) com.example.digitalsathi.detection.Category.BANK else base.category, reasons = (reasons + base.reasons.filterNot {
            it.startsWith("No obvious risk")
        }).distinct(), featureValues = values)
    }
}
