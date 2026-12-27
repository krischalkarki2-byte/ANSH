package np.cybersathi.app

import java.text.Normalizer

/** Distinguish requests to disclose a code from issuance and security advice. */
object OtpRisk {
    const val REQUEST="Asks you to send or reveal a verification code"
    const val BAIT="Verification code combined with a link and pressure to act"
    const val NOTICE="A verification code was mentioned. Keep it private even if the sender looks familiar."
    const val HIDDEN="Android did not provide readable message text"
    private val otp=Regex("""\b(?:o[\s._-]*t[\s._-]*p|otipi|one[ -]?time[ -]?(?:code|pin|password|passcode)|(?:verification|security|login|authentication|sign[ -]?in|2fa|sms|confirmation|reset|access|bank|whatsapp|[46][ -]?digit) (?:code|pin)|(?:your|the|this|mero|tyo) code)\b|ओ[ ]?[टत][ीि][ ]?प[ीि]|कोड""")
    private val give=Regex("""\b(?:send|forward|give|share|tell|provide|disclose|reveal|relay|read (?:it |this |the code )?(?:out|back|to)|reply(?: with)?|text (?:me|us|back)|whatsapp (?:me|us)|dm (?:me|us)|message (?:me|us)|screenshot|patha\w*|dinus\w*|bhana\w*|bhannu\w*|batau\w*|deu|bolnu\w*)\b|पठा|भन्नु|दिनु|बताउ|सुनाउ|सेयर|शेयर|साझा गर""")
    private val neg=Regex("""\b(?:never|we (?:will )?send you|don't|dont|do not|did not|won't|will not|cannot|can't|shouldn't|must not|avoid|no need to|not to|not share|nobody|napatha\w*|nadi\w*|nabhana\w*|nagar\w*|na (?:patha|gar)\w*|magdaina)\b|नपठा|नदिनु|नभन्नु|नबताउ|नगर्नु|माग्दैन|नसुनाउ""")
    private val follow=Regex("""\b(?:it|that|this|malai|code|digits|number|one|here|back|to (?:us|me)|tyo|yo)\b|त्यो|यो कोड""")
    private val pressure=Regex("""\b(?:urgent\w*|immediately|suspended|blocked|locked|expires? today|claim|prize|kyc|unlock|cancel|refund|turuntai|banda)\b|तुरुन्त|बन्द|रोक्का""")
    private val hidden=Regex("""(?:\d+ )?new (?:text )?messages?|(?:sensitive )?(?:notification |message )?(?:content )?(?:hidden|redacted)|(?:hidden|sensitive) (?:notification |message )?content|\[hidden]|\[redacted]|सन्देश लुकाइएको छ|[•*…\s]+""")
    private fun clean(s:String)=Normalizer.normalize(s,Normalizer.Form.NFKC).lowercase()
        .replace(Regex("""\p{Cf}"""),"").replace('’','\'').trim()
    fun unavailable(text:String)=text.isBlank() || hidden.matches(clean(text).trimEnd('.','!'))
    fun mentions(text:String)=otp.containsMatchIn(clean(text))
    fun reason(text:String):String? {
        val s=clean(text).replace(Regex("""\bo[\s._-]*t[\s._-]*p\b"""),"otp")
        var previous=false
        for(part in s.split(Regex("""[!?;।\n]+|\.(?:\s+|$)|\b(?:but|however|instead|tara|except)\b|तर\s+"""))) {
            val clause=part.trim()
            if(clause.isEmpty())continue
            val code=otp.containsMatchIn(clause)
            if (!neg.containsMatchIn(clause) && give.containsMatchIn(clause) &&
                (code || previous && follow.containsMatchIn(clause))) return REQUEST
            previous=code
        }
        if(otp.containsMatchIn(s) && pressure.containsMatchIn(s) &&
            Regex("""https?://|www\.""").containsMatchIn(s))return BAIT
        return null
    }
}
