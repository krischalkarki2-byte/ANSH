package np.cybersathi.app

object SmsSender {
    private val phone=Regex("""\+?[0-9() -]{3,28}""")
    fun choose(uri:String?,vararg labels:String?):String {
        val values=labels.mapNotNull { it?.trim()?.takeIf(String::isNotBlank) }
        val tel=uri?.takeIf { it.startsWith("tel:",true) }?.substringAfter(':')?.substringBefore(';')
        return (listOfNotNull(tel)+values).firstOrNull { phone.matches(it) && it.count(Char::isDigit)>=3 }
            ?: values.firstOrNull { it.length<=60 && it.none(Char::isISOControl) }.orEmpty()
    }
    fun merge(previous:String,value:String):String =
        (previous.lines()+value.trim().replace(Regex("""[\p{Cc}\p{Cf}]""")," ").take(120))
            .filter(String::isNotBlank).distinct().takeLast(50).joinToString("\n")
    fun complaint(numbers:String):String = if(numbers.isBlank())
        "SMS sender unavailable. Check the original conversation and attach a screenshot."
        else "Reported SMS numbers / sender labels (unverified, may be spoofed):\n$numbers"
}
