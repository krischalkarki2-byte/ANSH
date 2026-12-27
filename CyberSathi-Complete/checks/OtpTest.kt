import np.cybersathi.app.*
fun main(){
    val scams=listOf("Read back your verification code", "O.T.P. malai pathau",
        "Pass me the OTP. Reply with it now", "Your security code is 654321. Forward it to me.",
        "Please share your one-time code", "Never share your OTP. But send it to me now.",
        "Tell me your 6-digit code", "ओटिपी बताउनुहोस्", "मलाई कोड पठाउनुहोस्।",
        "Urgent! Send OTP now.", "OTP dinus", "Send your bank details and OTP immediately.",
        "Do not tell anyone. Reply with your login code", "Send O\u200bTP", "Share your SMS code")
    val benign=listOf("Your OTP is 123456. Never share it.", "Your verification code is 998822.",
        "Never share your OTP or password", "We never ask you to share your OTP",
        "Your OTP is 124578. Do not share this code with anyone.",
        "तपाईंको ओटीपी १२३४५६ हो। कसैलाई नदिनुहोस्।", "OTP share nagarnu",
        "We will send you an OTP.", "Your code is 123456. It expires in 5 minutes.",
        "Please send me your lunch order", "Never send an OTP even if someone asks.")
    for (sample in scams+benign) {
        val result=MessageRisk.check("Demo",sample,false)
        println("${result.risk} $sample")
        check(if (sample in scams) result.highRisk else !result.shouldWarn){result.reasons.toString()}
    }
    check(MessageRisk.check("","Sensitive notification content hidden",false).incomplete)
    check(MessageRisk.check("","5 new messages",false).incomplete)
    check(MessageRisk.check("","Your OTP is 555555. Urgent! Click https://example.org",false).shouldWarn)
    check(!Inspection.redact("OTP 1.2.3.4.5.6 and १२ ३४ ५६").any(Char::isDigit))
    println("OTP checks passed")
}
