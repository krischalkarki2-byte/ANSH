import np.cybersathi.app.MessageRisk

fun main() {
    val recent = np.cybersathi.app.monitor.RecentMessages()
    recent.observe("sender A","offer 101",1L)
    val second = recent.observe("sender B","offer 102",500L)
    check(second["sender_change_indicator"] == 1.0)
    check(second["similar_message_repetition"] == 1.0)
    check(recent.observe("sender A","offer 101",700000L)["similar_message_repetition"] == 0.0)
    val cases = listOf(
        "Aama, mero naya number ho. Turuntai paisa pathaunu." to true,
        "तपाईंको खाता बन्द हुनेछ। तुरुन्त OTP पठाउनुहोस्।" to true,
        "Please check https://esewa-verify.example/path" to true,
        "Free recharge! Click https://offers.example" to true,
        "Your OTP is 123456. Never share it." to false,
        "See you for lunch tomorrow" to false,
        "Win a prize! Send your password immediately." to true,
        "Khata banda huncha, OTP pathau" to true
    )
    for ((index,example) in cases.withIndex()) {
        val result = MessageRisk.check("",example.first,false,1000L,recent.observe("sender",example.first,800000L+index))
        println("Case ${index+1}: ${result.risk}, ${result.featureValues.values.count { it != null }} available")
        check(result.featureValues.size == 100)
        check(result.shouldWarn == example.second)
    }
}
