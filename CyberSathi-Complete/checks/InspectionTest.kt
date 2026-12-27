import np.cybersathi.app.*
import np.cybersathi.app.data.Grouping
import org.json.*
fun main(){
    val requests=listOf("Send me your bank account details.","Provide your account number and PIN.",
        "Share your debit card information.", "Send your CVV to verify your account.",
        "आफ्नो बैंक खाताको विवरण पठाउनुहोस्।","आफ्नो खाता नम्बर र गोप्य कोड दिनुहोस्।","एटीएम कार्डको विवरण पठाउनुहोस्।",
        "Bank ko details pathaunu.","Account number ra PIN dinus.","ATM ko details pathau.")
    requests.forEach { check(MessageRisk.check("",it,false).highRisk){it} }
    listOf("Never share your bank details.","Never share your OTP with anyone.","खाताको विवरण नदिनुहोस्।",
        "Bank ko details napathaunu.", "Dinner is at six").forEach {
        check(!MessageRisk.check("",it,false).shouldWarn){it}
    }
    val email=Inspection.email("","","From: Bank <support@example.org>\r\nReply-To: accounts@example.net\r\nAuthentication-Results: mail.local;\r\n dmarc=fail\r\n\r\nYour invoice is attached.",false)
    check(email.highRisk && email.reasons.any{it.contains("Reply-To")})
    check(Inspection.email("","Invoice","Run your invoice.exe",false).shouldWarn)
    check(!Inspection.email("a@example.org","Lunch","See you at noon",false).shouldWarn)
    check(Inspection.email("","","",true).incomplete)
    val redacted=Inspection.redact("OTP 123456 PIN १२३४ card 4444 4444 4444 4444 password: topSecret! CVV 912")
    check(redacted.none(Char::isDigit) && "topSecret" !in redacted){redacted}
    val key=Inspection.key("Web","https://EXAMPLE.org/path")
    check(key==Inspection.key("Web","example.org."))
    check(Inspection.key("SMS"," SEND OTP 123456  now ")==Inspection.key("SMS","send otp 999999 now"))
    fun row() = JSONObject().put("key",key).put("source","Web")
    val one=Grouping.merge(JSONArray(),row().put("confirmed",true).put("risk","high"),10L)
    val two=Grouping.merge(one,row(),20L)
    val latest=two.getJSONObject(0)
    check(two.length()==1 && latest.getInt("count")==2 && latest.getBoolean("confirmed") && latest.getLong("first")==10L && latest.getLong("time")==20L && latest.getString("risk")=="high")
    check(Grouping.merge(two,row().put("key","other"),30L).length()==2)
    val json=JSONObject("""{"Question":[{"name":"example.org"}],"Status":0,"Answer":[{"type":1,"data":"0.0.0.0"}]}""")
    check(LiveDns.parse(json,"example.org")=="filtered")
    check(LiveDns.parse(json.put("Status",3),"example.org")=="missing")
    check(LiveDns.parse(json.put("Status",2),"example.org")=="unavailable")
    check(LiveDns.lookup("private.local")=="skipped")
    println("Bank, email, redaction, grouping and DNS assertions passed")
}
