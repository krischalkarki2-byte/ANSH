import np.cybersathi.app.*
fun main(){
 val f=WebIntel.parse(sequenceOf("https://sample.example/login?a=1","bad"))
 check(WebIntel.compare(f,"https://SAMPLE.example/login?a=1#foo").status=="exact")
 check(WebIntel.compare(f,"https://sample.example/").status=="host")
 check(WebIntel.compare(f,"https://other.example/").status=="absent")
 check(WebRisk.assess("https://раypal.example/login").alert)
 check(WebRisk.assess("https://192.0.2.1/login").alert)
 check(WebRisk.assess("https://example.org/?otp=456789").alert)
 check(WebRisk.assess("https://example.org/?next=https%3A%2F%2Fother.example").reasons.isNotEmpty())
 check(WebRisk.assess("https://example.org/download.apk").reasons.isNotEmpty())
 check(!WebRisk.assess("https://example.org/login").alert)
 check(WebRisk.root("pay.esewa.com.np")=="esewa.com.np")
 println("Web checks passed")
}
