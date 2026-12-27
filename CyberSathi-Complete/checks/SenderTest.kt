import np.cybersathi.app.SmsSender
fun main(){
 check(SmsSender.choose("tel:+9779800000000","Name")=="+9779800000000")
 check(SmsSender.choose(null,"Bank","12345")=="12345")
 check(SmsSender.choose(null,"Bank")=="Bank")
 check(SmsSender.choose(null,"")=="")
 val pair=SmsSender.merge("111","222")
 check(SmsSender.merge(pair,"111")=="111\n222")
 check(SmsSender.complaint(pair).endsWith("111\n222"))
 check("unavailable" in SmsSender.complaint(""))
 println("Sender checks passed")
}
