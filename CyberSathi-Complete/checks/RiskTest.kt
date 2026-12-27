import np.cybersathi.app.*
fun main() {
 val samples = listOf(
 "https://dgwad.buzz/path" to false,
 "HTTPS://WWW.DGWAD.BUZZ./" to false,
 "https://dgwad.buzz.example/" to false,
 "https://example.org/path/dgwad.buzz" to false,
 "https://google.com" to false,
 "https://esewa.com.np" to false,
 "https://esewa-verify.example" to true,
 "https://bank.gov.np.other.example" to true,
 "https://verify-login.click" to true,
 "https://example.org@deception.example" to true)
 for ((value,expected) in samples) {
  val result = WebRisk.assess(value)
  println(result)
  check(result.alert == expected)
 }
 val bytes = "4500003800000000401100000a47ff010a47ff029c400035002400000001010000010000000000000564677761640462757a7a0000010001".chunked(2).map{it.toInt(16).toByte()}.toByteArray()
 check(bytes.size==56)
 val packet=DnsPacket.parse(bytes,bytes.size)!!
 check(packet.domain=="dgwad.buzz")
 val answer=packet.response(null)
 check(answer[31].toInt() and 15 == 2)
 check(answer[22]==bytes[20])
 check(answer[12]==bytes[16])
 for(i in 0 until bytes.size) check(DnsPacket.parse(bytes,i)==null)
 println("DNS packet checks passed")
}
