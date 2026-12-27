import np.cybersathi.app.MessageRisk
import np.cybersathi.app.OtpRisk
import np.cybersathi.app.monitor.VisibleMessages
import np.cybersathi.app.monitor.VisibleMessages.Item
import np.cybersathi.app.monitor.DeliveryWindow

fun main(){
    val text="Please send me your OTP"
    val title="Saved Contact"
    fun previews(body:String=text,big:String="",items:List<Item> = listOf(),summary:Boolean=false,
                 lines:List<String> = listOf())=VisibleMessages.select(title,items,big,body,lines,summary,600000)
    val cases=listOf(
        previews(),
        previews(body="",big=text),
        previews(big="This is a much longer and completely unrelated preview."),
        previews(items=listOf(Item("12345",text,599000))),
        previews(items=listOf(Item("",text,599000,false))),
        previews(items=listOf(Item("Contact","Sensitive notification content hidden",599000))),
        previews(summary=true),
        previews(body="2 new messages",summary=true,lines=listOf("Hello",text)),
        previews(body="New message",big=text,summary=true)
    )
    cases.forEachIndexed { index,items ->
        val item=items.single { it.body==text }
        val verdict=MessageRisk.check(item.sender,item.body,item.incomplete)
        check(verdict.highRisk && verdict.shouldWarn && OtpRisk.REQUEST in verdict.reasons)
        if(index>=4)check(item.sender.isBlank())
        println("Notification variant "+(index+1)+" => "+verdict.risk)
    }
    check(previews().single().sender==title)
    check(previews(items=listOf(Item("12345",text,599000))).single().sender=="12345")
    check(previews(body="",items=listOf(Item("",text,599000,false))).isEmpty())
    check(previews(body="Sensitive notification content hidden").single().body.isBlank())
    check(!MessageRisk.check(title,"Never send me your OTP.",false).shouldWarn)
    check(!MessageRisk.check(title,"Your OTP is 123456. Never share it.",false).shouldWarn)
    val seen=DeliveryWindow()
    seen.remember("a",10,"flagged")
    check(seen.prior("a",20,900000L)=="flagged")
    check(seen.prior("b",20,900000L)==null)
    check(seen.prior("a",900010,900000L)==null)
    seen.remember("b",20,"error")
    check(seen.prior("b",25,900000L)==null)
    println("OTP request, sender separation, hidden content, benign controls and duplicate window passed")
}
