import np.cybersathi.app.*
import np.cybersathi.app.monitor.VisibleMessages
import np.cybersathi.app.monitor.VisibleMessages.Item

fun main(){
    fun extract(events:List<Item> = listOf(),title:String="Demo",body:String="",big:String="",group:Boolean=false,
                lines:List<String> = listOf())=VisibleMessages.select(title,events,big,body,lines,false,600000,group)
    val items=listOf(Item("111","Send OTP now",599000),Item("222","My bus is here",599500),
        Item("","I am outside",599600,false),Item("333","Stale",1))
    val batch=extract(items)
    check(batch.size==2)
    check(batch.filter { MessageRisk.check(it.sender,it.body,it.incomplete).shouldWarn }.single().sender=="111")
    check(extract(title="+977 9800000000",body="Message hidden",big="Send your OTP now").single().body=="Send your OTP now")
    check(extract(title="OTP 123456",body="Send OTP now").single().sender=="")
    check(extract(body="Sensitive notification content hidden").single().incomplete)
    check(extract(lines=listOf("send OTP","lunch")).none { it.sender.isNotEmpty() })
    check(extract(listOf(Item("","Send OTP",0,false))).isEmpty())
    check(extract(title="Group",group=true,body="Send OTP").single().sender.isBlank())
    check(extract(title="Bank",body="Send your OTP…").single().incomplete)
    println("Notification selection and attribution checks passed")
}
