import np.cybersathi.app.gmail.*
import org.json.JSONObject
import org.json.JSONArray
import java.util.Base64

fun main(){
    val pass="mx.google.com; dkim=pass header.i=@example.org; spf=pass (domain approved); dmarc=pass (p=NONE) header.from=example.org"
    fun review(text:String,auth:String=pass,extra:String="",html:Boolean=false,reply:String="") : GmailAnalysis.Review {
        val headers=JSONArray()
        fun header(k:String,v:String){headers.put(JSONObject().put("name",k).put("value",v))}
        header("From","Demo <person@example.org>")
        if(auth.isNotEmpty())header("Authentication-Results",auth)
        if(extra.isNotEmpty())header("Authentication-Results",extra)
        if(reply.isNotEmpty())header("Reply-To",reply)
        val part=JSONObject().put("mimeType",if(html)"text/html" else "text/plain")
            .put("body",JSONObject().put("data",Base64.getUrlEncoder().withoutPadding().encodeToString(text.toByteArray())))
        val payload=JSONObject().put("headers",headers).put("parts",JSONArray().put(part))
        return GmailAnalysis.review(JSONObject().put("payload",payload)){it.replace(Regex("<[^>]+>")," ")}
    }
    val risky=review("Please send me your OTP")
    check(risky.status.getString("dmarc")=="pass" && risky.result.highRisk)
    check(risky.status.getString("dkim")=="pass" && risky.status.getString("spf")=="pass")
    check(!risky.status.toString().contains("Please send me") && !risky.status.toString().contains("person@"))
    check(review("<p>Please <b>send</b> me your OTP</p>",html=true).result.highRisk)
    check(!review("Your OTP is 123456. Never share it.").result.shouldWarn)
    check(!review("Lunch is ready").result.shouldWarn)
    check(review("Lunch is ready",reply="person@example.net").result.shouldWarn)
    check(review("Lunch is ready",pass.replace("dmarc=pass","dmarc=fail")).result.shouldWarn)
    check(review("Lunch is ready","").status.getString("dmarc")=="unknown")
    check(review("Lunch is ready",pass.replace("example.org","elsewhere.org")).status.getString("dmarc")=="unknown")
    check(review("Lunch is ready",pass,pass).status.getString("dmarc")=="unknown")
    check(review("Lunch is ready",pass.replace("mx.google.com","other.example")).status.getString("dmarc")=="unknown")
    check(review("",auth="").status.getBoolean("partial"))
    println("Gmail content, HTML, SPF/DKIM/DMARC, duplicate and unaligned headers, privacy and benign controls passed")
    val user="demo@example.org"
    var history=JSONObject()
    val fetched=mutableListOf<String>()
    val page=GmailPage { path->
        when {
            path=="profile"->JSONObject().put("emailAddress",user).put("historyId","10")
            path.startsWith("messages?")->JSONObject("""{"messages":[{"id":"a"}]}""")
            path.startsWith("history?")->history
            path.startsWith("messages/")->{
                val id=path.substringAfter('/').substringBefore('?')
                if(id=="big" && "full" in path)throw MailLimit()
                if(id=="gone")throw GmailHttp(404)
                fetched.add(id)
                JSONObject().put("id",id).put("labelIds",JSONArray().put(if(id=="out")"SENT" else "INBOX"))
            }
            else->error(path)
        }
    }
    val received=mutableListOf<String>()
    fun scan(cursor:JSONObject)=page.fetch(cursor,user){
        received.add(it.getString("id"))
        if(it.getString("id")=="big")check(it.getBoolean("limited"))
    }
    val first=scan(JSONObject())
    check(received==listOf("a") && first.getString("start")=="10")
    history=JSONObject("""{"historyId":"20","nextPageToken":"page2","history":[{"messagesAdded":[{"message":{"id":"a"}},{"message":{"id":"b"}},{"message":{"id":"b"}},{"message":{"id":"out"}},{"message":{"id":"gone"}},{"message":{"id":"big"}}]}]}""")
    val next=scan(first)
    check(next.getString("start")=="10" && next.getString("page")=="page2")
    history.remove("nextPageToken")
    val last=scan(next)
    check(last.getString("start")=="20" && last.getString("page")=="")
    check(received==listOf("a","b","big") && fetched.count{it=="b"}==1)
    check(runCatching{GmailPage{throw GmailHttp(401)}.fetch(last,user){}}.isFailure)
    check(last.getString("start")=="20")
    val recovery=GmailPage { path -> when{
        path.startsWith("history?")->throw GmailHttp(404)
        path=="profile"->JSONObject().put("historyId","40").put("emailAddress",user)
        else->JSONObject()
    }}
    val reset=recovery.fetch(last,user){error("No new messages")}
    check(reset.getBoolean("gap") && reset.getString("start")=="40")
    check(runCatching{recovery.fetch(last,"other@example.org"){}}.isFailure)
    println("Expired cursor recovery and account mismatch checks passed")
    println("Gmail history cursor, pagination, duplicate suppression, metadata fallback, removed mail, outbox exclusion and API errors passed")
}
