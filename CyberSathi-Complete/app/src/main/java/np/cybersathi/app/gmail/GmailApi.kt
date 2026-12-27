package np.cybersathi.app.gmail

import org.json.JSONObject
import org.json.JSONArray
import java.io.ByteArrayOutputStream
import java.net.URL
import java.net.URLEncoder
import javax.net.ssl.HttpsURLConnection

class GmailHttp(val status:Int):Exception()
class MailLimit:Exception()

/** One short-lived Google token in memory. Request only the account's own inbox. */
class GmailApi(private val token:String){
    fun get(path:String):JSONObject {
        val c=URL("https://gmail.googleapis.com/gmail/v1/users/me/$path").openConnection() as HttpsURLConnection
        try {
            c.instanceFollowRedirects=false
            c.useCaches=false
            c.connectTimeout=9000
            c.readTimeout=12000
            c.setRequestProperty("Authorization","Bearer $token")
            if(c.responseCode!=200)throw GmailHttp(c.responseCode)
            if(c.contentLength>2_000_000)throw MailLimit()
            val output=ByteArrayOutputStream()
            c.inputStream.use { stream ->
                val bytes=ByteArray(8192)
                while(true){
                    val n=stream.read(bytes)
                    if(n<0)break
                    if(output.size()+n>2_000_000)throw MailLimit()
                    output.write(bytes,0,n)
                }
            }
            return JSONObject(output.toString("UTF-8"))
        } finally { c.disconnect() }
    }
}

/** Checkpoint only after a successful page. A retry skips messages already recorded. */
class GmailPage(private val get:(String)->JSONObject) {
    fun fetch(cursor:JSONObject,account:String,accept:(JSONObject)->Unit):JSONObject {
        val next=JSONObject(cursor.toString())
        val seen=next.optJSONArray("seen")?:JSONArray()
        val ids=linkedSetOf<String>()
        val start=next.optString("start")
        val page=next.optString("page")
        var initial=start.isBlank()
        var resume=""
        var latest=""
        if(!initial){
            require(start.all(Char::isDigit))
            val path="history?labelId=INBOX&historyTypes=messageAdded&maxResults=15&startHistoryId=$start"+
                if(page.isBlank())"" else "&pageToken="+URLEncoder.encode(page,"UTF-8")
            val response=try { get(path) }catch(e:GmailHttp) {
                if(e.status!=404)throw e
                initial=true
                next.put("gap",true)
                JSONObject()
            }
            if(!initial){
                latest=response.getString("historyId")
                resume=response.optString("nextPageToken")
                val changes=response.optJSONArray("history")?:JSONArray()
                for(i in 0 until changes.length()){
                    val added=changes.getJSONObject(i).optJSONArray("messagesAdded")?:continue
                    for(j in 0 until added.length()){
                        val m=added.getJSONObject(j).getJSONObject("message")
                        val labels=m.optJSONArray("labelIds")
                        if(labels==null || inbox(labels))ids.add(m.getString("id"))
                    }
                }
            }
        }
        if(initial){
            val profile=get("profile")
            require(profile.getString("emailAddress").equals(account,true))
            latest=profile.getString("historyId")
            val list=get("messages?labelIds=INBOX&maxResults=5").optJSONArray("messages")?:JSONArray()
            for(i in list.length()-1 downTo 0)ids.add(list.getJSONObject(i).getString("id"))
        }
        val known=(0 until seen.length()).map{seen.getString(it)}.toMutableSet()
        for(id in ids) {
            require(id.matches(Regex("[A-Za-z0-9_-]{1,100}")))
            if(!known.add(id))continue
            val message=try{
                try{get("messages/$id?format=full")}
                catch(_:MailLimit){get("messages/$id?format=metadata&metadataHeaders=From&metadataHeaders=Subject&metadataHeaders=Reply-To&metadataHeaders=Authentication-Results").put("limited",true)}
            }catch(e:GmailHttp){
                if(e.status==404)continue
                throw e
            }
            if(inbox(message.getJSONArray("labelIds")))accept(message)
            seen.put(id)
            while(seen.length()>250)seen.remove(0)
        }
        next.put("seen",seen).put("page",resume).put("start",if(resume.isBlank())latest else start)
        return next
    }
    private fun inbox(labels:JSONArray)=(0 until labels.length()).any{labels.optString(it)=="INBOX"}
}
