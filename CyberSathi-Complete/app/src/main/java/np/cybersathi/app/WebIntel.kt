package np.cybersathi.app

import java.net.*
import javax.net.ssl.HttpsURLConnection
import java.security.MessageDigest
import java.util.Base64

object WebIntel {
    data class Feed(val urls:Set<String>,val hosts:Set<String>,val time:Long)
    data class Result(val status:String,val size:Int)
    @Volatile private var cache:Feed?=null
    private fun hash(s:String)=Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(s.toByteArray()))
    private fun keys(value:String):Pair<String,String>{
        val uri=URI(if(value.contains("://")) value else "https://$value")
        val scheme=uri.scheme.lowercase()
        require(scheme=="http" || scheme=="https")
        val host=IDN.toASCII(requireNotNull(uri.host).trimEnd('.')).lowercase()
        val port=if(uri.port<0 || uri.port==(if(scheme=="https")443 else 80)) "" else ":${uri.port}"
        val path=uri.rawPath.orEmpty().ifEmpty { "/" }
        return hash("$scheme://$host$port$path"+(uri.rawQuery?.let{"?$it"}?:"")) to hash(host)
    }
    fun parse(lines:Sequence<String>):Feed {
        val urls=mutableSetOf<String>()
        val hosts=mutableSetOf<String>()
        for(line in lines.take(20000)){
            if(line.length>8192 || !line.startsWith("http",true)) continue
            val (url,host)=runCatching { keys(line.trim()) }.getOrNull() ?: continue
            urls.add(url);hosts.add(host)
        }
        require(urls.isNotEmpty())
        return Feed(urls,hosts,System.currentTimeMillis())
    }
    fun compare(feed:Feed,value:String):Result {
        val (url,host)=keys(value)
        return Result(when {
            url in feed.urls -> "exact"
            host in feed.hosts -> "host"
            else -> "absent"
        },feed.urls.size)
    }
    fun lookup(value:String):Result=runCatching {
        val old=cache
        val feed=if(old!=null && System.currentTimeMillis()-old.time in 0L..3600000L) old else {
            val c=URL("https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt").openConnection() as HttpsURLConnection
            try {
                c.connectTimeout=4500;c.readTimeout=5000;c.instanceFollowRedirects=false
                require(c.responseCode==200)
                c.inputStream.bufferedReader().useLines { parse(it) }.also { cache=it }
            } finally { c.disconnect() }
        }
        compare(feed,value)
    }.getOrDefault(Result("unavailable",0))
}
