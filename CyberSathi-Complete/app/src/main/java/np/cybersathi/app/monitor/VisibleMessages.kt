package np.cybersathi.app.monitor

import np.cybersathi.app.OtpRisk
import np.cybersathi.app.SmsSender

/** Only notification previews supplied by Android. Never infer a sender from digits in a body. */
object VisibleMessages {
    data class Item(val sender:String,val text:String,val time:Long=0,val incoming:Boolean=true)
    data class Preview(val sender:String,val body:String,val time:Long,val incomplete:Boolean)
    fun select(title:String,items:List<Item>,big:String,regular:String,lines:List<String>,
               summary:Boolean,posted:Long,group:Boolean=false):List<Preview> {
        fun limit(sender:String,text:String,time:Long,partial:Boolean=false):Preview {
            val body=text.take(6000).trimEnd()
            val hidden=OtpRisk.unavailable(body)
            return Preview(sender.take(120),if(hidden) "" else body,time,
                partial || hidden || text.length>6000 || body.endsWith("…") || body.endsWith("..."))
        }
        val recent=items.takeLast(25).filter { it.time<=0 || it.time>=posted-300000 }
        val incoming=recent.filter { it.incoming }
        val selected=incoming.map { limit(it.sender,it.text,it.time) }.toMutableList()
        val multi=summary || group || items.size>1 || lines.size>1
        val safeTitle=if(multi || OtpRisk.mentions(title) || OtpRisk.unavailable(title)) "" else SmsSender.choose(null,title)

        // OEMs sometimes expose the readable body only in EXTRA_TEXT, even when
        // EXTRA_MESSAGES exists. Do not treat a senderless history item as incoming.
        val fallback=(listOf(regular,big)+lines.takeLast(25)).map { it.trim().take(6000) }
            .filterNot(OtpRisk::unavailable).distinct()
        val unassigned=items.isNotEmpty()
        val text=if(fallback.isEmpty())null else fallback.maxWithOrNull(
            compareBy<String> { OtpRisk.reason(it)==OtpRisk.REQUEST }.thenBy { it.length })
        if(selected.isEmpty() && items.isEmpty() && lines.size>1 && big.isBlank()){
            val parts=lines.takeLast(25).filterNot(OtpRisk::unavailable).distinct()
            if(parts.isNotEmpty()){
                selected.addAll(parts.map { limit("",it,0,true) })
            }
        }
        if(text!=null){
            val request=OtpRisk.reason(text)==OtpRisk.REQUEST
            val alreadyRead=selected.any { it.body.isNotBlank() && (it.body==text ||
                (request && OtpRisk.reason(it.body)==OtpRisk.REQUEST)) }
            // A visible disclosure request warrants a warning even if the app omitted
            // sender metadata. Never name a contact from a summary or ambiguous thread.
            if(!alreadyRead && (selected.isEmpty() && !unassigned || request)){
                val attributed=if(unassigned) "" else safeTitle
                selected.removeAll { it.body.isBlank() }
                selected.add(limit(attributed,text,0,multi || unassigned || text.length>=6000))
            }
        }
        if(selected.isEmpty() && items.isEmpty() && !summary)selected.add(limit("","",0))
        return selected
    }
}
