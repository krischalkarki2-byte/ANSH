package np.cybersathi.app.monitor

/** Process-local duplicate tracking. Only digests, times and outcomes are kept. */
class DeliveryWindow {
    private data class Entry(val at:Long,val status:String)
    private val entries=linkedMapOf<String,Entry>()
    fun prior(key:String,now:Long,ttl:Long):String? =
        entries[key]?.takeIf { now-it.at in 0 until ttl }?.status
    fun remember(key:String,now:Long,status:String){
        if (status=="error" || status=="unsaved") return
        entries.remove(key)
        entries[key]=Entry(now,status)
        while(entries.size>250)entries.remove(entries.keys.first())
    }
}
