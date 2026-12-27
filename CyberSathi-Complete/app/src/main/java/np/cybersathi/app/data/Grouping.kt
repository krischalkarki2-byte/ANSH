package np.cybersathi.app.data

import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

object Grouping {
    fun find(rows:JSONArray,key:String):JSONObject? {
        if (key.isBlank()) return null
        for (i in 0 until rows.length()) {
            val row=rows.getJSONObject(i)
            if (row.optString("key")==key) return row
        }
        return null
    }
    fun merge(rows:JSONArray,event:JSONObject,now:Long):JSONArray {
        val prev=find(rows,event.optString("key"))
        val id=prev?.getString("id") ?: UUID.randomUUID().toString()
        val first=prev?.optLong("first",prev.getLong("time")) ?: now
        event.put("id",id).put("first",first).put("time",now)
            .put("count",(prev?.optInt("count",1) ?: 0)+1)
            .put("confirmed",event.optBoolean("confirmed") || prev?.optBoolean("confirmed")==true)
            .put("closed",false)
        if (prev?.optString("risk")=="high" && event.optString("risk")!="high") {
            for (field in listOf("title","details","risk")) event.put(field,prev.optString(field))
        }
        val list=JSONArray().put(event)
        for (i in 0 until rows.length()) {
            val old=rows.getJSONObject(i)
            if (old.optString("id")!=id) list.put(old)
        }
        return list
    }
}
