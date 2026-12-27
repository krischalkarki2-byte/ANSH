package np.cybersathi.app.family

import android.content.Context
import np.cybersathi.app.BuildConfig
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL

/** Minimal Supabase REST/Auth client. Never sends SMS bodies or raw URLs. */
object SupabaseApi {
    private const val PREFS = "cybersathi_supabase_session"
    private const val ACCESS = "access_token"
    private const val REFRESH = "refresh_token"

    class ApiException(val status: Int, message: String) : Exception(message)

    private fun config(c:Context) = c.getSharedPreferences("cs_public_backend",Context.MODE_PRIVATE)
    fun project(c:Context):String = BuildConfig.SUPABASE_URL.ifBlank { config(c).getString("url","").orEmpty() }
    private fun key(c:Context) = BuildConfig.SUPABASE_ANON_KEY.ifBlank { config(c).getString("key","").orEmpty() }
    fun isConfigured(c:Context) = project(c).isNotBlank() && key(c).isNotBlank()
    fun editable() = BuildConfig.SUPABASE_URL.isBlank() && BuildConfig.SUPABASE_ANON_KEY.isBlank()

    @Synchronized fun configure(c:Context,host:String,publishable:String) {
        require(editable() && !hasSession(c))
        if(host.isBlank() && publishable.isBlank()){
            config(c).edit().clear().apply()
            return
        }
        val url=host.trim().trimEnd('/').lowercase()
        val publicKey=publishable.trim()
        require(Regex("""https://[a-z0-9]{10,40}\.supabase\.co""").matches(url))
        require(Regex("""sb_publishable_[A-Za-z0-9_-]{15,160}""").matches(publicKey))
        config(c).edit().putString("url",url).putString("key",publicKey).apply()
    }

    fun hasSession(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(ACCESS, null) != null

    @Synchronized fun clearSession(context: Context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().clear().apply()
    }

    fun signIn(context: Context, email: String, password: String): String {
        requireConfigured(context)
        val result = request(context, "POST", "auth/v1/token?grant_type=password",
            JSONObject().put("email", email).put("password", password), authenticated = false)
        val json = JSONObject(result)
        val access = json.optString("access_token")
        val refresh = json.optString("refresh_token")
        if (access.isBlank() || refresh.isBlank()) throw ApiException(401, "Sign-in did not return a session. Confirm your email if required.")
        saveSession(context, access, refresh)
        return json.optJSONObject("user")?.optString("email") ?: email
    }

    fun signUp(context: Context, email: String, password: String): String {
        requireConfigured(context)
        val result = request(context, "POST", "auth/v1/signup",
            JSONObject().put("email", email).put("password", password), authenticated = false)
        val json = JSONObject(result)
        val access = json.optString("access_token")
        val refresh = json.optString("refresh_token")
        if (access.isNotBlank() && refresh.isNotBlank()) saveSession(context, access, refresh)
        return if (access.isBlank()) "Account created. Check your email, then sign in." else "Account created and signed in."
    }

    fun invoke(context: Context, function: String, body: JSONObject) =
        authorized(context,"functions/v1/$function",body)

    fun rpc(context: Context, function:String, body:JSONObject) =
        authorized(context,"rest/v1/rpc/$function",body)

    @Synchronized private fun authorized(context: Context, path:String, body: JSONObject): JSONObject {
        requireConfigured(context)
        if (!hasSession(context)) throw ApiException(401, "Sign in before using family features.")
        return try {
            JSONObject(request(context, "POST", path, body, authenticated = true))
        } catch (e: ApiException) {
            if (e.status != 401 || !refreshSession(context)) throw e
            JSONObject(request(context, "POST", path, body, authenticated = true))
        }
    }

    private fun refreshSession(context: Context): Boolean {
        val refresh = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(REFRESH, null) ?: return false
        return try {
            val json = JSONObject(request(context, "POST", "auth/v1/token?grant_type=refresh_token",
                JSONObject().put("refresh_token", refresh), authenticated = false))
            val access = json.optString("access_token")
            val nextRefresh = json.optString("refresh_token")
            if (access.isBlank() || nextRefresh.isBlank()) false else {
                saveSession(context, access, nextRefresh)
                true
            }
        } catch (_: Exception) { false }
    }

    private fun saveSession(context: Context, access: String, refresh: String) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(ACCESS, access).putString(REFRESH, refresh).apply()
    }

    private fun request(context: Context, method: String, path: String, body: JSONObject?, authenticated: Boolean): String {
        val url = URL(project(context).trimEnd('/') + "/" + path)
        val connection = (url.openConnection() as HttpURLConnection).apply {
            require(url.protocol == "https")
            instanceFollowRedirects = false
            requestMethod = method
            connectTimeout = 10_000
            readTimeout = 15_000
            setRequestProperty("apikey", key(context))
            setRequestProperty("Content-Type", "application/json")
            setRequestProperty("Accept", "application/json")
            if (authenticated) {
                val token = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(ACCESS, null)
                    ?: throw ApiException(401, "Please sign in again.")
                setRequestProperty("Authorization", "Bearer $token")
            }
            if (body != null) {
                doOutput = true
                outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
            }
        }
        try {
            val status = connection.responseCode
            val stream = if (status in 200..299) connection.inputStream else connection.errorStream
            val response = stream?.use { BufferedReader(InputStreamReader(it, Charsets.UTF_8)).readText() }.orEmpty()
            if (status !in 200..299) {
                val message = try { JSONObject(response).optString("message").ifBlank { response } } catch (_: Exception) { response }
                throw ApiException(status, message.take(300).ifBlank { "Request failed ($status)." })
            }
            return response
        } finally { connection.disconnect() }
    }

    private fun requireConfigured(context:Context) {
        if (!isConfigured(context)) throw ApiException(0, "Supabase is not configured. Add supabase.url and supabase.anonKey to android/local.properties.")
    }
}
