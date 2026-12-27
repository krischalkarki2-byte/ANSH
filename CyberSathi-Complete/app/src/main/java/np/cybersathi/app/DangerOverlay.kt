package np.cybersathi.app

import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.provider.Settings
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.os.Handler
import android.os.Looper

/** Full-screen, dismissible danger screen shown above the browser after a risky DNS-domain match. */
object DangerOverlay {
    @Volatile private var activeView: View? = null
    @Volatile private var activeManager: WindowManager? = null
    private val main = Handler(Looper.getMainLooper())

    fun show(context: Context, verdict: WebRisk.Verdict) {
        val app = context.applicationContext
        if (!Settings.canDrawOverlays(app)) return
        main.post {
            runCatching {
                dismissNow()
                val manager = app.getSystemService(Context.WINDOW_SERVICE) as WindowManager
                val root = FrameLayout(app).apply {
                    setBackgroundColor(Color.argb(246, 22, 8, 10))
                    isFocusable = true
                    isFocusableInTouchMode = true
                }

                val scroll = ScrollView(app)
                val content = LinearLayout(app).apply {
                    orientation = LinearLayout.VERTICAL
                    gravity = Gravity.CENTER_HORIZONTAL
                    setPadding(dp(app, 24), dp(app, 30), dp(app, 24), dp(app, 30))
                }

                val header = TextView(app).apply {
                    text = "⚠  सावधान!"
                    textSize = 31f
                    setTextColor(Color.WHITE)
                    typeface = Typeface.DEFAULT_BOLD
                    gravity = Gravity.CENTER
                    setPadding(0, dp(app, 10), 0, dp(app, 8))
                }
                val sub = TextView(app).apply {
                    text = "POSSIBLE DANGEROUS WEBSITE"
                    textSize = 15f
                    setTextColor(Color.rgb(255, 218, 218))
                    typeface = Typeface.DEFAULT_BOLD
                    gravity = Gravity.CENTER
                }
                val card = LinearLayout(app).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding(dp(app, 20), dp(app, 22), dp(app, 20), dp(app, 22))
                    background = GradientDrawable().apply {
                        setColor(Color.rgb(141, 22, 31))
                        cornerRadius = dp(app, 22).toFloat()
                        setStroke(dp(app, 1), Color.rgb(247, 113, 113))
                    }
                }
                val domain = TextView(app).apply {
                    text = verdict.domain
                    textSize = 21f
                    setTextColor(Color.WHITE)
                    typeface = Typeface.DEFAULT_BOLD
                    gravity = Gravity.CENTER
                }
                val reason = TextView(app).apply {
                    text = verdict.reasons.take(3).joinToString("\n• ").let { if (it.isBlank()) "Suspicious domain indicator" else "• $it" }
                    textSize = 16f
                    setTextColor(Color.WHITE)
                    setPadding(0, dp(app, 16), 0, dp(app, 12))
                }
                val nepali = TextView(app).apply {
                    text = "यो डोमेन शंकास्पद देखिएको छ। कृपया पासवर्ड, OTP, PIN वा भुक्तानी विवरण नहाल्नुहोस्।"
                    textSize = 17f
                    setTextColor(Color.WHITE)
                    setPadding(0, dp(app, 8), 0, dp(app, 10))
                }
                val limitation = TextView(app).apply {
                    text = "CyberSathi ले डोमेन नाम मात्र जाँच गरेको हो; वेबसाइटको पूरा पृष्ठ वा त्यसमा लेखिएको सामग्री पढेको होइन। यो फोनको DNS अनुरोध हो—पछाडि चलिरहेको अर्को एपले पनि अनुरोध गरेको हुन सक्छ।"
                    textSize = 13f
                    setTextColor(Color.rgb(255, 225, 225))
                    setPadding(0, dp(app, 6), 0, 0)
                }
                card.addView(domain)
                card.addView(reason)
                card.addView(nepali)
                card.addView(limitation)

                val safeButton = Button(app).apply {
                    text = "Open CyberSathi reports"
                    textSize = 16f
                    isAllCaps = false
                    setTextColor(Color.rgb(90, 15, 20))
                    setOnClickListener {
                        dismissNow()
                        val launch = Intent(app, MainActivity::class.java)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                            .putExtra("open_reports", true)
                        app.startActivity(launch)
                    }
                }
                val dismissButton = Button(app).apply {
                    text = "Dismiss warning"
                    textSize = 15f
                    isAllCaps = false
                    setTextColor(Color.WHITE)
                    background = GradientDrawable().apply {
                        setColor(Color.rgb(83, 20, 26))
                        cornerRadius = dp(app, 14).toFloat()
                        setStroke(dp(app, 1), Color.rgb(230, 150, 150))
                    }
                    setOnClickListener { dismissNow() }
                }
                content.addView(header, matchWidth())
                content.addView(sub, matchWidth())
                content.addView(card, LinearLayout.LayoutParams(-1, -2).apply {
                    topMargin = dp(app, 22)
                    bottomMargin = dp(app, 20)
                })
                content.addView(safeButton, matchWidth())
                content.addView(dismissButton, matchWidth().apply { topMargin = dp(app, 10) })
                scroll.addView(content)
                root.addView(scroll, FrameLayout.LayoutParams(-1, -1))

                val params = WindowManager.LayoutParams(
                    WindowManager.LayoutParams.MATCH_PARENT,
                    WindowManager.LayoutParams.MATCH_PARENT,
                    WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
                    WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN or WindowManager.LayoutParams.FLAG_DIM_BEHIND,
                    PixelFormat.TRANSLUCENT
                ).apply {
                    gravity = Gravity.CENTER
                    dimAmount = 0.55f
                    softInputMode = WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN
                }
                manager.addView(root, params)
                activeManager = manager
                activeView = root
            }
        }
    }

    fun dismiss(context: Context? = null) {
        main.post { dismissNow() }
    }

    private fun dismissNow() {
        val view = activeView ?: return
        val manager = activeManager
        runCatching { manager?.removeView(view) }
        activeView = null
        activeManager = null
    }

    private fun dp(context: Context, value: Int): Int =
        (value * context.resources.displayMetrics.density).toInt()

    private fun matchWidth() = LinearLayout.LayoutParams(-1, -2)
}
