import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val localSupabaseProperties = Properties()
val localSupabaseFile = rootProject.file("local.properties")
if (localSupabaseFile.exists()) {
    localSupabaseFile.inputStream().use { localSupabaseProperties.load(it) }
}
fun buildConfigString(value: String): String = "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\""

android {
    namespace = "np.cybersathi.app"
    compileSdk = 35
    buildToolsVersion = "35.0.0"

    defaultConfig {
        applicationId = "np.cybersathi.app"
        minSdk = 26
        targetSdk = 35
        versionCode = 10
        versionName = "1.3.0"
        buildConfigField("String", "SUPABASE_URL", buildConfigString(localSupabaseProperties.getProperty("supabase.url", "")))
        buildConfigField("String", "SUPABASE_ANON_KEY", buildConfigString(localSupabaseProperties.getProperty("supabase.anonKey", "")))
    }

    buildFeatures { buildConfig = true }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }
}

dependencies { implementation("com.google.android.gms:play-services-auth:21.3.0") }
