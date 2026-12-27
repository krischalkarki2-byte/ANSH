CyberSathi 1.3.0  |  Windows build and USB install

For a phone with the previous CyberSathi installation, use the same Windows user and Android debug keystore that signed it. Android rejects updates from another signing key. Keep the installed copy and its reports if you see INSTALL_FAILED_UPDATE_INCOMPATIBLE. Do not uninstall it to troubleshoot.

1. Install JDK 17, Android SDK Platform 35, Build Tools 35.0.0, and Android Platform Tools. Set JAVA_HOME to your JDK 17 folder or install Temurin 17. ANDROID_HOME can override the normal Android Studio SDK path.
2. Connect one unlocked test phone with USB debugging enabled. Accept the phone's USB prompt.
3. Extract CyberSathi-1.3.0.zip. Open PowerShell inside the extracted CyberSathi folder containing this file and run

    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Build-Install-CyberSathi.ps1

The process-only policy applies to this script invocation. Inspect the script before running it. Allow internet access for the first Gradle build. Type YES at the install prompt if you want to install. The script never uninstalls anything. The built file is in CyberSathi-Complete\app\build\outputs\apk\debug\app-debug.apk.

For community setup, testing instructions and limitations read CyberSathi-Complete\START-HERE.txt. The separately supplied CyberSathi-1.3.0.apk uses the same test signature as the supplied 1.2.1 APK. If you previously used this script, continue using the script on the same PC with the same key.

For optional Gmail read-only access, follow GMAIL-SETUP.txt. Use the SHA-1 shown by the installed app under Protection > Gmail protection > Google setup details.
