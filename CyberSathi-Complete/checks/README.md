# Verification

The Android debug APK uses Gradle 8.9, Android Gradle Plugin 8.7.3, Kotlin 2.1.0, JDK 17 and the Android 35 platform. Its version code is 10. The build used the existing workspace development key. Do not distribute it as a production release. The Windows Gradle and USB path still needs testing on the target computer.

## Repeat the Kotlin checks

With Kotlin 2.1 and the org.json JVM library available, use the project root. For example, on macOS or Linux with the JSON jar at the indicated path, run the following.

```sh
JSON_JAR=/path/to/json-20240303.jar
K=app/src/main/java/np/cybersathi/app
kotlinc app/src/main/java/com/example/digitalsathi/detection/*.kt \
  "$K"/gmail/GmailApi.kt "$K"/gmail/GmailAnalysis.kt "$K"/OtpRisk.kt "$K"/monitor/VisibleMessages.kt "$K"/SmsSender.kt "$K"/WebIntel.kt "$K"/MessageRisk.kt "$K"/WebRisk.kt "$K"/Inspection.kt "$K"/DnsPacket.kt \
  "$K"/monitor/DeliveryWindow.kt "$K"/monitor/RecentMessages.kt "$K"/data/Grouping.kt checks/*.kt \
  -cp "$JSON_JAR" -include-runtime -d tests.jar
for entry in MessageTestKt RiskTestKt InspectionTestKt SenderTestKt WebIntelTestKt OtpTestKt PreviewTestKt NotificationTestKt GmailTestKt; do
  java -cp "tests.jar:app/src/main/resources:$JSON_JAR" "$entry" || exit 1
done
```

## Repeat the database checks

From the checks directory, use Node 22+ and run the following.

```sh
npm install --no-save @electric-sql/pglite@0.6.4
node CommunityTest.mjs
```

The script creates isolated in-memory PostgreSQL roles, identities and tables. It tests permissions, duplicate upserts, the two-account threshold, third-party visibility, withdrawal, expiry and the rate limit. No external server is used.

## Device acceptance

Use the demo sequence in START-HERE.txt. Confirm notification access and test all enabled mail apps. Verify masked evidence after restarting the app and check the email draft without sending it. Verify DNS guard startup and shutdown on both Wi-Fi and mobile data. Verify behavior when access is denied, DNS is unavailable, an account signs out, or a phone restarts. Repeat the community walkthrough with a dedicated hosted test project before a public demo.

Gmail tests use local API fixtures. Use ../GMAIL-SETUP.txt from the project root for real device tests with Google OAuth consent, disabled Gmail notifications, background scheduling, manual checks, warning-only mode and disconnection.
