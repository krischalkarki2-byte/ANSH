# Website checks in CyberSathi 1.1.0

Select Scan → Website in Android. Paste a URL and enable online checks for DNS and feed comparison. The browser preview has simplified rules only. No suspicious page is opened or executed.

## What the result means

- High risk means strong warning signs such as an exact OpenPhish match, security DNS blocking address, deceptive URL credentials, a suspected financial brand imitation or a sensitive request over HTTP. Stop and contact the institution separately.
- Needs review means weaker indicators such as a shortened link, a different listed URL on the same host or a prior report. Shared hosting can serve unrelated sites.
- Inconclusive can indicate unavailable network evidence. If other warning signs exist they remain visible.
- No strong signals means no warning was detected in the available evidence. New threats, compromised legitimate websites and scams with ordinary URLs can pass these checks. No percentage accuracy has been established.

## How it works

1. Parse the URL and normalize the hostname. Use the supplied public suffix rules to identify domain boundaries. These are domain parsing rules, not a scam database.
2. Check user information, unusual ports, unencrypted transport, numeric addresses, subdomain depth, account actions, brand references, selected lookalike characters, mixed scripts, executable filenames, external URLs in parameters and sensitive parameter names. The app does not follow redirects or inspect page contents.
3. Compare the hostname with local confirmed reports and, when configured, the cached community vote feed. Reports cannot by themselves trigger automatic DNS blocking.
4. Optional online mode queries Cloudflare Security for the hostname's IPv4 record. It also downloads the OpenPhish community feed from https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt and compares locally. HTTP scheme, host, nondefault port, path and query are retained in the comparison. Fragments are ignored. Exact matches and host-only matches are distinguished. The count shows distinct URL hashes loaded, not attributes. Coverage and freshness vary. Check provider licensing before commercial use.
5. The Android background guard only sees supported DNS requests. The full URL analysis and online comparison are manual scanner features.

## Data handling

The scanner never sends the submitted full link to either provider. Online providers can observe the connection IP. OpenPhish hashes remain in process memory for reuse for up to one hour before refresh. No persistent copy of the downloaded list is created. Flagged manual scans create local reports grouped by hostname. App-private preferences store up to 200 incident summaries including hostname, pattern digest, reasons and timestamps. These summaries are not separately encrypted. Optional evidence is encrypted with Android Keystore. The report does not save the URL path or query. Local reports can be deleted from Reports or Protection.

With community matching enabled, confirmed or manually reported eligible websites contribute an account-linked hostname hash to the configured Supabase project. A hash can be matched against guesses. Withdraw the vote and sync before local deletion if you want to retract it.

## Verification

Use https://example.org for a live lookup. Use https://192.0.2.1/login and https://example.org/download.apk as offline examples. Paste them into the scanner only. The automated tests use synthetic feed entries to test exact, host-only and unrelated matches. A representative independent labeled dataset would be required to estimate false positives and recall.
