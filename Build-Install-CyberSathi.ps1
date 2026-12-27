$ErrorActionPreference = 'Stop'

Write-Host "`n=== CyberSathi: build and install ===`n" -ForegroundColor Cyan

$project = Join-Path $PSScriptRoot 'CyberSathi-Complete'
if (-not (Test-Path (Join-Path $project 'gradlew.bat'))) {
    throw "Project folder not found: $project. Extract the complete ZIP and run this script beside CyberSathi-Complete."
}

# Prefer Temurin JDK 17; Gradle 8.9 in this project should not run on Java 25.
$jdk17 = $null
if ($env:JAVA_HOME -and (Test-Path (Join-Path $env:JAVA_HOME 'bin\java.exe'))) {
    $release = Join-Path $env:JAVA_HOME 'release'
    if ((Test-Path $release) -and (Test-Path (Join-Path $env:JAVA_HOME 'bin\javac.exe')) -and
        ((Get-Content $release -Raw) -match 'JAVA_VERSION="17\.')) { $jdk17 = $env:JAVA_HOME }
}
if (-not $jdk17) {
    $adoptium = Join-Path $env:ProgramFiles 'Eclipse Adoptium'
    if (Test-Path $adoptium) {
        $candidate = Get-ChildItem $adoptium -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^jdk-17' } |
            Sort-Object Name -Descending |
            Select-Object -First 1
        if ($candidate) { $jdk17 = $candidate.FullName }
    }
}
if (-not $jdk17) {
    throw 'JDK 17 was not found. Install Eclipse Temurin JDK 17, reopen PowerShell, and rerun this script.'
}
$env:JAVA_HOME = $jdk17
$env:Path = "$env:JAVA_HOME\bin;$env:Path"
Write-Host "JDK: $env:JAVA_HOME" -ForegroundColor Green
Write-Host "Using JDK 17."

# Resolve Android SDK; allow ANDROID_HOME to override the usual Windows location.
$sdk = $env:ANDROID_HOME
if (-not $sdk -or -not (Test-Path $sdk)) {
    $sdk = Join-Path $env:LOCALAPPDATA 'Android\Sdk'
}
if (-not (Test-Path $sdk)) { throw "Android SDK not found at $sdk. Install it using Android Studio SDK Manager." }
$env:ANDROID_HOME = $sdk
$env:ANDROID_SDK_ROOT = $sdk
$env:Path = "$sdk\platform-tools;$env:Path"
Write-Host "Android SDK: $sdk" -ForegroundColor Green

$required = @(
    (Join-Path $sdk 'platforms\android-35'),
    (Join-Path $sdk 'build-tools\35.0.0'),
    (Join-Path $sdk 'platform-tools\adb.exe')
)
$missing = @($required | Where-Object { -not (Test-Path $_) })
if ($missing.Count -gt 0) {
    Write-Host 'Missing Android SDK component(s):' -ForegroundColor Yellow
    $missing | ForEach-Object { Write-Host "  $_" -ForegroundColor Yellow }
    throw 'Install Android 15 (API 35), Android SDK Build-Tools 35.0.0 and Platform-Tools in Android Studio > SDK Manager, then rerun.'
}

Push-Location $project
try {
    Write-Host "`n[1/3] Building debug APK..." -ForegroundColor Cyan
    & .\gradlew.bat --no-daemon assembleDebug --stacktrace --console=plain
    if ($LASTEXITCODE -ne 0) { throw "Gradle build failed with exit code $LASTEXITCODE. Fix the first error above before installing." }

    $apk = Join-Path $project 'app\build\outputs\apk\debug\app-debug.apk'
    if (-not (Test-Path $apk)) { throw "Gradle reported success but APK not found: $apk" }
    Write-Host "`nBUILD SUCCESSFUL`nAPK: $apk" -ForegroundColor Green

    Write-Host "`n[2/3] Checking connected Android device..." -ForegroundColor Cyan
    $adb = Join-Path $sdk 'platform-tools\adb.exe'
    & $adb start-server | Out-Null
    $deviceLines = & $adb devices
    $deviceLines | ForEach-Object { Write-Host $_ }
    $authorized = @($deviceLines | Where-Object { $_ -match '^\S+\s+device$' })
    if ($authorized.Count -gt 1) { throw 'More than one Android device is connected. Connect just the target phone or use adb -s SERIAL install -r with the APK shown above.' }
    if ($authorized.Count -eq 0) {
        Write-Host "`nNo authorized phone found. Enable Developer options > USB debugging, connect by USB, accept the prompt, then run:" -ForegroundColor Yellow
        Write-Host "& `"$adb`" install -r `"$apk`"" -ForegroundColor White
        return
    }

    Write-Host "`n[3/3] Installing CyberSathi..." -ForegroundColor Cyan
    $confirm = Read-Host 'Install this newly built APK on the connected phone? Type YES'
    if ($confirm -ne 'YES') {
        Write-Host "Build completed. Install later with:`n& `"$adb`" install -r `"$apk`"" -ForegroundColor Green
        return
    }
    $serial = ($authorized[0] -split '\s+')[0]
    & $adb -s $serial install -r $apk
    if ($LASTEXITCODE -ne 0) {
        Write-Host 'Installation failed. If the error is INSTALL_FAILED_UPDATE_INCOMPATIBLE, the installed app has a different signing key.' -ForegroundColor Red
        throw 'ADB installation failed. Export saved reports before uninstalling any old build.'
    }
    & $adb -s $serial shell monkey -p np.cybersathi.app 1 | Out-Null
    Write-Host "`nCYBERSATHI INSTALLED AND LAUNCHED.`n" -ForegroundColor Green
} finally {
    Pop-Location
}
