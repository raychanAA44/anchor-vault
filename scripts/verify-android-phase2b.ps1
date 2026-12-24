<#
.SYNOPSIS
  Anchor Vault Android 16 (API 36+) Phase 2B end-to-end verification script.
  Builds :demo-harness Debug & Release APKs, enforces 5-permission invariance +
  zipalign -c -P 16 + apksigner + dual-ABI 16KB ELF + Release strip/JNI export checks,
  then runs 7 runtime probes on a connected Android device or headless x86_64 emulator.
#>
param(
    [string]$AndroidNativeDir = 'D:\.android-wt\r7-04\apps\mobile\android-native',
    [string]$CargoTargetDir = 'D:\.cargo-target\anchor-vault',
    [string]$AndroidSdk = 'D:\AndroidSdk',
    [string]$JavaHome = 'C:\Users\Administrator\.jdks\jbr-17.0.14',
    [string]$AvdName = 'av_r7_04_api37',
    [string]$SystemImage = 'system-images;android-37.0;google_apis_playstore;x86_64',
    [string]$OutDir = 'E:\AppData\Local\Temp\anchor-r7-04\phase2b_evidence',
    [ValidateSet('release', 'debug')]
    [string]$RuntimeVariant = 'release',
    [switch]$SkipBuild,
    [switch]$SkipRuntime,
    [switch]$ForceRecreateAvd,
    [switch]$Require16KbPageSize
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$adbHome = if ($env:ANDROID_USER_HOME) { $env:ANDROID_USER_HOME } else { Join-Path $env:USERPROFILE '.android' }
$env:ANDROID_USER_HOME = $adbHome
$env:JAVA_HOME = $JavaHome
$env:ANDROID_HOME = $AndroidSdk
$env:ANDROID_SDK_ROOT = $AndroidSdk
$env:CARGO_TARGET_DIR = $CargoTargetDir
$env:ANCHOR_MOBILE_FFI_TARGET_DIR = $CargoTargetDir

$buildTools = Join-Path $AndroidSdk 'build-tools\36.0.0'
$aapt2 = Join-Path $buildTools 'aapt2.exe'
$zipalign = Join-Path $buildTools 'zipalign.exe'
$apksigner = Join-Path $buildTools 'apksigner.bat'
$adb = Join-Path $AndroidSdk 'platform-tools\adb.exe'
$avdmanager = Join-Path $AndroidSdk 'cmdline-tools\latest\bin\avdmanager.bat'
$emulator = Join-Path $AndroidSdk 'emulator\emulator.exe'
$ndkBin = Join-Path $AndroidSdk 'ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\bin'
$readelf = Join-Path $ndkBin 'llvm-readelf.exe'
$llvmNm = Join-Path $ndkBin 'llvm-nm.exe'

$logFile = Join-Path $OutDir 'phase2b_run.log'
$exitFile = Join-Path $OutDir 'phase2b_run.exit.txt'
$staticBackup = Join-Path $OutDir 'phase2b_static_gate.log'

if ($SkipBuild -and (Test-Path $logFile)) {
    if (Select-String -Path $logFile -Pattern 'ZIPALIGN_RELEASE_EXIT=0|ZIPALIGN_DEBUG_EXIT=0' -Quiet) {
        Copy-Item -Force $logFile $staticBackup
    } elseif (-not (Test-Path $staticBackup)) {
        Copy-Item -Force $logFile $staticBackup
    }
}
$staleFiles = @(
    $logFile,
    $exitFile,
    (Join-Path $OutDir 'probe_report.json'),
    (Join-Path $OutDir 'dumpsys_autofill.txt'),
    (Join-Path $OutDir 'dumpsys_meminfo_autofill.txt'),
    (Join-Path $OutDir 'logcat_harness.txt'),
    (Join-Path $OutDir 'emulator.stdout.log'),
    (Join-Path $OutDir 'emulator.stderr.log')
)
Remove-Item -Force -ErrorAction SilentlyContinue $staleFiles

function Log([string]$msg) {
    $line = "[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $msg
    Add-Content -Path $logFile -Encoding UTF8 -Value $line
    Write-Output $line
}

$startedEmulator = $false
$emuProc = $null

function Wait-AdbReady([int]$TimeoutSec = 360) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $lastState = ''
    $offlineSince = $null
    $lastReconnectAt = $null
    $stableHits = 0

    while ((Get-Date) -lt $deadline) {
        if ($startedEmulator -and $emuProc -and $emuProc.HasExited) {
            throw "Emulator exited prematurely with code $($emuProc.ExitCode)"
        }
        $ErrorActionPreference = 'Continue'
        $devOut = @(& $adb devices 2>&1)
        $ErrorActionPreference = 'Stop'

        $deviceLine = $devOut | Where-Object { $_ -match '^(\S+)\t(device|offline|authorizing|unauthorized)$' } | Select-Object -First 1
        $curState = 'none'
        $statusOnly = 'none'
        if ($deviceLine -and ($deviceLine -match '^(\S+)\t(\S+)$')) {
            $curState = "$($Matches[1]):$($Matches[2])"
            $statusOnly = $Matches[2]
        }

        if ($curState -ne $lastState) {
            Log ("  [adb-wait] state=$curState")
            $lastState = $curState
        }

        if ($statusOnly -eq 'device') {
            $offlineSince = $null
            $ErrorActionPreference = 'Continue'
            $bc = (& $adb shell getprop sys.boot_completed 2>$null | Out-String).Trim()
            $pm = (& $adb shell pm path android 2>$null | Out-String).Trim()
            $abi = (& $adb shell getprop ro.product.cpu.abi 2>$null | Out-String).Trim()
            $ErrorActionPreference = 'Stop'

            if ($bc -eq '1' -and ($pm -match '^package:') -and (-not [string]::IsNullOrWhiteSpace($abi))) {
                $stableHits++
                Log ("  [adb-wait] ready check $stableHits/2 (boot=1, pm=ok, abi=$abi)")
                if ($stableHits -ge 2) {
                    return
                }
            } else {
                $stableHits = 0
            }
        } else {
            $stableHits = 0
            if ($statusOnly -eq 'offline' -or $statusOnly -eq 'authorizing') {
                if (-not $offlineSince) { $offlineSince = Get-Date }
                $stuckSec = ((Get-Date) - $offlineSince).TotalSeconds
                $sinceLastReconn = if ($lastReconnectAt) { ((Get-Date) - $lastReconnectAt).TotalSeconds } else { 9999 }
                if ($stuckSec -ge 90 -and $sinceLastReconn -ge 90) {
                    Log "  [adb-wait] state stuck in $statusOnly for $([int]$stuckSec)s; issuing adb reconnect offline"
                    $ErrorActionPreference = 'Continue'
                    & $adb reconnect offline *>$null
                    $ErrorActionPreference = 'Stop'
                    $lastReconnectAt = Get-Date
                }
            } else {
                $offlineSince = $null
            }
        }
        Start-Sleep -Seconds 3
    }
    throw "ADB device did not reach authorized+pm-ready state within ${TimeoutSec}s (lastState=$lastState)"
}

try {
    $debugApk = Join-Path $AndroidNativeDir 'demo-harness\build\outputs\apk\debug\demo-harness-debug.apk'
    $releaseSignedApk = Join-Path $AndroidNativeDir 'demo-harness\build\outputs\apk\release\demo-harness-release.apk'
    $releaseUnsignedApk = Join-Path $AndroidNativeDir 'demo-harness\build\outputs\apk\release\demo-harness-release-unsigned.apk'

    Log ("ENV: ANDROID_USER_HOME=$adbHome | adbkey.pub=" + (Test-Path (Join-Path $adbHome 'adbkey.pub')) + " | RuntimeVariant=$RuntimeVariant | SkipBuild=$SkipBuild")

    if ($SkipBuild) {
        Log '=== STEP 1-2/5: SKIPPED (-SkipBuild); REUSING EXISTING APKS ==='
        $releaseApk = if (Test-Path $releaseSignedApk) { $releaseSignedApk } else { $releaseUnsignedApk }
        if (Test-Path $debugApk) {
            Log ("REUSED_DEBUG_APK={0} ({1} B, mtime={2})" -f $debugApk, (Get-Item $debugApk).Length, (Get-Item $debugApk).LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))
        }
        if (Test-Path $releaseApk) {
            Log ("REUSED_RELEASE_APK={0} ({1} B, mtime={2})" -f $releaseApk, (Get-Item $releaseApk).Length, (Get-Item $releaseApk).LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))
        }
    } else {
        Log '=== STEP 1/5: GRADLE :testDebugUnitTest + :demo-harness:assembleDebug & assembleRelease ==='
        Push-Location $AndroidNativeDir
        $ErrorActionPreference = 'Continue'
        & '.\gradlew.bat' ':testDebugUnitTest' ':demo-harness:assembleDebug' ':demo-harness:assembleRelease' '--no-daemon' '--console=plain' *>> $logFile
        $gExit = $LASTEXITCODE
        $ErrorActionPreference = 'Stop'
        Pop-Location
        Log ("GRADLE_EXIT={0}" -f $gExit)
        if ($gExit -ne 0) { throw "Gradle build failed (exit=$gExit)" }

        # Execute compiled pure-JVM Kotlin contract + ADV-21 test entry directly (zero extra Gradle deps).
        $javaExe = Join-Path $JavaHome 'bin\java.exe'
        $mainClasses = Join-Path $AndroidNativeDir 'build\tmp\kotlin-classes\debug'
        $testClasses = Join-Path $AndroidNativeDir 'build\tmp\kotlin-classes\debugUnitTest'
        $gradleHome = if ($env:GRADLE_USER_HOME) { $env:GRADLE_USER_HOME } else { Join-Path $env:USERPROFILE '.gradle' }
        $gradleCache = Join-Path $gradleHome 'caches\modules-2\files-2.1'
        $kotlinStdlib = Get-ChildItem -Path (Join-Path $gradleCache 'org.jetbrains.kotlin\kotlin-stdlib') -Filter 'kotlin-stdlib-*.jar' -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch 'sources|javadoc|jdk7|jdk8' } | Sort-Object Name -Descending | Select-Object -First 1
        $orgJsonJar = Get-ChildItem -Path (Join-Path $gradleCache 'org.json\json') -Filter 'json-*.jar' -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch 'sources|javadoc' } | Sort-Object Name -Descending | Select-Object -First 1
        if ((Test-Path $mainClasses) -and (Test-Path $testClasses) -and $kotlinStdlib -and $orgJsonJar) {
            $cp = "$testClasses;$mainClasses;$($kotlinStdlib.FullName);$($orgJsonJar.FullName)"
            $ErrorActionPreference = 'Continue'
            $ktTestOut = & $javaExe -cp $cp local.anchorvault.mobile.AnchorCommandRouterContractTestKt 2>&1
            $ktTestExit = $LASTEXITCODE
            $ErrorActionPreference = 'Stop'
            $ktTestOut | ForEach-Object { Log ("  [jvm-contract] " + $_) }
            Log ("JVM_CONTRACT_ADV21_EXIT={0}" -f $ktTestExit)
            if ($ktTestExit -ne 0) { throw "JVM contract + ADV-21 test suite failed (exit=$ktTestExit)" }
        } else {
            throw "Compiled JVM contract test classes or jars not found under $AndroidNativeDir"
        }

        $releaseApk = if (Test-Path $releaseSignedApk) { $releaseSignedApk } else { $releaseUnsignedApk }
        if (-not (Test-Path $debugApk)) { throw "Debug APK missing: $debugApk" }
        if (-not (Test-Path $releaseApk)) { throw "Release APK missing: $releaseApk" }
        Log ("DEBUG_APK={0} ({1} B)" -f $debugApk, (Get-Item $debugApk).Length)
        Log ("RELEASE_APK={0} ({1} B)" -f $releaseApk, (Get-Item $releaseApk).Length)

        Log '=== STEP 2/5: STATIC APK GATES (5 PERMISSIONS + ZIPALIGN -P 16 + APKSIGNER + STRIPPED DUAL-ABI 16KB ELF + 8 JNI) ==='
        $expectedPerms = @(
            'android.permission.ACCESS_NETWORK_STATE',
            'android.permission.CAMERA',
            'android.permission.POST_NOTIFICATIONS',
            'android.permission.USE_BIOMETRIC',
            'android.permission.VIBRATE'
        )
        foreach ($apk in @($debugApk, $releaseApk)) {
            $permOut = & $aapt2 dump permissions $apk 2>&1
            $perms = @($permOut | Select-String -Pattern "uses-permission: name='([^']+)'" | ForEach-Object { $_.Matches[0].Groups[1].Value } | Sort-Object -Unique)
            Log ("PERMS[$(Split-Path $apk -Leaf)] = $($perms -join ', ')")
            if ($perms -contains 'android.permission.INTERNET') { throw "FORBIDDEN INTERNET PERMISSION in $apk" }
            if (($perms -join ',') -ne ($expectedPerms -join ',')) {
                throw "Permission mismatch in $apk : got [$($perms -join ',')] expected [$($expectedPerms -join ',')]"
            }
        }

        $ErrorActionPreference = 'Continue'
        $zaDebug = & $zipalign -c -P 16 -v 4 $debugApk 2>&1
        $zaDebugExit = $LASTEXITCODE
        $zaDebug | Select-String -Pattern 'libanchor_mobile_ffi\.so|Verification' | ForEach-Object { Log ("  [zipalign debug] " + $_.Line.Trim()) }
        if ($zaDebugExit -ne 0) { throw "zipalign -c -P 16 FAILED on debug APK (exit=$zaDebugExit)" }

        $zaRel = & $zipalign -c -P 16 -v 4 $releaseApk 2>&1
        $zaRelExit = $LASTEXITCODE
        $zaRel | Select-String -Pattern 'libanchor_mobile_ffi\.so|Verification' | ForEach-Object { Log ("  [zipalign release] " + $_.Line.Trim()) }
        Log ("ZIPALIGN_DEBUG_EXIT={0} | ZIPALIGN_RELEASE_EXIT={1}" -f $zaDebugExit, $zaRelExit)
        if ($zaRelExit -ne 0) { throw "zipalign -c -P 16 FAILED on release APK (exit=$zaRelExit)" }

        foreach ($signedApk in @($debugApk, $releaseApk)) {
            if ($signedApk -like '*-unsigned.apk') { continue }
            $sigOut = cmd /c "`"$apksigner`" verify --verbose `"$signedApk`" 2>&1"
            $sigExit = $LASTEXITCODE
            $sigOut | Select-Object -First 6 | ForEach-Object { Log ("  [apksigner $(Split-Path $signedApk -Leaf)] " + $_) }
            if ($sigExit -ne 0) { throw "apksigner verify failed on $signedApk (exit=$sigExit)" }
        }
        $ErrorActionPreference = 'Stop'

        # Extract .so from Release APK and verify 16KB ELF + stripped (0 .debug_/.symtab) + 8 JNI exports
        $extractDir = Join-Path $OutDir 'apk_extracted_release'
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $extractDir
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::ExtractToDirectory($releaseApk, $extractDir)
        foreach ($abi in @('arm64-v8a', 'x86_64')) {
            $soPath = Join-Path $extractDir "lib\$abi\libanchor_mobile_ffi.so"
            if (-not (Test-Path $soPath)) { throw "Missing $abi .so in release APK" }
            $loads = @(& $readelf -l $soPath | Select-String -Pattern '^\s*LOAD\s+')
            $okCount = 0
            foreach ($ld in $loads) {
                if ($ld.Line -match '0x4000\s*$') { $okCount++ }
            }
            $dbgSecs = @(& $readelf -S $soPath | Select-String -Pattern '\.debug_|\.symtab')
            $jniSyms = @(& $llvmNm -D --defined-only $soPath | Select-String -Pattern 'Java_local_anchorvault_mobile_AnchorNativeCrypto_')
            $soSize = (Get-Item $soPath).Length
            Log ("RELEASE_ELF[$abi]: size=${soSize}B loads=$($loads.Count) aligned_0x4000=$okCount debug_symtab_secs=$($dbgSecs.Count) jni_exports=$($jniSyms.Count)")
            if ($loads.Count -eq 0 -or $okCount -ne $loads.Count) {
                throw "ELF 16KB alignment failed for $abi"
            }
            if ($dbgSecs.Count -ne 0) {
                throw "Release .so still contains unstripped debug/symtab sections ($($dbgSecs.Count)) for $abi"
            }
            if ($jniSyms.Count -ne 8) {
                throw "Expected 8 JNI exports for $abi, got $($jniSyms.Count)"
            }
        }
    }

    if ($SkipRuntime) {
        Log 'SkipRuntime specified: stopping after static APK gates.'
        Set-Content -Path $exitFile -Encoding UTF8 -Value 'PHASE2B_EXIT=0 STATIC_ONLY'
        exit 0
    }

    $targetApk = if ($RuntimeVariant -eq 'release') { $releaseSignedApk } else { $debugApk }
    if (-not (Test-Path $targetApk)) { throw "Target runtime APK missing for variant '$RuntimeVariant': $targetApk" }
    Log ("RUNTIME_TARGET_APK[$RuntimeVariant]={0} ({1} B)" -f $targetApk, (Get-Item $targetApk).Length)

    Log '=== STEP 3/5: DETECT DEVICE OR BOOT HEADLESS AVD (WITH ADB AUTH + PM GATE) ==='
    $ErrorActionPreference = 'Continue'
    & $adb start-server *>$null
    $devLines = @(& $adb devices | Where-Object { $_ -match '\tdevice$' })
    $ErrorActionPreference = 'Stop'

    if ($devLines.Count -eq 0) {
        $avdHome = if ($env:ANDROID_AVD_HOME) { $env:ANDROID_AVD_HOME } else { Join-Path $adbHome 'avd' }
        $avdIni = Join-Path $avdHome "${AvdName}.ini"
        Log ("AVD_HOME=$avdHome | avdIniExists=" + (Test-Path $avdIni))
        if ($ForceRecreateAvd -or (-not (Test-Path $avdIni))) {
            Log "Creating AVD $AvdName ($SystemImage)..."
            $ErrorActionPreference = 'Continue'
            $createOut = cmd /c "echo no | `"$avdmanager`" create avd -n $AvdName -k `"$SystemImage`" -d pixel_8 --force 2>&1"
            $createExit = $LASTEXITCODE
            $ErrorActionPreference = 'Stop'
            Log ("AVD_CREATE_EXIT={0}" -f $createExit)
            if ($createExit -ne 0) {
                $createOut | ForEach-Object { Log ("  [avdmanager] " + $_) }
                throw "avdmanager create avd failed ($createExit)"
            }
        } else {
            Log "Reusing existing AVD $AvdName ($avdIni)"
        }

        $emuStdout = Join-Path $OutDir 'emulator.stdout.log'
        $emuStderr = Join-Path $OutDir 'emulator.stderr.log'
        $emuProc = Start-Process -FilePath $emulator -ArgumentList @(
            '-avd', $AvdName,
            '-no-snapshot-load', '-no-snapshot-save',
            '-no-window', '-no-audio', '-no-boot-anim',
            '-gpu', 'swiftshader_indirect'
        ) -RedirectStandardOutput $emuStdout -RedirectStandardError $emuStderr -WindowStyle Hidden -PassThru
        $startedEmulator = $true
        Log ("STARTED_EMULATOR PID={0}" -f $emuProc.Id)

        Wait-AdbReady -TimeoutSec 360
    } else {
        Log ("USING_ATTACHED_DEVICE: " + ($devLines -join '; '))
        Wait-AdbReady -TimeoutSec 60
    }

    $sdkVer = (& $adb shell getprop ro.build.version.sdk | Out-String).Trim()
    $relVer = (& $adb shell getprop ro.build.version.release | Out-String).Trim()
    $pageSize = (& $adb shell getconf PAGESIZE | Out-String).Trim()
    $cpuAbi = (& $adb shell getprop ro.product.cpu.abi | Out-String).Trim()
    Log ("RUNTIME_ENV: variant=$RuntimeVariant sdk=$sdkVer release=$relVer pagesize=$pageSize abi=$cpuAbi")
    if ($Require16KbPageSize -and $pageSize -ne '16384') {
        throw "Require16KbPageSize gate failed: expected getconf PAGESIZE == 16384, got '$pageSize'"
    }

    Log '=== STEP 4/5: CLEAN INSTALL APK & EXECUTE RUNTIME PROBES (T-01..T-07) ==='
    $pkg = 'local.anchorvault.mobile.harness'
    $ErrorActionPreference = 'Continue'
    & $adb uninstall $pkg *>$null
    $ErrorActionPreference = 'Stop'

    $installed = $false
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        $ErrorActionPreference = 'Continue'
        $instOut = & $adb install -r $targetApk 2>&1
        $instExit = $LASTEXITCODE
        $ErrorActionPreference = 'Stop'
        $instOut | ForEach-Object { Log ("  [adb install #$attempt] " + $_) }
        if ($instExit -eq 0) {
            $installed = $true
            break
        }
        if ($attempt -lt 3) {
            Log "  [adb install #$attempt] failed (exit=$instExit); re-checking ADB readiness..."
            Start-Sleep -Seconds 4
            Wait-AdbReady -TimeoutSec 60
        }
    }
    if (-not $installed) { throw 'adb install failed after 3 attempts' }

    $ErrorActionPreference = 'Continue'
    $pkgFlags = (& $adb shell dumpsys package $pkg 2>&1 | Select-String -Pattern 'pkgFlags=' | Select-Object -First 2 | ForEach-Object { $_.Line.Trim() }) -join ' | '
    Log ("INSTALLED_PKG_FLAGS: $pkgFlags")

    & $adb shell pm grant $pkg android.permission.POST_NOTIFICATIONS *>$null
    & $adb shell pm grant $pkg android.permission.CAMERA *>$null
    & $adb shell wm dismiss-keyguard *>$null
    & $adb shell am force-stop $pkg *>$null
    & $adb logcat -c *>$null

    # T-01, T-02, T-03, T-04, T-07: Core probe suite
    Log '--- Running probe=all (T-01, T-02, T-03, T-04, T-07) ---'
    & $adb shell am start -W -n "${pkg}/.HarnessMainActivity" --es probe all *>> $logFile

    $reportJson = ''
    for ($poll = 1; $poll -le 10; $poll++) {
        Start-Sleep -Seconds 2
        $lcProbe = & $adb logcat -d -s AV_HARNESS:I 2>$null | Select-String -Pattern 'PROBE_REPORT=(\{.*\})' | Select-Object -Last 1
        if ($lcProbe) {
            $reportJson = $lcProbe.Matches[0].Groups[1].Value
            break
        }
        if ($RuntimeVariant -eq 'debug') {
            $runAsOut = (& $adb shell run-as $pkg cat files/phase2b_probe_report.json 2>$null | Out-String).Trim()
            if ($runAsOut -match '^\{') {
                $reportJson = $runAsOut
                break
            }
        }
    }
    if (-not $reportJson) {
        Log 'WARN: probe_report.json not found via logcat/run-as'
    } else {
        Set-Content -Path (Join-Path $OutDir 'probe_report.json') -Encoding UTF8 -Value $reportJson
        Log ("PROBE_REPORT_JSON: " + ($reportJson -replace '\r?\n', ' '))
    }

    # T-03: dumpsys window FLAG_SECURE verification
    $winDump = & $adb shell dumpsys window windows 2>&1
    $winCtx = $winDump | Select-String -Pattern 'Window\{[^\}]*HarnessMainActivity' -Context 0,25 | Select-Object -First 1
    $winSecureLines = @()
    if ($winCtx) {
        $winSecureLines += $winCtx.Line.Trim()
        $winSecureLines += @($winCtx.Context.PostContext | Where-Object { $_ -match 'mAttrs=|fl=|FLAG_SECURE|SECURE|isOnScreen' } | ForEach-Object { $_.Trim() })
    }
    $winSecure = $winSecureLines -join ' | '
    Log ("DUMPSYS_WINDOW_SECURE: $winSecure")

    # T-04: Live ProgressStyle notification verification
    & $adb shell am start -W -n "${pkg}/.HarnessMainActivity" --es probe notify_on *>> $logFile
    Start-Sleep -Seconds 2
    $notifDump = & $adb shell dumpsys notification --noredact 2>&1
    $notifOn = ($notifDump | Select-String -Pattern 'NotificationRecord\([^\)]*local\.anchorvault\.mobile\.harness|anchor_countdown|ProgressStyle|OTP Lease' -Context 0,3 | Select-Object -First 12 | ForEach-Object { $_.Line.Trim() }) -join ' | '
    Log ("DUMPSYS_NOTIF_ON: $notifOn")
    & $adb shell am start -W -n "${pkg}/.HarnessMainActivity" --es probe notify_off *>> $logFile
    Start-Sleep -Seconds 1

    # T-05: BiometricPrompt strong authenticator probe
    Log '--- Running probe=biometric (T-05) ---'
    & $adb shell am start -W -n "${pkg}/.HarnessMainActivity" --es probe biometric *>> $logFile
    Start-Sleep -Seconds 2
    & $adb emu finger touch 1 *>$null
    Start-Sleep -Seconds 2
    $bioEvent = (& $adb logcat -d -s AV_HARNESS:I 2>$null | Select-String -Pattern 'EVENT\[biometric\]=' | Select-Object -Last 1)
    if ($bioEvent) { Log ("T05_BIOMETRIC_EVENT: " + $bioEvent.Line.Trim()) }

    # T-06: AutofillService (:autofill isolated process, Release PSS measurement)
    Log '--- Running T-06 AutofillService (:autofill process) ---'
    & $adb shell settings put secure autofill_service "${pkg}/local.anchorvault.mobile.AnchorAutofillService" *>> $logFile
    Start-Sleep -Seconds 1
    & $adb shell am start -W -n "${pkg}/.AutofillTargetActivity" --ez auto_request true *>> $logFile
    Start-Sleep -Seconds 4

    $psProcs = (& $adb shell ps -A 2>&1 | Select-String -Pattern 'anchorvault' | ForEach-Object { $_.Line.Trim() }) -join ' | '
    Log ("RUNNING_APP_PROCS: $psProcs")

    $memDump = & $adb shell dumpsys meminfo "${pkg}:autofill" 2>&1
    Set-Content -Path (Join-Path $OutDir 'dumpsys_meminfo_autofill.txt') -Encoding UTF8 -Value ($memDump -join "`n")
    $pssLine = ($memDump | Select-String -Pattern 'TOTAL PSS:|TOTAL:|No process found' | Select-Object -First 4 | ForEach-Object { $_.Line.Trim() }) -join ' | '
    Log ("AUTOFILL_MEMINFO[$RuntimeVariant]: $pssLine")

    $afDump = & $adb shell dumpsys autofill 2>&1
    Set-Content -Path (Join-Path $OutDir 'dumpsys_autofill.txt') -Encoding UTF8 -Value ($afDump -join "`n")
    $afKey = ($afDump | Select-String -Pattern 'AnchorAutofillService|FillResponse|Dataset|datasets|Sessions:|lastFillContext|mResponses|error|fail|Exception' | Select-Object -First 25 | ForEach-Object { $_.Line.Trim() }) -join ' | '
    Log ("DUMPSYS_AUTOFILL_KEY: $afKey")

    $logcatDump = & $adb logcat -d -s AV_HARNESS:I AV_AUTOFILL:I AV_AUTOFILL:W AndroidRuntime:E AutofillManager:W AutofillService:W 2>&1
    Set-Content -Path (Join-Path $OutDir 'logcat_harness.txt') -Encoding UTF8 -Value ($logcatDump -join "`n")
    $crashHits = @($logcatDump | Select-String -Pattern 'FATAL EXCEPTION')
    Log ("LOGCAT_FATAL_EXCEPTIONS=$($crashHits.Count)")
    $logcatDump | Select-Object -Last 35 | ForEach-Object { Log ("  [logcat] " + $_) }

    $ErrorActionPreference = 'Stop'
    Log '=== STEP 5/5: RUNTIME CAPTURE COMPLETE ==='
    if ($crashHits.Count -gt 0) {
        Set-Content -Path $exitFile -Encoding UTF8 -Value ("PHASE2B_EXIT=1 FATAL_EXCEPTIONS=" + $crashHits.Count)
        exit 1
    }
    Set-Content -Path $exitFile -Encoding UTF8 -Value ("PHASE2B_EXIT=0 ALL_CAPTURED VARIANT=$RuntimeVariant")
} catch {
    Log ("FATAL_ERROR: " + $_.Exception.Message)
    Set-Content -Path $exitFile -Encoding UTF8 -Value ("PHASE2B_EXIT=1 ERROR=" + $_.Exception.Message)
    exit 1
} finally {
    if ($startedEmulator) {
        Log 'Stopping headless emulator...'
        $ErrorActionPreference = 'Continue'
        & $adb emu kill *>$null
        Start-Sleep -Seconds 3
        if ($emuProc -and -not $emuProc.HasExited) {
            Stop-Process -Id $emuProc.Id -Force -ErrorAction SilentlyContinue
        }
    }
}
