param(
    [string]$ApkPath = ".\dist\android\zeronode-vpn-client-vpnservice-release.apk",
    [ValidateSet("3d", "2d")]
    [string]$MapVariant = "3d"
)

$ErrorActionPreference = "Stop"

$sdkRoot = $env:ANDROID_HOME
if ($sdkRoot -and (Split-Path -Leaf $sdkRoot) -eq "platform-tools") {
    $sdkRoot = Split-Path -Parent $sdkRoot
}
if (-not $sdkRoot) {
    $sdkRoot = Join-Path $env:USERPROFILE "AppData\Local\Android\Sdk"
}

$buildTools = Get-ChildItem (Join-Path $sdkRoot "build-tools") -Directory |
    Where-Object {
        (Test-Path (Join-Path $_.FullName "aapt.exe")) -and
        (Test-Path (Join-Path $_.FullName "apksigner.bat"))
    } |
    Sort-Object Name -Descending |
    Select-Object -First 1
if (-not $buildTools) {
    throw "Android build-tools with aapt and apksigner were not found under $sdkRoot"
}

if (-not (Test-Path $ApkPath)) {
    throw "APK not found: $ApkPath"
}

& (Join-Path $buildTools.FullName "apksigner.bat") verify --verbose $ApkPath
if ($LASTEXITCODE -ne 0) {
    throw "APK signature verification failed"
}

$badging = & (Join-Path $buildTools.FullName "aapt.exe") dump badging $ApkPath
if ($LASTEXITCODE -ne 0) { throw "aapt badging failed" }
$manifest = & (Join-Path $buildTools.FullName "aapt.exe") dump xmltree $ApkPath AndroidManifest.xml
if ($LASTEXITCODE -ne 0) { throw "aapt manifest dump failed" }

foreach ($pattern in @(
    "package: name='io.zeronode.vpn' versionCode='430' versionName='0.4.30'",
    "sdkVersion:'29'",
    "targetSdkVersion:'34'"
)) {
    if (-not ($badging | Select-String -SimpleMatch $pattern)) {
        throw "APK badging check failed: $pattern"
    }
}

foreach ($pattern in @(
    ".ZeroNodeVpnService",
    "android.permission.BIND_VPN_SERVICE",
    "android.permission.FOREGROUND_SERVICE"
)) {
    if (-not ($manifest | Select-String -SimpleMatch $pattern)) {
        throw "APK manifest check failed: $pattern"
    }
}

if (-not ($badging -match "native-code: 'arm64-v8a' 'armeabi-v7a' 'x86_64'")) {
    throw "Expected a universal APK (arm64-v8a, armeabi-v7a, x86_64)"
}

$manifestText = $manifest -join "`n"
if ($manifestText -notmatch 'android:extractNativeLibs\([^)]*\)=\(type 0x12\)0xffffffff') {
    throw "Native executable extraction must be enabled"
}
$aliasBlocks = [regex]::Matches($manifestText, '(?ms)^      E: activity-alias\b.*?(?=^      E: |\z)')
$launcherStates = [ordered]@{
    LauncherDefault = "0xffffffff"
    LauncherWeather = "0x0"
    LauncherGarden = "0x0"
}
foreach ($launcher in $launcherStates.Keys) {
    $blocks = @($aliasBlocks | Where-Object {
        $_.Value -match ('android:name\([^)]*\)="(?:io\.zeronode\.vpn)?\.' + $launcher + '"')
    })
    if ($blocks.Count -ne 1) { throw "Missing or duplicate launcher alias: $launcher" }
    foreach ($pattern in @(
        'android:targetActivity\([^)]*\)="(?:io\.zeronode\.vpn)?\.MainActivity"',
        'android:exported\([^)]*\)=\(type 0x12\)0xffffffff',
        ('android:enabled\([^)]*\)=\(type 0x12\)' + $launcherStates[$launcher] + '\b'),
        '"android.intent.action.MAIN"',
        '"android.intent.category.LAUNCHER"'
    )) {
        if ($blocks[0].Value -notmatch $pattern) {
            throw "Launcher alias check failed for ${launcher}: $pattern"
        }
    }
}

$resources = & (Join-Path $buildTools.FullName "aapt.exe") dump resources $ApkPath
if ($LASTEXITCODE -ne 0) { throw "aapt resources dump failed" }
$weatherResource = [regex]::Match(($resources -join "`n"), 'resource (0x[0-9a-fA-F]+) io\.zeronode\.vpn:drawable/ic_alias_weather_adaptive:')
if (-not $weatherResource.Success) { throw "Weather adaptive drawable is missing" }
$weatherAlias = @($aliasBlocks | Where-Object { $_.Value -match '"(?:io\.zeronode\.vpn)?\.LauncherWeather"' })[0].Value
foreach ($attribute in @("icon", "roundIcon")) {
    if ($weatherAlias -notmatch ('android:' + $attribute + '\([^)]*\)=@' + $weatherResource.Groups[1].Value + '\b')) {
        throw "LauncherWeather $attribute must reference the weather adaptive drawable"
    }
}
$zeronodeResource = [regex]::Match(($resources -join "`n"), 'resource (0x[0-9a-fA-F]+) io\.zeronode\.vpn:drawable/ic_alias_zeronode_adaptive:')
if (-not $zeronodeResource.Success) { throw "ZeroNode adaptive drawable is missing" }
$defaultAlias = @($aliasBlocks | Where-Object { $_.Value -match '"(?:io\.zeronode\.vpn)?\.LauncherDefault"' })[0].Value
foreach ($attribute in @("icon", "roundIcon")) {
    if ($defaultAlias -notmatch ('android:' + $attribute + '\([^)]*\)=@' + $zeronodeResource.Groups[1].Value + '\b')) {
        throw "LauncherDefault $attribute must reference the ZeroNode adaptive drawable"
    }
}
$zeronodeXml = & (Join-Path $buildTools.FullName "aapt.exe") dump xmltree $ApkPath res/drawable/ic_alias_zeronode_adaptive.xml
if ($LASTEXITCODE -ne 0 -or -not ($zeronodeXml -match 'E: adaptive-icon\b')) {
    throw "ZeroNode drawable is not a compiled adaptive icon"
}
$weatherXml = & (Join-Path $buildTools.FullName "aapt.exe") dump xmltree $ApkPath res/drawable/ic_alias_weather_adaptive.xml
if ($LASTEXITCODE -ne 0 -or -not ($weatherXml -match 'E: adaptive-icon\b')) {
    throw "Weather drawable is not a compiled adaptive icon"
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = [System.IO.Compression.ZipFile]::OpenRead((Resolve-Path $ApkPath).Path)
try {
    $verifiedAbis = [ordered]@{
        "arm64-v8a"   = @{ elfClass = 2; machine = 0xb7 }
        "armeabi-v7a" = @{ elfClass = 1; machine = 0x28 }
        "x86_64"      = @{ elfClass = 2; machine = 0x3e }
    }
    $baseEntries = @(
        "AndroidManifest.xml",
        "resources.arsc",
        "classes.dex",
        "assets/tor/data/geoip",
        "assets/tor/data/torrc-defaults",
        "assets/tor/pluggable_transports/pt_config.json",
        "assets/globe/borders.bin",
        "assets/globe/country_centroids.json",
        "res/drawable/ic_alias_weather_adaptive.xml",
        "res/drawable/ic_alias_weather_background.xml",
        "res/drawable/ic_alias_weather_foreground.xml",
        "res/drawable/ic_alias_zeronode_adaptive.xml",
        "res/drawable/ic_alias_zeronode_background.xml",
        "res/drawable/ic_alias_zeronode_foreground.xml",
        "res/drawable/ic_alias_garden.png"
    )
    foreach ($abi in $verifiedAbis.Keys) {
        $requiredApkEntries = @()
        $requiredApkEntries += @($baseEntries | ForEach-Object { $_ })
        $requiredApkEntries += @("lib/$abi/libmain.so", "lib/$abi/libTor.so", "lib/$abi/liblyrebird.so")
        foreach ($entryName in $requiredApkEntries) {
            $entries = @($archive.Entries | Where-Object { $_.FullName -ceq $entryName })
            if ($entries.Count -ne 1 -or $entries[0].Length -eq 0) {
                throw "Required APK entry missing, duplicate, or empty: $entryName"
            }
        }
    }
    if ($MapVariant -eq "3d") {
        foreach ($extraEntry in @("assets/globe/2k_earth_nightmap.jpg", "assets/globe/2k_earth_clouds.jpg")) {
            $entries = @($archive.Entries | Where-Object { $_.FullName -ceq $extraEntry })
            if ($entries.Count -ne 1 -or $entries[0].Length -eq 0) {
                throw "3d APK entry missing or empty: $extraEntry"
            }
        }
    }
    if ($MapVariant -eq "2d") {
        foreach ($mustNot in @("assets/globe/2k_earth_nightmap.jpg", "assets/globe/2k_earth_clouds.jpg")) {
            $bad = @($archive.Entries | Where-Object { $_.FullName -ceq $mustNot })
            if ($bad.Count -ne 0) {
                throw "2d APK must not contain JPG/clouds asset: $mustNot"
            }
        }
    }
} finally {
    $archive.Dispose()
}

$inspectDir = Join-Path (Split-Path -Parent $ApkPath) "inspect-vpnservice"
Remove-Item -LiteralPath $inspectDir -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $inspectDir | Out-Null
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::ExtractToDirectory((Resolve-Path $ApkPath).Path, (Resolve-Path $inspectDir).Path)

$nativeLibraries = @(Get-ChildItem -LiteralPath (Join-Path $inspectDir "lib") -Recurse -Filter libmain.so)
if ($nativeLibraries.Count -ne 3) {
    throw "Expected one libmain.so for each of 3 ABIs; found $($nativeLibraries.Count)"
}
foreach ($abi in $verifiedAbis.Keys) {
    $expect = $verifiedAbis[$abi]
    foreach ($name in @("libmain.so", "libTor.so", "liblyrebird.so")) {
        $libraryPath = Join-Path $inspectDir "lib\$abi\$name"
        if (-not (Test-Path -LiteralPath $libraryPath)) {
            throw "Missing native library: $libraryPath"
        }
        $header = New-Object byte[] 20
        $stream = [System.IO.File]::OpenRead($libraryPath)
        try {
            $count = $stream.Read($header, 0, $header.Length)
        } finally {
            $stream.Dispose()
        }
        $machine = $header[18] + ($header[19] * 256)
        if ($count -ne 20 -or $header[0] -ne 0x7f -or $header[1] -ne 0x45 -or
            $header[2] -ne 0x4c -or $header[3] -ne 0x46 -or
            $header[4] -ne $expect.elfClass -or $header[5] -ne 1 -or
            $machine -ne $expect.machine) {
            throw "Wrong ELF class/machine for $abi/$name (class=$($header[4]) machine=$machine)"
        }
    }
}


foreach ($library in $nativeLibraries) {
    $bytes = [System.IO.File]::ReadAllBytes($library.FullName)
    $text = [System.Text.Encoding]::ASCII.GetString($bytes)
    if (-not $text.Contains("Java_io_zeronode_vpn_NativeBridge_nativeConnect")) {
        throw "Native connect JNI symbol missing from $($library.FullName)"
    }
    if (-not $text.Contains("Java_io_zeronode_vpn_NativeBridge_nativeDisconnect")) {
        throw "Native disconnect JNI symbol missing from $($library.FullName)"
    }
    if (-not $text.Contains("Java_io_zeronode_vpn_NativeBridge_nativeStartPacketPump")) {
        throw "Native packet-pump start JNI symbol missing from $($library.FullName)"
    }
    if (-not $text.Contains("Java_io_zeronode_vpn_NativeBridge_nativeStopPacketPump")) {
        throw "Native packet-pump stop JNI symbol missing from $($library.FullName)"
    }
    if (-not $text.Contains("Java_io_zeronode_vpn_NativeBridge_nativeDiscover")) {
        throw "Native discover JNI symbol missing from $($library.FullName)"
    }
    if (-not $text.Contains("Java_io_zeronode_vpn_NativeBridge_nativeGetStatus")) {
        throw "Native getStatus JNI symbol missing from $($library.FullName)"
    }
}

Write-Host "Android APK verification passed: signature, version, VpnService, launcher aliases, weather + ZeroNode adaptive icons, required assets, 3-ABI Tor/Lyrebird (arm64/ARMv7/x86_64), and Rust JNI symbols."
