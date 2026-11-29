param(
    [ValidateSet("debug", "release")]
    [string]$Profile = "release",
    [switch]$SkipNative,
    # Comma-separated ABIs to package. Default: arm64-v8a only — every
    # modern Android phone (Snapdragon/Exynos/Tensor/Dimensity 2019+). This
    # keeps the inbuilt Tor payload at ~1x instead of 3x (~78 MB raw), which
    # is what inflated the universal APK to ~44 MB. Add "armeabi-v7a" here
    # only if you must support pre-2019 32-bit budget phones.
    [string]$Abis = "arm64-v8a",
    # Map variant: 3d (default, current globe) or 2d (light flat map, no 3D data).
    [ValidateSet("3d", "2d")]
    [string]$MapVariant = "3d"
)

$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$sdkRoot = $env:ANDROID_HOME
if ($sdkRoot -and (Split-Path -Leaf $sdkRoot) -eq "platform-tools") {
    $sdkRoot = Split-Path -Parent $sdkRoot
}
if (-not $sdkRoot) {
    $sdkRoot = Join-Path $env:USERPROFILE "AppData\Local\Android\Sdk"
}
if (-not (Test-Path $sdkRoot)) {
    throw "Android SDK root not found. Set ANDROID_HOME or install SDK under $sdkRoot"
}

$buildTools = Get-ChildItem (Join-Path $sdkRoot "build-tools") -Directory |
    Where-Object { Test-Path (Join-Path $_.FullName "aapt2.exe") } |
    Sort-Object Name -Descending |
    Select-Object -First 1
if (-not $buildTools) {
    throw "No Android build-tools with aapt2 were found under $sdkRoot"
}

$platform = Join-Path $sdkRoot "platforms\android-34\android.jar"
if (-not (Test-Path $platform)) {
    throw "Android platform android-34 not found under $sdkRoot\platforms"
}

# NDK + cargo for native libmain.so
$ndkRoot = Get-ChildItem (Join-Path $sdkRoot "ndk") -Directory | Sort-Object Name -Descending | Select-Object -First 1
if ($ndkRoot) {
    $env:ANDROID_NDK_ROOT = $ndkRoot.FullName
}
$env:ANDROID_HOME = $sdkRoot

$abiMap = [ordered]@{
    "arm64-v8a"   = "aarch64-linux-android"
    "armeabi-v7a" = "armv7-linux-androideabi"
    "x86_64"      = "x86_64-linux-android"
}
$requestedAbis = @($Abis.Split(",") | ForEach-Object { $_.Trim() } | Where-Object { $_ })
if (-not $requestedAbis) {
    $requestedAbis = @("arm64-v8a")
}
foreach ($abi in $requestedAbis) {
    if (-not $abiMap.Contains($abi)) {
        throw "Unknown ABI '$abi'. Supported: $($abiMap.Keys -join ', ')"
    }
}

$appRoot = Join-Path $root "apps\android-client"
$assetsDir = Join-Path $appRoot "assets"
$keystore = Join-Path $root "target\android-signing\zeronode-dev-release.keystore"
# Map variant controls which globe assets ship. 2d is the light flat map:
# vector land/ocean + country borders ship (borders/centroids); the nightmap
# JPG and clouds stay out. 3d keeps the current globe as-is.
$is2d = ($MapVariant -eq "2d")
if ($is2d) {
    $requiredEntries = @(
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
} else {
    $requiredEntries = @(
        "assets/tor/data/geoip",
        "assets/tor/data/torrc-defaults",
        "assets/tor/pluggable_transports/pt_config.json",
        "assets/globe/2k_earth_nightmap.jpg",
        "assets/globe/2k_earth_clouds.jpg",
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
}
# Tor is inbuilt per ABI: jniLibs/<abi>/libTor.so + liblyrebird.so from the
# official Tor expert bundles (16.0.3, hashes in release notes); geoip
# (9.48 MB) is arch-independent in assets/tor/data. No download or setup.
# geoip6 (15.25 MB) and countries_50m.geojson (2.94 MB) stay out (IPv4-only).
# 2d also flips res/values/bools.xml map_2d -> true before compile.
$boolsFile = Join-Path $appRoot "res\values\bools.xml"
$boolsOriginal = $null
if ($is2d) {
    $boolsOriginal = Get-Content -LiteralPath $boolsFile -Raw
    $boolsPatched = $boolsOriginal -replace "<bool name=\`"map_2d\`">false</bool>", "<bool name=`"map_2d`">true</bool>"
    Set-Content -LiteralPath $boolsFile -Value $boolsPatched -NoNewline
}
$requiredFiles = @($keystore, (Join-Path $appRoot "AndroidManifest.xml"))
$requiredFiles += @($requiredEntries | ForEach-Object { Join-Path $appRoot $_ })
foreach ($abi in $requestedAbis) {
    $requiredFiles += Join-Path $appRoot "jniLibs\$abi\libTor.so"
    $requiredFiles += Join-Path $appRoot "jniLibs\$abi\liblyrebird.so"
}
foreach ($requiredFile in $requiredFiles) {
    if (-not (Test-Path -LiteralPath $requiredFile -PathType Leaf)) {
        throw "Missing required build input: $requiredFile. Restore existing resources/signing key; no key will be generated."
    }
    if ((Get-Item -LiteralPath $requiredFile).Length -eq 0) {
        throw "Required build input is empty: $requiredFile"
    }
}

if (-not $SkipNative) {
    Write-Host "Building Rust native libraries for: $($requestedAbis -join ', ')"
    $sdk = $sdkRoot
    $ndkRootLocal = Get-ChildItem (Join-Path $sdk "ndk") -Directory | Sort-Object Name -Descending | Select-Object -First 1
    if (-not $ndkRootLocal) { throw "Android NDK not found under $sdk\ndk" }
    $bin = Join-Path $ndkRootLocal.FullName "toolchains\llvm\prebuilt\windows-x86_64\bin"
    $env:ANDROID_HOME = $sdk
    $env:ANDROID_NDK_ROOT = $ndkRootLocal.FullName
    $env:PATH = "$bin;$env:USERPROFILE\.cargo\bin;$env:PATH"
    Set-Item env:CC_aarch64_linux_android "$bin\aarch64-linux-android29-clang.cmd"
    Set-Item env:CXX_aarch64_linux_android "$bin\aarch64-linux-android29-clang++.cmd"
    Set-Item env:AR_aarch64_linux_android "$bin\llvm-ar.exe"
    Set-Item env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER "$bin\aarch64-linux-android29-clang.cmd"
    Set-Item env:CC_armv7_linux_androideabi "$bin\armv7a-linux-androideabi29-clang.cmd"
    Set-Item env:CXX_armv7_linux_androideabi "$bin\armv7a-linux-androideabi29-clang++.cmd"
    Set-Item env:AR_armv7_linux_androideabi "$bin\llvm-ar.exe"
    Set-Item env:CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER "$bin\armv7a-linux-androideabi29-clang.cmd"
    Set-Item env:CC_x86_64_linux_android "$bin\x86_64-linux-android29-clang.cmd"
    Set-Item env:CXX_x86_64_linux_android "$bin\x86_64-linux-android29-clang++.cmd"
    Set-Item env:AR_x86_64_linux_android "$bin\llvm-ar.exe"
    Set-Item env:CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER "$bin\x86_64-linux-android29-clang.cmd"

    foreach ($abi in $requestedAbis) {
        $triple = $abiMap[$abi]
        $cargoArgs = @("build", "-p", "vpn-client", "--lib", "--target", $triple)
        if ($Profile -eq "release") { $cargoArgs += "--release" }
        Write-Host "  cargo $($cargoArgs -join ' ')"
        Push-Location $root
        try {
            cargo @cargoArgs
            if ($LASTEXITCODE -ne 0) {
                throw "cargo build failed for $triple (exit $LASTEXITCODE)"
            }
        } finally {
            Pop-Location
        }
    }
}

$outRoot = Join-Path $root "target\android-vpnservice\$Profile"
$classesDir = Join-Path $outRoot "classes"
$dexDir = Join-Path $outRoot "dex"
$resZip = Join-Path $outRoot "compiled-res.zip"
$assetsZip = Join-Path $outRoot "assets-link"
$unsignedApk = Join-Path $outRoot "zeronode-vpnservice-unsigned.apk"
$alignedApk = Join-Path $outRoot "zeronode-vpnservice-aligned.apk"
$signedApk = Join-Path $root "dist\android\zeronode-vpn-client-vpnservice-$Profile.apk"

Remove-Item -LiteralPath $outRoot -Recurse -Force -ErrorAction SilentlyContinue
$genDir = Join-Path $outRoot "gen"
New-Item -ItemType Directory -Force -Path $classesDir, $dexDir, $genDir, (Split-Path -Parent $signedApk) | Out-Null

Write-Host "Compiling resources..."
& (Join-Path $buildTools.FullName "aapt2.exe") compile --dir (Join-Path $appRoot "res") -o $resZip
if ($LASTEXITCODE -ne 0) {
    throw "aapt2 compile failed with exit code $LASTEXITCODE"
}

# Link WITHOUT -A: Windows aapt2 writes asset zip entries with backslashes
# (assets/globe\file.jpg) which AssetManager cannot open. We inject assets
# ourselves with forward-slash paths after link.
$assetsDir = Join-Path $appRoot "assets"
# Version comes from AndroidManifest.xml (versionCode/versionName) — single
# source of truth, so it can never drift from the release tag again.
$aaptLinkArgs = @(
    "link",
    "-I", $platform,
    "--manifest", (Join-Path $appRoot "AndroidManifest.xml"),
    "--min-sdk-version", "29",
    "--target-sdk-version", "34",
    "--java", $genDir,
    "-o", $unsignedApk,
    $resZip
)

Write-Host "Linking APK..."
& (Join-Path $buildTools.FullName "aapt2.exe") @aaptLinkArgs
if ($LASTEXITCODE -ne 0) {
    throw "aapt2 link failed with exit code $LASTEXITCODE"
}

# The app resolves IP details through the live GeoIP API (apps/android-client/
# src/io/zeronode/vpn/IpGeoApi.java) — there is no on-device address
# database in the APK any more, so no build flavor and no extra assets.

$sources = Get-ChildItem -LiteralPath (Join-Path $appRoot "src") -Recurse -Filter *.java |
    Select-Object -ExpandProperty FullName
if (-not $sources) {
    throw "No Java sources found under $appRoot\src"
}
# genSources carries the R.java emitted by aapt2 link.
$genSources = Get-ChildItem -LiteralPath $genDir -Recurse -Filter *.java |
    Select-Object -ExpandProperty FullName
$allSources = @($sources) + @($genSources)

Write-Host "Compiling Java ($($allSources.Count) files)..."
# org.json is in Android SDK — use bootclasspath only.
# NOTE: newer JDKs print an "obsolete source value 8" warning on stderr.
# PowerShell 5.1 turns ANY native stderr into a terminating error when
# $ErrorActionPreference='Stop' (even with 2>$null), so relax it just for
# javac — real failures still throw via $LASTEXITCODE below.
$prevPref = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    & javac -Xlint:all,-options -source 8 -target 8 -bootclasspath $platform -classpath $platform -d $classesDir $allSources
    $javacExit = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $prevPref
}
if ($javacExit -ne 0) {
    throw "javac failed with exit code $javacExit"
}

$classFiles = Get-ChildItem -LiteralPath $classesDir -Recurse -Filter *.class |
    Select-Object -ExpandProperty FullName
if (-not $classFiles) {
    throw "javac produced no class files under $classesDir"
}

Write-Host "Dexing ($($classFiles.Count) class files)..."
# Avoid Windows "input line is too long": jar the classes, then d8 the jar.
$classesJar = Join-Path $outRoot "classes.jar"
if (Test-Path $classesJar) { Remove-Item $classesJar -Force }
Push-Location $classesDir
try {
    & jar cf $classesJar *
    if ($LASTEXITCODE -ne 0) {
        # jar may not be on PATH — use Compress-Archive is zip not jar; try manual zip as jar
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        if (Test-Path $classesJar) { Remove-Item $classesJar -Force }
        $zip = [System.IO.Compression.ZipFile]::Open($classesJar, [System.IO.Compression.ZipArchiveMode]::Create)
        try {
            Get-ChildItem -Recurse -File | ForEach-Object {
                $entryName = $_.FullName.Substring((Get-Location).Path.Length + 1).Replace("\", "/")
                [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                    $zip, $_.FullName, $entryName,
                    [System.IO.Compression.CompressionLevel]::Optimal
                ) | Out-Null
            }
        } finally {
            $zip.Dispose()
        }
    }
} finally {
    Pop-Location
}
& (Join-Path $buildTools.FullName "d8.bat") --min-api 29 --output $dexDir $classesJar
if ($LASTEXITCODE -ne 0) {
    throw "d8 failed with exit code $LASTEXITCODE"
}

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

function Add-ZipEntry {
    param($Zip, [string]$SourcePath, [string]$EntryName)
    if (-not (Test-Path -LiteralPath $SourcePath -PathType Leaf) -or
        (Get-Item -LiteralPath $SourcePath).Length -eq 0) {
        throw "Cannot package missing or empty file: $SourcePath"
    }
    # Remove existing entry if present
    $existing = $Zip.GetEntry($EntryName)
    if ($existing) { $existing.Delete() }
    [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
        $Zip,
        $SourcePath,
        $EntryName.Replace("\", "/"),
        [System.IO.Compression.CompressionLevel]::Optimal
    ) | Out-Null
}

Write-Host "Packing dex + assets + native libs into APK..."
$zip = [System.IO.Compression.ZipFile]::Open($unsignedApk, [System.IO.Compression.ZipArchiveMode]::Update)
try {
    # Drop any broken backslash asset entries aapt2 may have left.
    $toDelete = @($zip.Entries | Where-Object {
        $_.FullName.StartsWith("assets") -and $_.FullName.Contains("\")
    })
    foreach ($e in $toDelete) {
        Write-Host "  - remove broken entry $($e.FullName)"
        $e.Delete()
    }

    Add-ZipEntry -Zip $zip -SourcePath (Join-Path $dexDir "classes.dex") -EntryName "classes.dex"

    # Assets with POSIX paths (required by Android AssetManager)
    # Skip the 16 MB lyrebird asset copy when lib/arm64-v8a/liblyrebird.so
    # is already packaged below — TorBundle symlinks to the jniLibs copy.
    # Packing both duplicated 16.31 MB on disk and inflated the APK.
    # Also skip geoip6 / geojson fallback (not shipped — see requiredEntries).
    if (Test-Path $assetsDir) {
        Get-ChildItem -LiteralPath $assetsDir -Recurse -File | ForEach-Object {
            $rel = $_.FullName.Substring($assetsDir.Length).TrimStart("\", "/")
            $entry = ("assets/" + ($rel -replace "\\", "/"))
            if ($entry -eq "assets/tor/pluggable_transports/lyrebird") {
                Write-Host "  - skip duplicate asset $entry (shipped as lib/arm64-v8a/liblyrebird.so)"
                return
            }
            if ($entry -eq "assets/tor/data/geoip6" -or $entry -eq "assets/globe/countries_50m.geojson") {
                Write-Host "  - skip diet asset $entry (IPv4-only Tor / borders.bin primary)"
                return
            }
            if ($is2d -and ($entry -eq "assets/globe/2k_earth_nightmap.jpg" -or $entry -eq "assets/globe/2k_earth_clouds.jpg")) {
                Write-Host "  - skip JPG/clouds asset $entry (2d vector map variant)"
                return
            }
            Add-ZipEntry -Zip $zip -SourcePath $_.FullName -EntryName $entry
            Write-Host "  + $entry"
        }
    }

    foreach ($abi in $requestedAbis) {
        $sourceLib = Join-Path $root "target\$($abiMap[$abi])\$Profile\libmain.so"
        if (-not (Test-Path $sourceLib)) {
            throw "Missing Rust native library for $abi at $sourceLib (use -SkipNative only when already built)"
        }
        Add-ZipEntry -Zip $zip -SourcePath $sourceLib -EntryName "lib/$abi/libmain.so"
        Write-Host "  + lib/$abi/libmain.so"
    }

    # All jniLibs for requested ABIs (libmain.so already added; also Tor PTs)
    # Tor is inbuilt per ABI: libTor.so + liblyrebird.so from jniLibs/<abi>.
    $jniRoot = Join-Path $appRoot "jniLibs"
    if (Test-Path $jniRoot) {
        foreach ($abi in $requestedAbis) {
            $abiDir = Join-Path $jniRoot $abi
            if (-not (Test-Path $abiDir)) { continue }
            Get-ChildItem $abiDir -File | ForEach-Object {
                if ($_.Name -eq "libmain.so") { return }
                $entry = "lib/$abi/$($_.Name)"
                Add-ZipEntry -Zip $zip -SourcePath $_.FullName -EntryName $entry
                Write-Host "  + $entry"
            }
        }
    }
} finally {
    $zip.Dispose()
}

Write-Host "Zipalign..."
& (Join-Path $buildTools.FullName "zipalign.exe") -f -p 4 $unsignedApk $alignedApk
if ($LASTEXITCODE -ne 0) {
    throw "zipalign failed with exit code $LASTEXITCODE"
}

if (-not (Test-Path -LiteralPath $keystore -PathType Leaf)) {
    throw "Existing signing key is required: $keystore. No replacement key will be generated."
}
$password = "zeronode-dev"

Write-Host "Signing..."
& (Join-Path $buildTools.FullName "apksigner.bat") sign `
    --ks $keystore `
    --ks-pass "pass:$password" `
    --key-pass "pass:$password" `
    --ks-key-alias zeronode `
    --out $signedApk `
    $alignedApk
if ($LASTEXITCODE -ne 0) {
    throw "apksigner failed with exit code $LASTEXITCODE"
}

& (Join-Path $buildTools.FullName "apksigner.bat") verify --verbose $signedApk
if ($LASTEXITCODE -ne 0) {
    throw "apksigner verify failed with exit code $LASTEXITCODE"
}

# Quick content audit
Write-Host "APK content audit (MapVariant=$MapVariant):"
Add-Type -AssemblyName System.IO.Compression.FileSystem
$audit = [System.IO.Compression.ZipFile]::OpenRead($signedApk)
try {
    $names = $audit.Entries | ForEach-Object { $_.FullName }
    $wantList = @("classes.dex", "AndroidManifest.xml", "resources.arsc") + $requiredEntries
    foreach ($abi in $requestedAbis) {
        $wantList += "lib/$abi/libmain.so"
        $wantList += "lib/$abi/libTor.so"
        $wantList += "lib/$abi/liblyrebird.so"
    }
    foreach ($want in $wantList) {
        if ($names -notcontains $want -or $audit.GetEntry($want).Length -eq 0) {
            throw "Required APK entry missing or empty: $want"
        }
        Write-Host "  [OK] $want"
    }
    if ($is2d) {
        foreach ($mustNot in @("assets/globe/2k_earth_nightmap.jpg", "assets/globe/2k_earth_clouds.jpg")) {
            if ($names -contains $mustNot) {
                throw "2d APK must not contain JPG/clouds asset: $mustNot"
            }
            Write-Host "  [OK] absent (2d) $mustNot"
        }
    }
} finally {
    $audit.Dispose()
}

if ($null -ne $boolsOriginal) {
    Set-Content -LiteralPath $boolsFile -Value $boolsOriginal -NoNewline
}

Write-Host ""
Write-Host "Android VpnService APK staged at $signedApk"
Get-Item $signedApk | Format-List Name, Length, LastWriteTime
