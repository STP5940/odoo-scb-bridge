param(
    [string]$SCBHashSource = "",
    [switch]$SkipJRE
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$ThirdParty = Join-Path $RepoRoot "third_party"
$JreDest = Join-Path $ThirdParty "jre"
$ScbDest = Join-Path $ThirdParty "scb_hash"

New-Item -ItemType Directory -Force -Path $ThirdParty | Out-Null

if (-not $SkipJRE) {
    $JavaExe = Join-Path $JreDest "bin\java.exe"
    if (Test-Path $JavaExe) {
        Write-Host "[JRE] Portable JRE already staged at $JreDest" -ForegroundColor Green
    } else {
        Write-Host "[JRE] Downloading Eclipse Temurin OpenJDK 8 JRE (Windows x64)..." -ForegroundColor Cyan
        $ZipPath = Join-Path $env:TEMP "temurin-jre8-win-x64.zip"
        $ExtractDir = Join-Path $env:TEMP "temurin-jre8-extract"
        if (Test-Path $ExtractDir) { Remove-Item -Recurse -Force $ExtractDir }
        $Url = "https://api.adoptium.net/v3/binary/latest/8/ga/windows/x64/jre/hotspot/normal/eclipse"
        Invoke-WebRequest -Uri $Url -OutFile $ZipPath -UseBasicParsing
        Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force
        $InnerDir = Get-ChildItem -Path $ExtractDir -Directory | Select-Object -First 1
        if (-not $InnerDir) { throw "Failed to locate extracted JRE root directory" }
        if (Test-Path $JreDest) { Remove-Item -Recurse -Force $JreDest }
        Move-Item -Path $InnerDir.FullName -Destination $JreDest
        Remove-Item -Force $ZipPath -ErrorAction SilentlyContinue
        Remove-Item -Recurse -Force $ExtractDir -ErrorAction SilentlyContinue
        Write-Host "[JRE] Staged Portable Temurin JRE 8 at $JreDest" -ForegroundColor Green
    }
}

if ($SCBHashSource -ne "") {
    if (-not (Test-Path (Join-Path $SCBHashSource "bin\SCBBCMHash.jar"))) {
        throw "SCBBCMHash.jar not found under $SCBHashSource\bin\SCBBCMHash.jar"
    }
    New-Item -ItemType Directory -Force -Path $ScbDest | Out-Null
    Copy-Item -Path (Join-Path $SCBHashSource "bin\SCBBCMHash.jar") -Destination (New-Item -ItemType Directory -Force -Path (Join-Path $ScbDest "bin")) -Force
    Copy-Item -Path (Join-Path $SCBHashSource "config") -Destination $ScbDest -Recurse -Force
    Write-Host "[SCBHash] Staged SCBBCMHash.jar + config at $ScbDest" -ForegroundColor Green
}

Write-Host "`nRuntime staging complete. Run build.bat to package OdooSCBBridgeSetup.exe." -ForegroundColor Yellow
