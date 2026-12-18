$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$src = Join-Path $repoRoot 'plugins\odoo-scb-bridge'
$outDir = Join-Path $repoRoot 'output'
$zipOut = Join-Path $outDir 'odoo-scb-bridge-plugin.zip'

if (-not (Test-Path (Join-Path $src 'plugin.json'))) {
    throw "Plugin source not found at $src"
}

# Rebuild setup-app.html if missing (normal builds use the prebuilt setup-app.html)
$setupHtml = Join-Path $src 'setup-app.html'
if (-not (Test-Path $setupHtml)) {
    $uiSrc = Join-Path $src 'ui-src'
    if (Test-Path (Join-Path $uiSrc 'package.json')) {
        Write-Host '[i] setup-app.html missing; building MCP App UI bundle...'
        npm --prefix $uiSrc install --no-audit --no-fund
        if ($LASTEXITCODE -ne 0) { throw 'npm install for MCP App UI failed' }
        npm --prefix $uiSrc run build
        if ($LASTEXITCODE -ne 0) { throw 'npm build for MCP App UI failed' }
    }
}

New-Item -ItemType Directory -Path $outDir -Force | Out-Null
$stage = Join-Path $env:TEMP ("odoo-scb-bridge-plugin-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage -Force | Out-Null

try {
    $files = @('plugin.json', 'mcp_config.json', 'mcp-proxy.mjs', 'setup-app.html', 'README.md')
    foreach ($f in $files) {
        $p = Join-Path $src $f
        if (-not (Test-Path $p)) { throw "Required plugin file missing: $p" }
        Copy-Item -Path $p -Destination $stage -Force
    }
    $dirs = @('assets', 'rules', 'skills')
    foreach ($d in $dirs) {
        $p = Join-Path $src $d
        if (-not (Test-Path $p)) { throw "Required plugin directory missing: $p" }
        Copy-Item -Path $p -Destination $stage -Recurse -Force
    }

    if (Test-Path $zipOut) { Remove-Item -Path $zipOut -Force }

    # Prefer tar.exe so ZIP entries use cross-platform forward slashes (Windows/macOS/Linux)
    if (Get-Command tar.exe -ErrorAction SilentlyContinue) {
        & tar.exe -a -cf $zipOut -C $stage plugin.json mcp_config.json mcp-proxy.mjs setup-app.html README.md assets rules skills
        if ($LASTEXITCODE -ne 0) { throw "tar.exe failed with exit code $LASTEXITCODE" }
    } else {
        Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zipOut -Force
    }

    $sizeKB = [math]::Round((Get-Item $zipOut).Length / 1KB, 1)
    Write-Host "[OK] Packaged Antigravity Plugin: $zipOut ($sizeKB KB)"
} finally {
    if (Test-Path $stage) { Remove-Item -Path $stage -Recurse -Force -ErrorAction SilentlyContinue }
}
