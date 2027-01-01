# Fresh-install end-to-end test for Windows: what a brand-new user gets from
# install.ps1 on a clean machine with no GitHub token. Every step must pass.
#
#   $env:INSTALL_SCRIPT   path to install.ps1 (default: fetch https://capframe.ai/install.ps1)
#   $env:CAPFRAME_INSTALL install root (default: a fresh temp dir)
#
# JSON args use \" escapes: Windows PowerShell 5.1 strips bare double quotes
# from arguments passed to native programs.
$ErrorActionPreference = 'Continue'
$fixtures = $PSScriptRoot
$fails = 0
function Step($name, [scriptblock]$b) {
  try { $ok = [bool](& $b) } catch { $ok = $false; $err = "$_" }
  if ($ok) { Write-Output "PASS  $name" } else { Write-Output "FAIL  $name $err"; $script:fails++ }
}
if (-not $env:CAPFRAME_INSTALL) { $env:CAPFRAME_INSTALL = Join-Path $env:TEMP "capframe-e2e-$([guid]::NewGuid())" }
$root = $env:CAPFRAME_INSTALL
$savedPath = [Environment]::GetEnvironmentVariable('Path', 'User')
try {
  $src = if ($env:INSTALL_SCRIPT) { $env:INSTALL_SCRIPT } else { 'capframe.ai/install.ps1' }
  Step "install.ps1 ($src)" {
    if ($env:INSTALL_SCRIPT) { $f = $env:INSTALL_SCRIPT } else {
      $f = Join-Path $env:TEMP "install-$([guid]::NewGuid()).ps1"
      Invoke-WebRequest https://capframe.ai/install.ps1 -UseBasicParsing -OutFile $f
    }
    & $f *> $null
    Test-Path (Join-Path $root 'bin\capframe.exe')
  }
  $bin = Join-Path $root 'bin'; $cf = Join-Path $bin 'capframe.exe'; $env:PATH = "$bin;$env:PATH"
  Step "capframe starts" { (& $cf --version) -match '^capframe ' }
  Step "capframe install (pinned modules)" { & $cf install *> $null; $LASTEXITCODE -eq 0 }
  Step "doctor: find/bind/guard all OK" {
    ([regex]::Matches((& $cf doctor | Out-String), '(?m)^\s+(find|bind|guard)\s+OK')).Count -eq 3
  }
  $w = Join-Path $env:TEMP "cfw-$([guid]::NewGuid())"; New-Item -ItemType Directory $w | Out-Null; Set-Location $w
  Copy-Item (Join-Path $fixtures 'inventory.json') .
  "rules:`n  - id: no-evil`n    tool: send_email`n    deny_when:`n      - arg: to`n        op: contains`n        value: `"@evil.com`"`n    reason: `"exfil`"`n" |
    Set-Content -Encoding ascii policy.yaml
  Step "find writes findings" { & $cf find inventory.json *> $null; (Get-Content capframe.findings.json -Raw) -match '"findings"' }
  $env:CAPNAGENT_KEY = (& (Join-Path $bin 'capnagent.exe') keygen | Select-Object -Last 1)
  Step "bind mints a token" { (& $cf bind --agent e2e --tools read_file --limit max_refund=50 --ttl 1h) -match '^eyJ' }
  Step "guard denies exfil" { (& $cf guard evaluate policy.yaml send_email '{\"to\":\"x@evil.com\"}' | Out-String) -match '"allowed": false' }
  Step "guard allows clean call" { (& $cf guard evaluate policy.yaml send_email '{\"to\":\"x@ok.com\"}' | Out-String) -match '"allowed": true' }
  Step "report renders html" { & $cf report --findings capframe.findings.json --format html --out report.html *> $null; (Get-Item report.html).Length -gt 0 }
} finally {
  # install.ps1 adds its bin dir to the user PATH; put it back.
  [Environment]::SetEnvironmentVariable('Path', $savedPath, 'User')
}
Write-Output ""
if ($fails -gt 0) { Write-Output "$fails step(s) failed"; exit 1 }
Write-Output "all steps passed"
