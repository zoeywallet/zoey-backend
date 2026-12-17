# Zoey Wallet - authentication release RC-auth-2 (accepted 438baeb6 + non-blocking SMTP + opt-in staging database guard).
# Isolated checks. Nothing is deployed. The earlier packages (..\zoey-auth-release, ..\zoey-auth-release-smtp-correction,
# ..\zoey-auth-release-windows-fix, ..\zoey-auth-release-port-fix) are not modified.
#
#   cd "$env:USERPROFILE\Downloads\zoey-auth-release-rc-auth-2"
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\run_auth_release.ps1 -Rc2Tests   # RC-auth-2 tests (expect 41 passed)
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\run_auth_release.ps1 -VerificationTests  # focused email-
#                                                                                              # verification tests (expect 20 passed)
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\run_auth_release.ps1 -SmtpTests     # FIRST: focused SMTP +
#                                                                                              # typography tests (expect 31 passed)
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\run_auth_release.ps1 -LauncherTests # focused preview-port /
#                                                                                              # launcher tests (expect 18 passed)
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\run_auth_release.ps1 -RunTests      # full suite (expect 596 passed)
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\run_auth_release.ps1 -Preview       # http://127.0.0.1:8024/signup
#                                                                                              # + captured mail http://127.0.0.1:8025/
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\run_auth_release.ps1 -SmtpCheck     # SMTP diagnosis, connection probe,
#                                                                                              # ONE authorised test email, and the
#                                                                                              # preview with REAL delivery
#   ... -SmtpCheck -Port 8040 -MailPort 8041    # same, real-delivery preview on 8040 (site) / 8041 (delivery evidence)
#   ... -Preview   -Port 8040 -MailPort 8041    # captured-mail preview on custom ports
#   -Port / -MailPort default to 8024 / 8025 and are forwarded to every preview the launcher starts.
#   -MigrateRc3Preview is the accepted rc3-preview tool, unchanged. rc3-preview is ALREADY migrated - do not run it again.
#
# Every run checks this package against SHA256SUMS.txt and copies candidate\ into a NEW temporary folder, so the package
# itself is never modified. It uses the existing ..\zoey-phase4b-onboarding\.venv read-only and installs nothing. It reads
# no .env file and removes DATABASE_URL and every provider variable from its own process. -Preview uses a throwaway SQLite
# database and captures all mail locally (nothing is sent). -SmtpCheck and -MigrateRc3Preview open masked windows; what
# you type there stays in that process's memory and is never shown, logged or written.
param(
    [switch]$RunTests,
    [switch]$SmtpTests,
    [switch]$LauncherTests,
    [switch]$VerificationTests,
    [switch]$Rc2Tests,
    [switch]$Preview,
    [switch]$SmtpCheck,
    [switch]$MigrateRc3Preview,
    [int]$Port = 8024,
    [int]$MailPort = 8025,
    [string]$Python = (Join-Path (Split-Path -Parent $PSScriptRoot) 'zoey-phase4b-onboarding\.venv\Scripts\python.exe')
)
$ErrorActionPreference = 'Stop'
$Here = $PSScriptRoot
$CandidateTree = ([IO.File]::ReadAllText((Join-Path $Here 'CANDIDATE-TREE.txt'))).Trim()   # checksum-pinned
$ExpectedTests = '596 passed'
$ExpectedRc2Tests = '41 passed'
$ExpectedSmtpTests = '31 passed'
$ExpectedLauncherTests = '18 passed'
$ExpectedVerificationTests = '20 passed'
$modes = @($RunTests, $SmtpTests, $LauncherTests, $VerificationTests, $Rc2Tests, $Preview, $SmtpCheck, $MigrateRc3Preview) | Where-Object { $_ }
if ($modes.Count -ne 1) { throw 'Choose exactly one of -Rc2Tests, -VerificationTests, -LauncherTests, -SmtpTests, -RunTests, -Preview, -SmtpCheck, -MigrateRc3Preview - STOP.' }
function Get-Sha256([string]$Path) { (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLower() }
function Test-PortFree([int]$P) {
    $l = $null
    try { $l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $P); $l.Start(); return $true }
    catch { return $false } finally { if ($l) { $l.Stop() } }
}
foreach ($p in @($Port, $MailPort)) {
    if ($p -lt 1024 -or $p -gt 65535) { throw "Port $p is outside 1024-65535 - STOP." }
}
if ($Port -eq $MailPort) { throw '-Port and -MailPort must be different - STOP.' }
function Invoke-Captured([string]$Exe, [string[]]$Arguments) {
    # stderr lines (e.g. library warnings) must not abort Windows PowerShell 5.1; exit code is returned separately
    $ErrorActionPreference = 'Continue'
    $out = & $Exe @Arguments 2>&1 | ForEach-Object { "$_" }
    return @{ Code = $LASTEXITCODE; Out = $out }
}

# ---- 1. this package is exactly what was delivered ----
$n = 0
foreach ($line in [IO.File]::ReadAllLines((Join-Path $Here 'SHA256SUMS.txt'))) {
    $l = $line.TrimEnd("`r"); if (-not $l) { continue }
    $h, $rel = $l -split '  ', 2
    if ($rel -eq 'run_auth_release.ps1') { continue }
    $f = Join-Path $Here ($rel -replace '/', '\')
    if (-not (Test-Path -LiteralPath $f) -or (Get-Sha256 $f) -ne $h) { throw "Changed or missing: $rel - STOP." }
    $n++
}
Write-Host "OK   package: $n files match SHA256SUMS.txt (candidate tree $CandidateTree)"
$canonical = Join-Path $Here 'candidate\tools\auth_release\run_auth_release.ps1'
if (-not (Test-Path -LiteralPath $canonical) -or (Get-Sha256 $canonical) -ne (Get-Sha256 $PSCommandPath)) {
    throw 'This launcher differs from candidate\tools\auth_release\run_auth_release.ps1 (checksum-pinned) - STOP.'
}
Write-Host 'OK   launcher matches its checksum-pinned copy in the candidate'
if ($Preview -or $SmtpCheck) {
    foreach ($pp in @(@($Port, 'site'), @($MailPort, 'delivery evidence / mail viewer'))) {
        if (-not (Test-PortFree $pp[0])) {
            $msg = "Port $($pp[0]) ($($pp[1])) is already in use by another program. Nothing was stopped or changed. " +
                   'Choose free ports, e.g. -Port 8040 -MailPort 8041.'
            if ($Preview) { throw "$msg - STOP." }
            Write-Warning "$msg Diagnosis and the test email still work; step 3 (preview) will refuse to start on this port."
        }
    }
    Write-Host "OK   preview ports: site http://127.0.0.1:$Port/signup  delivery evidence / mail viewer http://127.0.0.1:$MailPort/"
}

# ---- 2. the existing Python environment, read only ----
if (-not (Test-Path -LiteralPath $Python)) { throw "Python not found at $Python. Nothing was installed - STOP." }
$Python = (Resolve-Path -LiteralPath $Python).Path
$env:PYTHONDONTWRITEBYTECODE = '1'
$r = Invoke-Captured $Python @('-I', '-B', '-c', 'import fastapi, uvicorn, sqlalchemy, pytest, httpx, pydantic, sys; print(sys.version.split()[0], fastapi.__version__)')
if ($r.Code -ne 0) { throw ("The virtualenv is missing a package: " + ($r.Out | Select-Object -Last 3 | Out-String) + " - STOP.") }
Write-Host "OK   Python $(($r.Out | Select-Object -Last 1)) (existing virtualenv, nothing installed)"
foreach ($v in 'DATABASE_URL','DATABASE_URL_UNPOOLED','POSTGRES_URL','SECRET_KEY','SMTP_HOST','SMTP_PORT','SMTP_USER','SMTP_PASSWORD',
               'SMTP_FROM','SMTP_SECURITY','GOOGLE_CLIENT_ID','ALPACA_ENABLED','ALPACA_API_KEY_ID','ALPACA_API_SECRET_KEY',
               'TWELVE_DATA_API_KEY','APP_BASE_URL','VERCEL','VERCEL_ENV','EMAIL_BACKEND','EMAIL_ALLOWED_RECIPIENTS',
               'AUTH_EMAIL_CODES','SESSION_REVOCATION_ENABLED','RATE_LIMIT_STORE','SCHEMA_MANAGEMENT') {
    Remove-Item -LiteralPath ("Env:" + $v) -ErrorAction SilentlyContinue    # this process only
}

# ---- 3. a fresh copy of the candidate ----
$Run = Join-Path ([IO.Path]::GetTempPath()) ("zoey-auth-release-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $Run | Out-Null
Copy-Item -Recurse -LiteralPath (Join-Path $Here 'candidate') -Destination (Join-Path $Run 'candidate')
$Cand = Join-Path $Run 'candidate'
Write-Host "OK   fresh copy: $Cand"

if ($RunTests -or $SmtpTests -or $LauncherTests -or $VerificationTests -or $Rc2Tests) {
    $pytestArgs = @('-B', '-m', 'pytest', '-q', '-p', 'no:cacheprovider')
    $logName = 'pytest-your-computer-'
    if ($SmtpTests) {
        $pytestArgs += @('tests/test_smtp_transport.py', 'tests/test_auth_numeric_typography.py')
        $ExpectedTests = $ExpectedSmtpTests
        $logName = 'pytest-smtp-your-computer-'
    }
    if ($LauncherTests) {
        $pytestArgs += @('tests/test_auth_release_launcher.py')
        $ExpectedTests = $ExpectedLauncherTests
        $logName = 'pytest-launcher-your-computer-'
    }
    if ($Rc2Tests) {
        $pytestArgs += @('tests/test_rc_auth_2.py')
        $ExpectedTests = $ExpectedRc2Tests
        $logName = 'pytest-rc-auth-2-your-computer-'
    }
    if ($VerificationTests) {
        $pytestArgs += @('tests/test_auth_verification_fix.py')
        $ExpectedTests = $ExpectedVerificationTests
        $logName = 'pytest-verification-your-computer-'
    }
    Push-Location $Cand
    try {
        $out = (Invoke-Captured $Python $pytestArgs).Out
    } finally { Pop-Location }
    $last = ($out | Where-Object { $_ -match 'passed|failed|error' } | Select-Object -Last 1)
    $out | Select-Object -Last 15 | ForEach-Object { Write-Host $_ }
    $log = Join-Path $Here ("evidence\" + $logName + (Get-Date -Format 'yyyyMMdd-HHmmss') + ".txt")
    $out | Set-Content -LiteralPath $log -Encoding UTF8
    if ($last -match "^$ExpectedTests" -and $last -notmatch 'failed|error') { Write-Host "PASS $last (expected $ExpectedTests). Log: $log" }
    else { throw "Unexpected result: $last (expected $ExpectedTests). Log: $log - STOP." }
    return
}

$Tools = Join-Path $Cand 'tools\auth_release'
if ($Preview) {
    $Work = Join-Path $Run 'work'; New-Item -ItemType Directory -Path $Work | Out-Null
    & $Python -I -B (Join-Path $Tools 'auth_preview_server.py') --repo $Cand --workdir $Work --port $Port --mail-port $MailPort `
        --evidence-out (Join-Path $Here 'evidence\preview-selfcheck-your-computer.json')
    if ($LASTEXITCODE -ne 0) {
        Write-Host "STOP the preview did not start on ports $Port / $MailPort (exit code $LASTEXITCODE; see the STOP line above)."
        exit $LASTEXITCODE
    }
    return
}
if ($SmtpCheck) {
    & $Python -I -B (Join-Path $Tools 'smtp_check_gui.py') --port $Port --mail-port $MailPort
    $guiExit = $LASTEXITCODE
    foreach ($e in 'smtp-evidence.json', 'preview-delivery-evidence.json') {
        $src = Join-Path $Tools $e
        if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination (Join-Path $Here "evidence\$e") -Force; Write-Host "OK   evidence\$e" }
    }
    if ($guiExit -ne 0) {
        Write-Host "STOP the real-delivery preview did not start on ports $Port / $MailPort (exit code $guiExit; see the STOP line above)."
        exit $guiExit
    }
    return
}
if ($MigrateRc3Preview) {
    & $Python -I -B (Join-Path $Tools 'apply_auth_migrations_gui.py') --target rc3-preview
    $src = Join-Path $Tools 'auth-migration-evidence-rc3-preview.json'
    if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination (Join-Path $Here 'evidence\auth-migration-evidence-rc3-preview.json') -Force; Write-Host 'OK   evidence\auth-migration-evidence-rc3-preview.json' }
    return
}
