<#
  srt-win install/uninstall lifecycle smoke test.

  Exercises `srt-win install` (provisions the `srt-sandbox` user +
  user-SID-keyed WFP filter set) and `srt-win uninstall` against a
  built srt-win.exe. Throws on any assertion failure. Requires
  elevation (NetUserAdd / Fwpm* both need admin).

  Usage (local dev machine):
    pwsh vendor/srt-win-src/ci/smoke.ps1 .\target\release\srt-win.exe

  Usage (CI — workflow passes the path):
    pwsh vendor/srt-win-src/ci/smoke.ps1 vendor\srt-win-src\target\release\srt-win.exe

  All WFP operations target $InstallSublayer (a fixed test GUID), NOT
  the production default sublayer — safe to run on a dev machine
  that has real sandbox-runtime filters installed.
#>
param(
  [Parameter(Mandatory = $true)]
  [string]$Exe,
  # Distinct from wfp::DEFAULT_SUBLAYER_GUID so local runs never
  # touch a production install.
  [string]$InstallSublayer = 'b2e8a6c4-1f73-4d09-9e25-c7b0d3a48f61'
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path $Exe)) {
  throw "srt-win.exe not found at '$Exe'"
}

Write-Host "srt-win smoke: exe=$Exe sublayer=$InstallSublayer"
$isl = @('--sublayer-guid', $InstallSublayer)
# Explicit so the assertions below are deterministic even if the
# compiled-in default changes.
$pr = @('--proxy-port-range', '60080-60089')

function Run([string[]]$argv) {
  & $Exe @argv
  if ($LASTEXITCODE -ne 0) {
    throw "srt-win $($argv -join ' ') exited $LASTEXITCODE"
  }
}
function J([string[]]$argv) { Run $argv | ConvertFrom-Json }
function MustFail([string[]]$argv, [string]$why) {
  & $Exe @argv 2>$null
  if ($LASTEXITCODE -eq 0) {
    throw "expected non-zero ($why): srt-win $($argv -join ' ')"
  }
}

# ── negative input ──────────────────────────────────────────────────
MustFail (@('install', '--proxy-port-range', '100-50') + $isl) 'low>high'
MustFail (@('install', '--proxy-port-range', '1-1000') + $isl) 'range too wide'
MustFail (@('install', '--proxy-port-range', '60080') + $isl) 'missing dash'

# ── pre-install absent ───────────────────────────────────────────────
$pre = J (@('wfp', 'status') + $isl)
if ($pre.state -ne 'absent') {
  throw "pre-install wfp status expected absent, got $($pre.state)"
}

# ═════════════════════════════════════════════════════════════════════
# Single-step `install` / `uninstall`.
# ═════════════════════════════════════════════════════════════════════

Run (@('install') + $isl + $pr)
$iw = J (@('wfp', 'status') + $isl)
if ($iw.state -ne 'installed' -or $iw.filters -lt 4) {
  throw "install: wfp expected installed/>=4, got $($iw.state)/$($iw.filters)"
}
if ($iw.port_range[0] -ne 60080 -or $iw.port_range[1] -ne 60089) {
  throw "install: expected port_range [60080,60089], got [$($iw.port_range -join ',')]"
}

# ── sandbox user provisioned by install ────────────────────────────
$us = J @('user', 'status')
Write-Host "user status: $($us | ConvertTo-Json -Compress)"
if (-not $us.user.exists)            { throw "install: sandbox user not provisioned" }
if (-not $us.user.sid -or -not $us.user.sid.StartsWith('S-1-5-21-')) {
  throw "install: sandbox user SID missing or malformed: '$($us.user.sid)'"
}
if (-not $us.user.group_exists)      { throw "install: sandbox-runtime-users group missing" }
if (-not $us.user.in_builtin_users)  { throw "install: sandbox user not in BUILTIN\Users" }
if (-not $us.user.in_sandbox_group)  { throw "install: sandbox user not in sandbox-runtime-users" }
if (-not $us.user.hidden_from_logon) { throw "install: sandbox user not hidden from Winlogon" }
if (-not $us.cred_present)           { throw "install: credential not present in state DB" }
if ($us.marker_version -ne 1)        { throw "install: setup marker version expected 1, got $($us.marker_version)" }
if ($us.marker_user_sid -ne $us.user.sid) {
  throw "install: marker SID '$($us.marker_user_sid)' != live SID '$($us.user.sid)'"
}
if ($iw.user_sid -ne $us.user.sid) {
  throw "install: WFP user_sid '$($iw.user_sid)' != provisioned '$($us.user.sid)'"
}

# read-cred returns the cleartext password — 32 chars from the
# documented alphabet. Run as the real user (the sandbox user is
# DENY'd on the directory).
$pw = & $Exe user read-cred
if ($LASTEXITCODE -ne 0) { throw "user read-cred exited $LASTEXITCODE" }
if ($pw.Length -ne 32)   { throw "user read-cred: expected 32 chars, got $($pw.Length)" }
if ($pw -match '["\s\\`&|<>^]') {
  throw "user read-cred: password contains an excluded char: '$pw'"
}

# State-dir DACL: explicit DENY for sandbox-runtime-users. This is
# the load-bearing gate on the credential file (machine-scope DPAPI
# is not a confidentiality boundary — any local account can decrypt
# a readable blob).
$stateDir = Join-Path $env:LOCALAPPDATA 'sandbox-runtime'
$acl = Get-Acl $stateDir
$deny = $acl.Access | Where-Object {
  $_.AccessControlType -eq 'Deny' -and
  $_.IdentityReference.Value -match 'sandbox-runtime-users$'
}
if (-not $deny) {
  throw "install: state-dir DACL has no DENY for sandbox-runtime-users; got:`n$($acl.Access | Out-String)"
}
if (-not (Test-Path (Join-Path $stateDir 'state.db'))) {
  throw "install: state.db missing at $stateDir"
}

# block-user must NOT match the REAL user — its SD allows only the
# sandbox user's SID.
$r = curl.exe -s -m 10 -o NUL -w "%{http_code}" https://example.com
if ($LASTEXITCODE -ne 0 -or $r -ne '200') {
  throw "install: real-user egress past block-user expected 200, got exit=$LASTEXITCODE code='$r'"
}
Write-Host "install: real-user egress past block-user OK ($r)"

# Idempotency, same range: second install with identical flags is
# a no-op (exit 0, "already installed").
$out = & $Exe @(@('install') + $isl + $pr) 2>&1 | Out-String
if ($LASTEXITCODE -ne 0) {
  throw "install idempotency: same-range expected exit 0, got $LASTEXITCODE"
}
if ($out -notmatch 'already installed') {
  throw "install idempotency: expected 'already installed' in output, got '$out'"
}
$iw2 = J (@('wfp', 'status') + $isl)
if ($iw2.filters -ne $iw.filters) {
  throw "install idempotency: filters $($iw.filters) -> $($iw2.filters)"
}

# Conflict, different range without --force: exits 13.
& $Exe @(@('install', '--proxy-port-range', '50000-50001') + $isl) 2>$null
if ($LASTEXITCODE -ne 13) {
  throw "install conflict: different-range without --force expected exit 13, got $LASTEXITCODE"
}
# Original range still in place.
$iw3 = J (@('wfp', 'status') + $isl)
if ($iw3.port_range[0] -ne 60080) {
  throw "install conflict: range was overwritten without --force"
}

# --force replaces.
Run (@('install', '--proxy-port-range', '50000-50001', '--force') + $isl)
$iwF = J (@('wfp', 'status') + $isl)
if ($iwF.port_range[0] -ne 50000 -or $iwF.port_range[1] -ne 50001) {
  throw "install --force: expected port_range [50000,50001], got [$($iwF.port_range -join ',')]"
}

# `user trust-ca` routes through CreateProcessWithLogonW
# (Secondary Logon). GHA runners have it; ensure it's running
# (idempotent).
try { Start-Service seclogon -ea Stop } catch {
  Write-Host "smoke: WARNING: Start-Service seclogon: $_"
}

# ── user trust-ca: cert recorded + written ─────────────────────────
# Cert lifecycle = sandbox-user lifecycle (set via `user trust-ca`,
# persistent until uninstall); `srt-win install` and `srt-win exec`
# never touch it. Mint a throwaway self-signed cert (PEM), pass it
# via `user trust-ca`, and assert `user status` surfaces the thumb +
# a PEM that round-trips back to the same DER.
$caDir = Join-Path $env:TEMP "srt-ca-$(Get-Random)"
$null = mkdir $caDir
try {
  $ca = New-SelfSignedCertificate -Subject 'CN=srt-smoke-ca DO NOT TRUST' `
          -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddDays(1)
  $caPem = Join-Path $caDir 'ca.pem'
  $b64 = [Convert]::ToBase64String($ca.RawData, 'InsertLineBreaks')
  "-----BEGIN CERTIFICATE-----`n$b64`n-----END CERTIFICATE-----" |
    Set-Content -Path $caPem -Encoding ascii
  $thumb = $ca.Thumbprint
  Remove-Item "Cert:\CurrentUser\My\$thumb" -ea SilentlyContinue

  $out = & $Exe user trust-ca $caPem 2>&1 | Out-String
  if ($LASTEXITCODE -ne 0) {
    throw "user trust-ca exited ${LASTEXITCODE}: $out"
  }
  if ($out -notmatch '(?i)CA installed.*thumb=') {
    throw "user trust-ca: runner did not log CA install. out: $out"
  }
  $usCa = J @('user', 'status')
  if ($usCa.ca_cert_thumb -ne $thumb) {
    throw "user status: ca_cert_thumb '$($usCa.ca_cert_thumb)' != '$thumb'"
  }
  if (-not $usCa.ca_cert_pem -or $usCa.ca_cert_pem -notmatch 'BEGIN CERTIFICATE') {
    throw "user status: ca_cert_pem missing or malformed"
  }
  # PEM round-trips back to the same DER (so der_to_pem and the
  # state-DB blob agree).
  $pemBody = ($usCa.ca_cert_pem -replace '-----[^-]+-----', '' -replace '\s', '')
  if ([Convert]::ToBase64String($ca.RawData) -ne $pemBody) {
    throw 'user status: ca_cert_pem does not round-trip to original DER'
  }
  # Real user's Root must NOT have it — the write is scoped to the
  # sandbox user's HKU\<SID>.
  if (Get-ChildItem Cert:\CurrentUser\Root |
      Where-Object Subject -match 'srt-smoke-ca') {
    throw 'user trust-ca: CA leaked into REAL user CurrentUser\Root'
  }
  Write-Host "ca-trust ok: thumb=$thumb recorded + written into sandbox-user Root"

  # `install --force` re-provisions the account but must preserve
  # the recorded CA — write_setup_info's ON CONFLICT DO UPDATE
  # excludes ca_cert (owned by set_ca_cert), so install never
  # touches it.
  Run (@('install', '--force') + $isl + $pr)
  $usCa3 = J @('user', 'status')
  if ($usCa3.ca_cert_thumb -ne $thumb) {
    throw ("install --force: ca_cert wiped — got " +
           "'$($usCa3.ca_cert_thumb)', expected '$thumb'")
  }
  Write-Host 'ca-trust ok: install --force preserves ca_cert'
} finally {
  Remove-Item $caDir -Recurse -Force -ea SilentlyContinue
}

# --keep-user: filters removed, sandbox user + cred file kept.
Run (@('uninstall', '--keep-user') + $isl)
$uw0 = J (@('wfp', 'status') + $isl)
if ($uw0.state -ne 'absent') {
  throw "uninstall --keep-user: wfp expected absent, got $($uw0.state)"
}
$us0 = J @('user', 'status')
if (-not $us0.user.exists -or -not $us0.cred_present) {
  throw "uninstall --keep-user: sandbox user/cred should be kept"
}
# Re-install to set up for the full uninstall below.
Run (@('install') + $isl + $pr)

# Uninstall removes filters AND the sandbox user.
Run (@('uninstall') + $isl)
$uw = J (@('wfp', 'status') + $isl)
if ($uw.state -ne 'absent') {
  throw "uninstall: wfp expected absent, got $($uw.state)"
}
$usGone = J @('user', 'status')
if ($usGone.user.exists) {
  throw "uninstall: sandbox user should be removed, got $($usGone | ConvertTo-Json -Compress)"
}
if ($usGone.cred_present) {
  throw "uninstall: credential row should be cleared"
}
if ($null -ne $usGone.marker_version) {
  throw "uninstall: setup marker row should be cleared"
}
if ($null -ne $usGone.ca_cert_thumb) {
  throw "uninstall: ca_cert row should be cleared"
}
# Idempotent no-op: second uninstall must also exit 0.
Run (@('uninstall') + $isl)

Write-Host 'srt-win smoke: OK'
