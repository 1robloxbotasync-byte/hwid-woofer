<#
    activate.ps1 - arms this machine for the kernel tier.

    Run once, reboot, done. The script is idempotent and is safe to run again.

      phase 1 (testsigning pending):  trust cert, enable testsigning,
                                      clear HVCI, apply identity, stage the
                                      driver for the next boot
      phase 2 (after reboot):         driver already loaded its stored config;
                                      run again only to verify or re-spoof

    Switches:
      -SkipBootPolicy   do not touch test signing / HVCI
      -NoSpoof          boot policy only
      -Reseed           generate a brand new identity instead of reusing
#>
[CmdletBinding()]
param([switch]$SkipBootPolicy, [switch]$NoSpoof, [switch]$Reseed)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$log  = Join-Path $root 'activate.log'
$cli  = Join-Path $root 'exe\hwidspoof-cli.exe'
$cer  = Join-Path $root 'hwidtest.cer'
$sys  = Join-Path $root 'exe\storhlp.sys'
$hvci = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity'

function Say {
    param([string]$Text, [string]$Colour = 'Gray')
    Write-Host $Text -ForegroundColor $Colour
    Add-Content -Path $log -Value $Text -Encoding UTF8
}

function Test-Admin {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Admin)) {
    # Self-elevate once; the child writes the log and the parent waits for it.
    $args = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $PSCommandPath + '"'))
    if ($SkipBootPolicy) { $args += '-SkipBootPolicy' }
    if ($NoSpoof)        { $args += '-NoSpoof' }
    if ($Reseed)         { $args += '-Reseed' }
    $proc = Start-Process powershell -Verb RunAs -ArgumentList $args -Wait -PassThru
    exit $proc.ExitCode
}

Set-Content -Path $log -Value ("=== activate " + (Get-Date -Format s) + " ===") -Encoding UTF8
Say ("log: " + $log)

if (-not (Test-Path $cli)) { throw "missing $cli - run .\build.ps1 -Sign first" }
if (-not (Test-Path $sys)) { throw "missing $sys - run .\build.ps1 -Sign first" }

$secureBoot = 0
try { $secureBoot = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -ErrorAction Stop).UEFISecureBootEnabled } catch { $secureBoot = 0 }
Say ("Secure Boot: " + $(if ($secureBoot -eq 1) { 'ON' } else { 'OFF' }))

# ---------------------------------------------------------------- boot policy
$storeTestSigning = $false
$liveTestSigning  = $false
$needsReboot      = $false

$bcd = (& bcdedit /enum '{current}' 2>&1 | Out-String)
$live = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control' -Name SystemStartOptions -ErrorAction SilentlyContinue).SystemStartOptions
if ($live -and ($live -match 'TESTSIGNING')) { $liveTestSigning = $true }

if (-not $SkipBootPolicy) {
    if (Test-Path $cer) {
        Say 'trusting the local test certificate' Cyan
        $out = & certutil -addstore -f Root $cer 2>&1 | Out-String
        Add-Content -Path $log -Value $out -Encoding UTF8
        Say '  LocalMachine\Root updated' Green
    } else {
        Say '  hwidtest.cer missing - rebuild with .\build.ps1 -Sign' Yellow
    }

    if ($secureBoot -eq 1) {
        Say '  Secure Boot is on: boot policy untouched' Yellow
        Say '  kernel tier needs an attestation-signed storhlp.sys' Yellow
    } else {
        Say 'enabling test signing' Cyan
        $out = & bcdedit /set testsigning on 2>&1 | Out-String
        Add-Content -Path $log -Value $out -Encoding UTF8
        $storeTestSigning = $true
        if (-not $liveTestSigning) { $needsReboot = $true }
    }

    # HVCI refuses a test-signed image even when test signing is on.
    $hvciState = (Get-ItemProperty $hvci -ErrorAction SilentlyContinue).Enabled
    if ($null -ne $hvciState -and $hvciState -ne 0) {
        Say ("disabling Memory Integrity (HVCI was " + $hvciState + ")") Cyan
        Set-ItemProperty -Path $hvci -Name Enabled -Value 0 -Type DWord
        Add-Content -Path $log -Value 'HVCI Enabled -> 0' -Encoding UTF8
        Say '  a driver even test-signed is refused while HVCI is enforcing' Green
        $needsReboot = $true
    } else {
        Say 'Memory Integrity: already off' Green
    }
} else {
    if ($bcd -match 'testsigning\s+Yes') { $storeTestSigning = $true }
}

if ($secureBoot -eq 0 -and -not $storeTestSigning -and -not $SkipBootPolicy) {
    $storeTestSigning = $true
}

# ------------------------------------------------------------------- identity
if (-not $NoSpoof) {
    # Stage only when the image cannot load in this boot but will next boot.
    $stage = $false
    if ($storeTestSigning -and -not $liveTestSigning) { $stage = $true }

    $installArgs = @()
    if ($stage) {
        if ($Reseed) { $installArgs = @('--install', '--stage') }
        else         { $installArgs = @('--perma') }
        # --perma has no staging flag; use --install --stage --keep-profile
        if (-not $Reseed) { $installArgs = @('--install', '--stage', '--keep-profile') }
        Say 'applying identity and staging the driver for the next boot' Cyan
    } else {
        $installArgs = @('--install')
        if ($Reseed -or -not (Test-Path (Join-Path $root 'exe\profile.ini'))) { }
        else { $installArgs += '--keep-profile' }
        Say 'applying identity (perma mode, driver starts now)' Cyan
    }

    & $cli @installArgs 2>&1 | Tee-Object -FilePath $log -Append | ForEach-Object { Write-Host $_ }

    Say 'status' Cyan
    & $cli --status 2>&1 | Tee-Object -FilePath $log -Append | ForEach-Object { Write-Host $_ }
}

Say ''
if ($needsReboot -or ($storeTestSigning -and -not $liveTestSigning)) {
    Say 'REBOOT REQUIRED' Yellow
    Say '  test signing / HVCI take effect at the next boot.' Yellow
    Say '  the driver is AUTO_START: it loads the stored identity before logon.' Yellow
    Say '  after the reboot run:  .\exe\hwidspoof-cli.exe --verify' Cyan
} else {
    Say 'done - no reboot needed' Green
}
exit 0
