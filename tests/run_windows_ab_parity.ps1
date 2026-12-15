param(
    [string]$RsshdExe = "target\release\rsshd.exe",
    [int]$OpenSshPort = 2220,
    [int]$RsshdPort = 2221
)

$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion.Major -ge 7) {
    $PSNativeCommandUseErrorActionPreference = $false
}

Start-Transcript -Path "ab-setup.log" -Force | Out-Null

$svcA = 'sshd'
$svcB = 'rsshd'
$sshData = 'C:\ProgramData\ssh'
$rsshdData = 'C:\ProgramData\rsshd'
$opensshCfg = "$sshData\sshd_config"
$sshdExe = $null

function Invoke-Native([string[]]$Argv, [switch]$AllowFailure) {
    $json = ConvertTo-Json -Compress -InputObject $Argv
    $code = @"
import json, subprocess, sys
argv = json.loads(sys.argv[1])
p = subprocess.run(argv)
sys.exit(p.returncode)
"@
    python -c $code $json
    if (-not $AllowFailure -and $LASTEXITCODE -ne 0) {
        throw "Command failed (rc=$LASTEXITCODE): $($Argv -join ' ')"
    }
}

function Remove-TempService([string]$Name) {
    if (Get-Service -Name $Name -ErrorAction SilentlyContinue) {
        Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 300
        if (Get-Command Remove-Service -ErrorAction SilentlyContinue) {
            Remove-Service -Name $Name -ErrorAction SilentlyContinue
        } else {
            & sc.exe delete $Name | Out-Null
        }
        Start-Sleep -Milliseconds 500
    }
}

function Dump-Diagnostics {
    Write-Host "================ DIAGNOSTICS ================"
    Get-Service -Name $svcA, $svcB -ErrorAction SilentlyContinue | Format-Table Name, Status, StartType | Out-Host
    & sc.exe qc $svcA 2>&1 | Out-Host
    & sc.exe queryex $svcA 2>&1 | Out-Host
    & sc.exe qc $svcB 2>&1 | Out-Host
    & sc.exe queryex $svcB 2>&1 | Out-Host

    if ($sshdExe -and (Test-Path $opensshCfg)) {
        Write-Host "== Direct sshd.exe -d -d -e probe (3s timeout) =="
        $probeCode = @"
import subprocess, sys
try:
    p = subprocess.run([sys.argv[1], '-d', '-d', '-e', '-f', sys.argv[2]],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=3)
    print(f'EXIT={p.returncode}')
    print(p.stdout.decode('utf-8', 'replace'))
except subprocess.TimeoutExpired as exc:
    print('TIMEOUT (sshd stayed alive listening!)')
    if exc.stdout:
        print(exc.stdout.decode('utf-8', 'replace'))
"@
        python -c $probeCode $sshdExe $opensshCfg | Out-Host
    }

    foreach ($logFile in @("$sshData\logs\sshd.log", "$rsshdData\logs\rsshd.log")) {
        Write-Host "== $logFile =="
        if (Test-Path $logFile) {
            Get-Content $logFile -Tail 100 -ErrorAction SilentlyContinue | Out-Host
        } else {
            Write-Host "(missing)"
        }
    }

    foreach ($evLog in @('OpenSSH/Operational', 'OpenSSH/Admin', 'System')) {
        Write-Host "== EventLog: $evLog (last 10) =="
        try {
            Get-WinEvent -LogName $evLog -MaxEvents 10 -ErrorAction Stop |
                Select-Object TimeCreated, Id, ProviderName, Message |
                Format-List | Out-Host
        } catch {
            Write-Host "(unavailable: $($_.Exception.Message))"
        }
    }
    Write-Host "============================================="
}

function Wait-Port([int]$Port, [int]$TimeoutSec = 15) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        try {
            $c = New-Object System.Net.Sockets.TcpClient
            $c.Connect('127.0.0.1', $Port)
            $c.Close()
            return
        } catch {
            Start-Sleep -Milliseconds 250
        }
    }
    throw "Timed out waiting for 127.0.0.1:$Port"
}

try {
    $rsshdAbs = (Resolve-Path $RsshdExe).Path
    Write-Host "== rsshd binary: $rsshdAbs"

    # 1. Locate or fetch official Microsoft Win32-OpenSSH for the Server A reference
    $opensshDir = $null
    foreach ($candidate in @('C:\Program Files\OpenSSH', 'C:\Windows\System32\OpenSSH')) {
        if ((Test-Path "$candidate\sshd.exe") -and (Test-Path "$candidate\sftp-server.exe")) {
            $opensshDir = $candidate
            break
        }
    }
    if (-not $opensshDir) {
        Write-Host "== Official OpenSSH sshd.exe not preinstalled; downloading Win32-OpenSSH release..."
        $refDir = 'C:\openssh-ref'
        New-Item -ItemType Directory -Force -Path $refDir | Out-Null
        $release = Invoke-RestMethod -Uri 'https://api.github.com/repos/PowerShell/Win32-OpenSSH/releases/latest' -Headers @{ 'User-Agent' = 'rsshd-ci' }
        $asset = $release.assets | Where-Object { $_.name -match 'OpenSSH-Win64\.zip$' } | Select-Object -First 1
        if (-not $asset) { throw "Could not find OpenSSH-Win64.zip asset in latest Win32-OpenSSH release" }
        $zipPath = "$env:TEMP\OpenSSH-Win64.zip"
        Invoke-WebRequest -UseBasicParsing -Uri $asset.browser_download_url -OutFile $zipPath
        Expand-Archive -Path $zipPath -DestinationPath $refDir -Force
        $nested = Get-ChildItem $refDir -Directory | Select-Object -First 1
        $opensshDir = if ($nested -and (Test-Path "$($nested.FullName)\sshd.exe")) { $nested.FullName } else { $refDir }
    }
    $sshdExe   = "$opensshDir\sshd.exe"
    $sftpExe   = "$opensshDir\sftp-server.exe"
    $keygenExe = if (Test-Path "$opensshDir\ssh-keygen.exe") { "$opensshDir\ssh-keygen.exe" } else { 'ssh-keygen.exe' }

    # Ensure Windows OpenSSH client tools (ssh, scp, ssh-keyscan) are first on PATH
    $env:PATH = "$opensshDir;C:\Windows\System32\OpenSSH;$env:PATH"
    Write-Host "== Official OpenSSH reference: $sshdExe"
    Invoke-Native -AllowFailure @($sshdExe, '-V')

    # Inspect baseline sshd service configuration before modifying anything
    $existingSshd = Get-Service -Name $svcA -ErrorAction SilentlyContinue
    if ($existingSshd) {
        Write-Host "== Baseline sshd service (status=$($existingSshd.Status)):"
        & sc.exe qc $svcA 2>&1 | Out-Host
        Stop-Service -Name $svcA -Force -ErrorAction SilentlyContinue
    }

    # 2. Prepare shared host keys & administrators_authorized_keys in C:\ProgramData\ssh
    New-Item -ItemType Directory -Force -Path "$sshData\logs" | Out-Null

    foreach ($pair in @(
        @{ Type = 'ed25519'; File = "$sshData\ssh_host_ed25519_key" },
        @{ Type = 'ecdsa';   File = "$sshData\ssh_host_ecdsa_key" },
        @{ Type = 'rsa';     File = "$sshData\ssh_host_rsa_key" }
    )) {
        Remove-Item -Force -ErrorAction SilentlyContinue $pair.File, "$($pair.File).pub"
        Invoke-Native @($keygenExe, '-q', '-t', $pair.Type, '-N', '', '-f', $pair.File)
        & icacls $pair.File /inheritance:r /grant:r 'NT AUTHORITY\SYSTEM:(F)' 'BUILTIN\Administrators:(F)' | Out-Null
    }

    # Generate unencrypted test client ed25519 keypair with strict Windows ACLs
    $clientKey = "$env:TEMP\rsshd_ab_id_ed25519"
    Remove-Item -Force -ErrorAction SilentlyContinue $clientKey, "$clientKey.pub"
    Invoke-Native @($keygenExe, '-q', '-t', 'ed25519', '-N', '', '-f', $clientKey)
    & icacls $clientKey /inheritance:r /grant:r "$($env:USERNAME):(F)" 'NT AUTHORITY\SYSTEM:(F)' | Out-Null

    $adminAuthKeys = "$sshData\administrators_authorized_keys"
    Copy-Item -Force "$clientKey.pub" $adminAuthKeys
    & icacls $adminAuthKeys /inheritance:r /grant:r 'NT AUTHORITY\SYSTEM:(F)' 'BUILTIN\Administrators:(F)' | Out-Null

    # 3. Write OpenSSH reference config at the default C:\ProgramData\ssh\sshd_config path
    # Keep default SyslogFacility (Windows Event Log OpenSSH/Operational) so startup errors are logged.
    $sftpCfgLine = if ($sftpExe -match '\s') { "`"$sftpExe`"" } else { $sftpExe }
    @"
Port $OpenSshPort
ListenAddress 127.0.0.1
HostKey $sshData\ssh_host_ed25519_key
HostKey $sshData\ssh_host_ecdsa_key
HostKey $sshData\ssh_host_rsa_key
PubkeyAuthentication yes
AuthorizedKeysFile .ssh/authorized_keys
Subsystem sftp $sftpCfgLine
AllowTcpForwarding yes
LogLevel VERBOSE
Match Group administrators
    AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys
"@ | Set-Content -Encoding ASCII -Path $opensshCfg

    Invoke-Native @($sshdExe, '-t', '-f', $opensshCfg)

    # 4. Write rsshd config (Server B)
    New-Item -ItemType Directory -Force -Path "$rsshdData\logs" | Out-Null
    $rsshdCfg = "$rsshdData\rsshd.toml"
    $sftpEsc = $sftpExe.Replace('\', '\\')
    @"
listen_addr = "127.0.0.1:$RsshdPort"
host_key_paths = [
    "C:\\ProgramData\\ssh\\ssh_host_ed25519_key",
    "C:\\ProgramData\\ssh\\ssh_host_ecdsa_key",
    "C:\\ProgramData\\ssh\\ssh_host_rsa_key",
]
administrators_authorized_keys = "C:\\ProgramData\\ssh\\administrators_authorized_keys"
default_shell = "C:\\Windows\\System32\\cmd.exe"
sftp_server = "$sftpEsc"
log_dir = "C:\\ProgramData\\rsshd\\logs"
state_dir = "C:\\ProgramData\\rsshd"
deny_sids = ["S-1-5-32-546"]
deny_users = ["guest"]
allow_groups = []
max_password_failures_per_window = 2
lockout_window_secs = 1800
max_password_attempts_per_conn = 1
max_unauth_connections = 32
max_connections_per_ip = 32
allow_port_forwarding = true
"@ | Set-Content -Encoding ASCII -Path $rsshdCfg

    Invoke-Native @($rsshdAbs, '--check-config', '--config', $rsshdCfg)

    # 5. Start both servers as Windows services (required for Windows S4U logon)
    if (-not $existingSshd) {
        Write-Host "== Registering Windows sshd service ($sshdExe)"
        New-Service -Name $svcA -BinaryPathName $sshdExe -StartupType Manual | Out-Null
        & sc.exe sidtype $svcA unrestricted | Out-Host
    }
    Start-Service -Name $svcA

    Remove-TempService $svcB
    New-Service -Name $svcB -BinaryPathName "`"$rsshdAbs`" --config `"$rsshdCfg`"" -StartupType Manual | Out-Null
    Start-Service -Name $svcB

    Wait-Port $OpenSshPort
    Wait-Port $RsshdPort
    Write-Host "== Both servers listening: OpenSSH=:$OpenSshPort, rsshd=:$RsshdPort"

    # 6. Run the A/B parity test suite
    python tests/ab_parity.py `
        --host 127.0.0.1 `
        --user $env:USERNAME `
        --identity $clientKey `
        --port-a $OpenSshPort --name-a "Windows OpenSSH" `
        --port-b $RsshdPort   --name-b "rsshd" `
        --markdown-out ab-parity-report.md `
        --json-out ab-parity-report.json
    $rc = $LASTEXITCODE

    if (Test-Path ab-parity-report.md) {
        Get-Content ab-parity-report.md | Out-Host
        if ($env:GITHUB_STEP_SUMMARY) {
            Get-Content ab-parity-report.md | Add-Content -Path $env:GITHUB_STEP_SUMMARY
        }
    }

    if ($rc -ne 0) {
        Dump-Diagnostics
        exit $rc
    }
} catch {
    Write-Host "== EXCEPTION: $($_.Exception.Message)"
    Dump-Diagnostics
    throw
} finally {
    Stop-Service -Name $svcA -Force -ErrorAction SilentlyContinue
    Remove-TempService $svcB
    Stop-Transcript -ErrorAction SilentlyContinue | Out-Null
}
