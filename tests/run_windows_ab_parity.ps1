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

function Remove-TempService([string]$Name) {
    cmd /c "sc stop $Name >NUL 2>&1"
    Start-Sleep -Milliseconds 500
    cmd /c "sc delete $Name >NUL 2>&1"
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
    $sshdExe = "$opensshDir\sshd.exe"
    $sftpExe = "$opensshDir\sftp-server.exe"
    Write-Host "== Official OpenSSH reference: $sshdExe"
    cmd /c "`"$sshdExe`" -V 2>&1"

    # 2. Prepare shared host keys & administrators_authorized_keys in C:\ProgramData\ssh
    $sshData = 'C:\ProgramData\ssh'
    New-Item -ItemType Directory -Force -Path "$sshData\logs" | Out-Null

    foreach ($pair in @(
        @{ Type = 'ed25519'; File = "$sshData\ssh_host_ed25519_key" },
        @{ Type = 'ecdsa';   File = "$sshData\ssh_host_ecdsa_key" },
        @{ Type = 'rsa';     File = "$sshData\ssh_host_rsa_key" }
    )) {
        Remove-Item -Force -ErrorAction SilentlyContinue $pair.File, "$($pair.File).pub"
        cmd /c "ssh-keygen -q -t $($pair.Type) -N `"`" -f `"$($pair.File)`""
        if ($LASTEXITCODE -ne 0) { throw "ssh-keygen failed for $($pair.Type)" }
        icacls $pair.File /inheritance:r /grant:r 'NT AUTHORITY\SYSTEM:(F)' 'BUILTIN\Administrators:(F)' | Out-Null
    }

    # Generate unencrypted test client ed25519 keypair
    $clientKey = "$env:TEMP\rsshd_ab_id_ed25519"
    Remove-Item -Force -ErrorAction SilentlyContinue $clientKey, "$clientKey.pub"
    cmd /c "ssh-keygen -q -t ed25519 -N `"`" -f `"$clientKey`""
    if ($LASTEXITCODE -ne 0) { throw "client ssh-keygen failed" }
    cmd /c "ssh-keygen -y -P `"`" -f `"$clientKey`" >NUL"
    if ($LASTEXITCODE -ne 0) { throw "client key passphrase verification failed" }

    $adminAuthKeys = "$sshData\administrators_authorized_keys"
    Copy-Item -Force "$clientKey.pub" $adminAuthKeys
    icacls $adminAuthKeys /inheritance:r /grant:r 'NT AUTHORITY\SYSTEM:(F)' 'BUILTIN\Administrators:(F)' | Out-Null

    # 3. Write OpenSSH reference config (Server A)
    $opensshCfg = "$sshData\sshd_config_ab"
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
SyslogFacility LOCAL0
LogLevel VERBOSE
Match Group administrators
    AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys
"@ | Set-Content -Encoding ASCII -Path $opensshCfg

    cmd /c "`"$sshdExe`" -t -f `"$opensshCfg`" 2>&1"
    if ($LASTEXITCODE -ne 0) { throw "OpenSSH sshd -t failed" }

    # 4. Write rsshd config (Server B)
    $rsshdData = 'C:\ProgramData\rsshd'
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

    cmd /c "`"$rsshdAbs`" --check-config --config `"$rsshdCfg`" 2>&1"
    if ($LASTEXITCODE -ne 0) { throw "rsshd --check-config failed" }

    # 5. Start both servers as LocalSystem services (required for Windows S4U logon)
    Remove-TempService $svcA
    Remove-TempService $svcB

    sc.exe create $svcA binPath= "`"$sshdExe`" -f `"$opensshCfg`"" start= demand | Out-Host
    sc.exe start $svcA | Out-Host
    sc.exe create $svcB binPath= "`"$rsshdAbs`" --config `"$rsshdCfg`"" start= demand | Out-Host
    sc.exe start $svcB | Out-Host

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
        Write-Host "== OpenSSH sshd.log (tail) =="
        Get-Content "$sshData\logs\sshd.log" -Tail 80 -ErrorAction SilentlyContinue | Out-Host
        Write-Host "== rsshd.log (tail) =="
        Get-Content "$rsshdData\logs\rsshd.log" -Tail 80 -ErrorAction SilentlyContinue | Out-Host
        exit $rc
    }
} finally {
    Remove-TempService $svcA
    Remove-TempService $svcB
    Stop-Transcript -ErrorAction SilentlyContinue | Out-Null
}
