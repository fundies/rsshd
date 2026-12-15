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
$startedSshdOurselves = $false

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

function Test-PortOpen([int]$Port) {
    try {
        $c = New-Object System.Net.Sockets.TcpClient
        $c.Connect('127.0.0.1', $Port)
        $c.Close()
        return $true
    } catch {
        return $false
    }
}

function Wait-Port([int]$Port, [int]$TimeoutSec = 15) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        if (Test-PortOpen $Port) { return }
        Start-Sleep -Milliseconds 250
    }
    throw "Timed out waiting for 127.0.0.1:$Port"
}

function Dump-Diagnostics {
    Write-Host "================ DIAGNOSTICS ================"
    Get-Service -Name $svcA, $svcB -ErrorAction SilentlyContinue | Format-Table Name, Status, StartType | Out-Host
    & sc.exe qc $svcA 2>&1 | Out-Host
    & sc.exe queryex $svcA 2>&1 | Out-Host
    & sc.exe qc $svcB 2>&1 | Out-Host
    & sc.exe queryex $svcB 2>&1 | Out-Host

    foreach ($logFile in @("$sshData\logs\sshd.log", "$rsshdData\logs\rsshd.log")) {
        Write-Host "== $logFile =="
        if (Test-Path $logFile) {
            Get-Content $logFile -Tail 100 -ErrorAction SilentlyContinue | Out-Host
        } else {
            Write-Host "(missing)"
        }
    }

    foreach ($evLog in @('OpenSSH/Operational', 'OpenSSH/Admin', 'Application', 'System')) {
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

    # Inspect OpenSSH DefaultShell registry setting if configured
    $defaultShell = 'C:\Windows\System32\cmd.exe'
    $regShell = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -ErrorAction SilentlyContinue).DefaultShell
    if ($regShell) {
        Write-Host "== OpenSSH registry DefaultShell: $regShell"
        $defaultShell = $regShell
    }

    # 2. Reuse the preinstalled running Windows OpenSSH service on port 22 if available,
    #    so Server A runs stock official Windows OpenSSH without disturbing its service state.
    $existingSshd = Get-Service -Name $svcA -ErrorAction SilentlyContinue
    $effectiveOpenSshPort = $OpenSshPort
    New-Item -ItemType Directory -Force -Path "$sshData\logs" | Out-Null

    if ($existingSshd -and $existingSshd.Status -eq 'Running' -and (Test-PortOpen 22) -and (Test-Path "$sshData\ssh_host_ed25519_key")) {
        $effectiveOpenSshPort = 22
        Write-Host "== Reusing preinstalled running Windows OpenSSH on 127.0.0.1:22"
        if (Test-Path $opensshCfg) {
            Write-Host "== Existing sshd_config (non-comment lines):"
            Get-Content $opensshCfg | Where-Object { $_ -and -not $_.TrimStart().StartsWith('#') } | Out-Host
        }
    } else {
        Write-Host "== Starting OpenSSH reference service on 127.0.0.1:$OpenSshPort"
        if ($existingSshd) {
            Stop-Service -Name $svcA -Force -ErrorAction SilentlyContinue
        }
        foreach ($pair in @(
            @{ Type = 'ed25519'; File = "$sshData\ssh_host_ed25519_key" },
            @{ Type = 'ecdsa';   File = "$sshData\ssh_host_ecdsa_key" },
            @{ Type = 'rsa';     File = "$sshData\ssh_host_rsa_key" }
        )) {
            if (-not (Test-Path $pair.File)) {
                Invoke-Native @($keygenExe, '-q', '-t', $pair.Type, '-N', '', '-f', $pair.File)
                & icacls $pair.File /inheritance:r /grant:r 'NT AUTHORITY\SYSTEM:(F)' 'BUILTIN\Administrators:(F)' | Out-Null
            }
        }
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
Match Group administrators
    AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys
"@ | Set-Content -Encoding ASCII -Path $opensshCfg
        Invoke-Native @($sshdExe, '-t', '-f', $opensshCfg)
        if (-not $existingSshd) {
            New-Service -Name $svcA -BinaryPathName $sshdExe -StartupType Manual | Out-Null
            & sc.exe sidtype $svcA unrestricted | Out-Host
        }
        Start-Service -Name $svcA
        $startedSshdOurselves = $true
        Wait-Port $OpenSshPort
    }

    # Collect existing host keys in C:\ProgramData\ssh so rsshd serves the exact same host keys
    $hostKeys = @()
    foreach ($kf in @("$sshData\ssh_host_ed25519_key", "$sshData\ssh_host_ecdsa_key", "$sshData\ssh_host_rsa_key")) {
        if (Test-Path $kf) {
            $hostKeys += $kf
        }
    }
    if ($hostKeys.Count -eq 0) {
        throw "No OpenSSH host keys found in $sshData"
    }
    Write-Host "== Shared host keys: $($hostKeys -join ', ')"

    # 3. Generate unencrypted test client ed25519 keypair with strict Windows ACLs
    $clientKey = "$env:TEMP\rsshd_ab_id_ed25519"
    Remove-Item -Force -ErrorAction SilentlyContinue $clientKey, "$clientKey.pub"
    Invoke-Native @($keygenExe, '-q', '-t', 'ed25519', '-N', '', '-f', $clientKey)
    & icacls $clientKey /inheritance:r /grant:r "$($env:USERNAME):(F)" 'NT AUTHORITY\SYSTEM:(F)' | Out-Null

    # Install public key in BOTH administrators_authorized_keys and user .ssh\authorized_keys
    # (OpenSSH reads authorized_keys per connection, no service restart needed.)
    $adminAuthKeys = "$sshData\administrators_authorized_keys"
    Copy-Item -Force "$clientKey.pub" $adminAuthKeys
    & icacls $adminAuthKeys /inheritance:r /grant:r 'NT AUTHORITY\SYSTEM:(F)' 'BUILTIN\Administrators:(F)' | Out-Null

    $userSshDir = "$env:USERPROFILE\.ssh"
    New-Item -ItemType Directory -Force -Path $userSshDir | Out-Null
    $userAuthKeys = "$userSshDir\authorized_keys"
    Copy-Item -Force "$clientKey.pub" $userAuthKeys
    & icacls $userAuthKeys /inheritance:r /grant:r "$($env:USERNAME):(F)" 'NT AUTHORITY\SYSTEM:(F)' 'BUILTIN\Administrators:(F)' | Out-Null

    # 4. Write rsshd config (Server B) using the exact same host keys & shell
    New-Item -ItemType Directory -Force -Path "$rsshdData\logs" | Out-Null
    $rsshdCfg = "$rsshdData\rsshd.toml"
    $sftpEsc = $sftpExe.Replace('\', '\\')
    $shellEsc = $defaultShell.Replace('\', '\\')
    $hostKeysToml = ($hostKeys | ForEach-Object { "    `"$($_.Replace('\', '\\'))`"," }) -join "`n"
    @"
listen_addr = "127.0.0.1:$RsshdPort"
host_key_paths = [
$hostKeysToml
]
administrators_authorized_keys = "C:\\ProgramData\\ssh\\administrators_authorized_keys"
default_shell = "$shellEsc"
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

    # 5. Start rsshd as a LocalSystem Windows service (required for Windows S4U logon)
    Remove-TempService $svcB
    New-Service -Name $svcB -BinaryPathName "`"$rsshdAbs`" --config `"$rsshdCfg`"" -StartupType Manual | Out-Null
    Start-Service -Name $svcB

    Wait-Port $effectiveOpenSshPort
    Wait-Port $RsshdPort
    Write-Host "== Both servers listening: OpenSSH=:$effectiveOpenSshPort, rsshd=:$RsshdPort"

    # 6. Run the A/B parity test suite
    python tests/ab_parity.py `
        --host 127.0.0.1 `
        --user $env:USERNAME `
        --identity $clientKey `
        --port-a $effectiveOpenSshPort --name-a "Windows OpenSSH" `
        --port-b $RsshdPort            --name-b "rsshd" `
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
    if ($startedSshdOurselves) {
        Stop-Service -Name $svcA -Force -ErrorAction SilentlyContinue
    }
    Remove-TempService $svcB
    Stop-Transcript -ErrorAction SilentlyContinue | Out-Null
}
