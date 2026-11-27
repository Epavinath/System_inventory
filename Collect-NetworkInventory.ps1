<#
.SYNOPSIS
    Run on ONE admin PC. Collects inventory from many Windows PCs over the network
    (PowerShell Remoting / WinRM) and uploads each one to the Google Sheet.

.DESCRIPTION
    Choose how to find the target PCs (pick one):
      -ComputerName PC1,PC2        specific names / IPs
      -ListFile .\pcs.txt          text file, one name or IP per line
      -Subnet 192.168.1            pings 192.168.1.1 - .254 and uses live hosts
      -FromAD                      all enabled computers in Active Directory

    You need administrator rights on the target PCs (use -Credential if your
    current login is not an admin there). Only scan networks you are authorised
    to manage.

.EXAMPLES
    .\Collect-NetworkInventory.ps1 -Subnet 192.168.1 -Credential (Get-Credential) `
        -WebAppUrl "https://script.google.com/macros/s/XXXX/exec" -Token "secret"

    .\Collect-NetworkInventory.ps1 -ListFile .\pcs.txt -WebAppUrl "..." -Token "..."
    .\Collect-NetworkInventory.ps1 -FromAD -WebAppUrl "..." -Token "..."
#>

param(
    [string[]]$ComputerName,
    [string]$ListFile,
    [string]$Subnet,                      # e.g. 192.168.1  (scans .1 to .254)
    [switch]$FromAD,
    [pscredential]$Credential,
    [string]$WebAppUrl = "",
    [string]$Token     = "",
    [string]$OutputDir = (Join-Path $PSScriptRoot "InventoryOutput"),
    [int]$ThrottleLimit = 32
)

$ErrorActionPreference = "SilentlyContinue"
if (-not (Test-Path $OutputDir)) { New-Item -ItemType Directory -Path $OutputDir | Out-Null }

# ---------------- 1. Build the target list ----------------
$targets = @()

if ($ComputerName) { $targets += $ComputerName }

if ($ListFile -and (Test-Path $ListFile)) {
    $targets += Get-Content $ListFile | Where-Object { $_.Trim() -and -not $_.StartsWith("#") } | ForEach-Object { $_.Trim() }
}

if ($FromAD) {
    Write-Host "Reading computers from Active Directory ..." -ForegroundColor Cyan
    $targets += Get-ADComputer -Filter 'Enabled -eq $true' | Select-Object -ExpandProperty DNSHostName
}

if ($Subnet) {
    Write-Host "Scanning $Subnet.1 - $Subnet.254 (ping) ..." -ForegroundColor Cyan
    $pings = 1..254 | ForEach-Object {
        $ip = "$Subnet.$_"
        $p  = New-Object System.Net.NetworkInformation.Ping
        [pscustomobject]@{ IP = $ip; Task = $p.SendPingAsync($ip, 1000) }
    }
    [void][System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($pings | ForEach-Object { $_.Task }))
    $alive = $pings | Where-Object { $_.Task.Result.Status -eq "Success" } | ForEach-Object { $_.IP }
    Write-Host "  Live hosts found: $(@($alive).Count)" -ForegroundColor Cyan
    # Prefer hostnames (needed for Kerberos); fall back to IP
    foreach ($ip in $alive) {
        $name = try { [System.Net.Dns]::GetHostEntry($ip).HostName } catch { $ip }
        $targets += $name
    }
}

# Remove duplicates and this PC's own entry is fine to keep (it will be collected too)
$targets = $targets | Where-Object { $_ } | Sort-Object -Unique
if (-not $targets) { Write-Host "No target computers. Use -ComputerName, -ListFile, -Subnet or -FromAD." -ForegroundColor Red; return }
Write-Host "Collecting from $(@($targets).Count) computer(s) ..." -ForegroundColor Cyan

# ---------------- 2. Code that runs ON each remote PC ----------------
$collector = {
    $ErrorActionPreference = "SilentlyContinue"
    $cs   = Get-CimInstance Win32_ComputerSystem
    $os   = Get-CimInstance Win32_OperatingSystem
    $bios = Get-CimInstance Win32_BIOS
    $cpu  = Get-CimInstance Win32_Processor
    $vols = Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3"
    $nics = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True"
    $av   = Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct
    $hot  = Get-HotFix | Sort-Object InstalledOn -Descending
    $tpm  = Get-Tpm
    $bl   = Get-BitLockerVolume

    $reg = @(
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )
    $soft = Get-ItemProperty $reg | Where-Object { $_.DisplayName } |
            Sort-Object DisplayName -Unique |
            ForEach-Object { "$($_.DisplayName) $($_.DisplayVersion)".Trim() }
    $softText = $soft -join "; "
    if ($softText.Length -gt 40000) { $softText = $softText.Substring(0, 40000) + " ...[truncated]" }

    $admins = Get-LocalGroupMember -Group "Administrators" | ForEach-Object { $_.Name }

    [ordered]@{
        Hostname          = $env:COMPUTERNAME
        LastUpdated       = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        Domain_Workgroup  = $cs.Domain
        CurrentUser       = $cs.UserName
        Manufacturer      = $cs.Manufacturer
        Model             = $cs.Model
        SerialNumber      = $bios.SerialNumber
        OSName            = $os.Caption
        OSVersion         = $os.Version
        OSBuild           = $os.BuildNumber
        OSArchitecture    = $os.OSArchitecture
        LastBootTime      = "$($os.LastBootUpTime)"
        CPU               = ($cpu | Select-Object -First 1).Name.Trim()
        CPU_Cores         = ($cpu | Measure-Object NumberOfCores -Sum).Sum
        RAM_GB            = [math]::Round($cs.TotalPhysicalMemory / 1GB, 2)
        BIOS_Version      = $bios.SMBIOSBIOSVersion
        Disks             = ($vols | ForEach-Object { "$($_.DeviceID) $([math]::Round($_.Size/1GB,2))GB (free $([math]::Round($_.FreeSpace/1GB,2))GB)" }) -join "; "
        IPAddress         = ($nics | ForEach-Object { $_.IPAddress -join ", " }) -join "; "
        MACAddress        = ($nics | ForEach-Object { $_.MACAddress }) -join "; "
        Antivirus         = ($av.displayName -join ", ")
        Firewall          = (Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ", "
        BitLocker         = ($bl | ForEach-Object { "$($_.MountPoint)=$($_.ProtectionStatus)" }) -join ", "
        TPM_Ready         = $tpm.TpmReady
        SecureBoot        = "$(try { Confirm-SecureBootUEFI } catch { 'Unknown/Legacy BIOS' })"
        LocalAdmins       = $admins -join "; "
        HotfixCount       = @($hot).Count
        LatestHotfix      = ($hot | Select-Object -First 1).HotFixID
        SoftwareCount     = @($soft).Count
        InstalledSoftware = $softText
    }
}

# ---------------- 3. Run it on all targets in parallel ----------------
$icParams = @{
    ComputerName  = $targets
    ScriptBlock   = $collector
    ThrottleLimit = $ThrottleLimit
    ErrorAction   = "SilentlyContinue"
    ErrorVariable = "remoteErrors"
}
if ($Credential) { $icParams.Credential = $Credential }

$results = Invoke-Command @icParams

$records = @($results | ForEach-Object {
    $r = [ordered]@{}
    foreach ($p in $_.PSObject.Properties) {
        if ($p.Name -notin "PSComputerName","RunspaceId","PSShowComputerName") { $r[$p.Name] = $p.Value }
    }
    $r
})

# Which PCs failed?
$okNames = $results | ForEach-Object { $_.PSComputerName } | Sort-Object -Unique
$failed  = $targets | Where-Object { $_ -notin $okNames }

Write-Host ""
Write-Host "Collected : $(@($records).Count) PC(s)" -ForegroundColor Green
if ($failed) {
    Write-Host "Failed    : $(@($failed).Count) PC(s)" -ForegroundColor Yellow
    $failed | ForEach-Object { Write-Host "   $_" }
}

# ---------------- 4. Save local copies ----------------
$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$records | ConvertTo-Json -Depth 4 | Out-File (Join-Path $OutputDir "NetworkInventory_$stamp.json") -Encoding utf8
$records | ForEach-Object { [pscustomobject]$_ } |
    Export-Csv (Join-Path $OutputDir "NetworkInventory_$stamp.csv") -NoTypeInformation -Encoding utf8
if ($failed) { $failed | Out-File (Join-Path $OutputDir "NetworkInventory_${stamp}_FAILED.txt") }
Write-Host "Local copies saved in: $OutputDir"

# ---------------- 5. Upload each PC to Google Sheet ----------------
if ($WebAppUrl -and $Token) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $ok = 0; $bad = 0
    foreach ($rec in $records) {
        $body = @{ token = $Token; record = $rec } | ConvertTo-Json -Depth 4
        try {
            $resp = Invoke-RestMethod -Uri $WebAppUrl -Method Post `
                    -ContentType "application/json; charset=utf-8" `
                    -Body ([Text.Encoding]::UTF8.GetBytes($body)) -TimeoutSec 60 -ErrorAction Stop
            Write-Host "  $($rec.Hostname): $($resp.message)" -ForegroundColor Green
            $ok++
        } catch {
            Write-Host "  $($rec.Hostname): upload failed - $($_.Exception.Message)" -ForegroundColor Red
            $bad++
        }
    }
    Write-Host "Upload finished. Success: $ok  Failed: $bad" -ForegroundColor Cyan
}
