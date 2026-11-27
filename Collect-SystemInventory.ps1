<#
.SYNOPSIS
    Collects system information for IT asset inventory.

.DESCRIPTION
    Gathers hardware, OS, network, storage, security and installed-software
    details from the local Windows machine and saves them as JSON, CSV
    (software list) and a readable TXT summary.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Collect-SystemInventory.ps1
    powershell -ExecutionPolicy Bypass -File .\Collect-SystemInventory.ps1 -OutputDir C:\Inventory
#>

param(
    [string]$OutputDir  = (Join-Path $PSScriptRoot "InventoryOutput"),
    [string]$WebAppUrl  = "",   # Google Apps Script Web App URL (ends with /exec)
    [string]$Token      = ""    # Same secret token set in the Apps Script
)

$ErrorActionPreference = "SilentlyContinue"

if (-not (Test-Path $OutputDir)) { New-Item -ItemType Directory -Path $OutputDir | Out-Null }

$hostName  = $env:COMPUTERNAME
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$baseName  = "Inventory_${hostName}_${timestamp}"

Write-Host "Collecting inventory for $hostName ..." -ForegroundColor Cyan

# ---------- Core CIM objects ----------
$cs   = Get-CimInstance Win32_ComputerSystem
$os   = Get-CimInstance Win32_OperatingSystem
$bios = Get-CimInstance Win32_BIOS
$bb   = Get-CimInstance Win32_BaseBoard
$cpu  = Get-CimInstance Win32_Processor

# ---------- General / OS ----------
$general = [ordered]@{
    Hostname          = $hostName
    Domain_Workgroup  = $cs.Domain
    PartOfDomain      = $cs.PartOfDomain
    CurrentUser       = "$env:USERDOMAIN\$env:USERNAME"
    Manufacturer      = $cs.Manufacturer
    Model             = $cs.Model
    SystemType        = $cs.SystemType
    SerialNumber      = $bios.SerialNumber
    CollectedOn       = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
}

$osInfo = [ordered]@{
    OSName         = $os.Caption
    OSVersion      = $os.Version
    OSBuild        = $os.BuildNumber
    OSArchitecture = $os.OSArchitecture
    InstallDate    = $os.InstallDate
    LastBootTime   = $os.LastBootUpTime
    UptimeDays     = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalDays, 2)
    SystemDirectory= $os.SystemDirectory
    Locale         = (Get-Culture).Name
    TimeZone       = (Get-TimeZone).Id
    PowerShell     = $PSVersionTable.PSVersion.ToString()
}

# ---------- Hardware ----------
$hardware = [ordered]@{
    BIOS_Vendor      = $bios.Manufacturer
    BIOS_Version     = ($bios.SMBIOSBIOSVersion)
    BIOS_Date        = $bios.ReleaseDate
    Motherboard      = "$($bb.Manufacturer) $($bb.Product)"
    CPU_Name         = ($cpu | Select-Object -First 1).Name.Trim()
    CPU_Sockets      = @($cpu).Count
    CPU_Cores        = ($cpu | Measure-Object NumberOfCores -Sum).Sum
    CPU_LogicalProcs = ($cpu | Measure-Object NumberOfLogicalProcessors -Sum).Sum
    CPU_MaxClockMHz  = ($cpu | Select-Object -First 1).MaxClockSpeed
    TotalRAM_GB      = [math]::Round($cs.TotalPhysicalMemory / 1GB, 2)
}

$ramModules = Get-CimInstance Win32_PhysicalMemory | ForEach-Object {
    [ordered]@{
        Slot         = $_.DeviceLocator
        Manufacturer = $_.Manufacturer
        PartNumber   = $_.PartNumber.Trim()
        CapacityGB   = [math]::Round($_.Capacity / 1GB, 2)
        SpeedMHz     = $_.Speed
    }
}

$gpu = Get-CimInstance Win32_VideoController | ForEach-Object {
    [ordered]@{
        Name          = $_.Name
        DriverVersion = $_.DriverVersion
        VRAM_MB       = [math]::Round($_.AdapterRAM / 1MB, 0)
    }
}

# ---------- Storage ----------
$physicalDisks = Get-CimInstance Win32_DiskDrive | ForEach-Object {
    [ordered]@{
        Model        = $_.Model
        SerialNumber = $_.SerialNumber.Trim()
        InterfaceType= $_.InterfaceType
        SizeGB       = [math]::Round($_.Size / 1GB, 2)
    }
}

$volumes = Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
    [ordered]@{
        Drive      = $_.DeviceID
        Label      = $_.VolumeName
        FileSystem = $_.FileSystem
        SizeGB     = [math]::Round($_.Size / 1GB, 2)
        FreeGB     = [math]::Round($_.FreeSpace / 1GB, 2)
        FreePercent= if ($_.Size) { [math]::Round(($_.FreeSpace / $_.Size) * 100, 1) } else { $null }
    }
}

# ---------- Network ----------
$network = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" | ForEach-Object {
    [ordered]@{
        Adapter     = $_.Description
        MACAddress  = $_.MACAddress
        IPAddress   = ($_.IPAddress -join ", ")
        SubnetMask  = ($_.IPSubnet -join ", ")
        Gateway     = ($_.DefaultIPGateway -join ", ")
        DNSServers  = ($_.DNSServerSearchOrder -join ", ")
        DHCPEnabled = $_.DHCPEnabled
    }
}

# ---------- Security ----------
$security = [ordered]@{}
$defender = Get-MpComputerStatus
if ($defender) {
    $security.DefenderEnabled        = $defender.AntivirusEnabled
    $security.RealTimeProtection     = $defender.RealTimeProtectionEnabled
    $security.DefenderSignatureDate  = $defender.AntivirusSignatureLastUpdated
}
$av = Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct
$security.AntivirusProducts = ($av.displayName -join ", ")
$security.FirewallProfiles  = (Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ", "
$bitlocker = Get-BitLockerVolume
if ($bitlocker) {
    $security.BitLocker = ($bitlocker | ForEach-Object { "$($_.MountPoint)=$($_.ProtectionStatus)" }) -join ", "
}
$tpm = Get-Tpm
if ($tpm) { $security.TPM_Present = $tpm.TpmPresent; $security.TPM_Ready = $tpm.TpmReady }
$security.SecureBoot = try { Confirm-SecureBootUEFI } catch { "Unknown/Legacy BIOS" }

# ---------- Installed software ----------
$regPaths = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"
)
$software = Get-ItemProperty $regPaths |
    Where-Object { $_.DisplayName } |
    Select-Object @{n="Name";e={$_.DisplayName}},
                  @{n="Version";e={$_.DisplayVersion}},
                  @{n="Publisher";e={$_.Publisher}},
                  @{n="InstallDate";e={$_.InstallDate}} |
    Sort-Object Name -Unique

# ---------- Patches ----------
$hotfixes = Get-HotFix | Sort-Object InstalledOn -Descending |
    Select-Object HotFixID, Description, InstalledOn, InstalledBy

# ---------- Local administrators ----------
$localAdmins = Get-LocalGroupMember -Group "Administrators" | Select-Object Name, ObjectClass

# ---------- Assemble ----------
$inventory = [ordered]@{
    General         = $general
    OperatingSystem = $osInfo
    Hardware        = $hardware
    RAMModules      = @($ramModules)
    GPU             = @($gpu)
    PhysicalDisks   = @($physicalDisks)
    Volumes         = @($volumes)
    Network         = @($network)
    Security        = $security
    LocalAdmins     = @($localAdmins)
    Hotfixes        = @($hotfixes)
    InstalledSoftware = @($software)
}

# ---------- Output ----------
$jsonPath = Join-Path $OutputDir "$baseName.json"
$csvPath  = Join-Path $OutputDir "${baseName}_Software.csv"
$txtPath  = Join-Path $OutputDir "$baseName.txt"

$inventory | ConvertTo-Json -Depth 6 | Out-File $jsonPath -Encoding utf8
$software  | Export-Csv $csvPath -NoTypeInformation -Encoding utf8

$summary = @()
$summary += "SYSTEM INVENTORY - $hostName ($($general.CollectedOn))"
$summary += "=" * 60
foreach ($section in "General","OperatingSystem","Hardware","Security") {
    $summary += ""
    $summary += "[$section]"
    $inventory[$section].GetEnumerator() | ForEach-Object { $summary += ("{0,-24}: {1}" -f $_.Key, $_.Value) }
}
$summary += ""
$summary += "[Volumes]"
$summary += ($volumes | ForEach-Object { "{0} {1} GB total, {2} GB free" -f $_.Drive, $_.SizeGB, $_.FreeGB })
$summary += ""
$summary += "[Network]"
$summary += ($network | ForEach-Object { "{0} | IP {1} | MAC {2}" -f $_.Adapter, $_.IPAddress, $_.MACAddress })
$summary += ""
$summary += "Installed software count: $(@($software).Count)"
$summary += "Hotfix count: $(@($hotfixes).Count)"
$summary | Out-File $txtPath -Encoding utf8

Write-Host "Done. Files saved in: $OutputDir" -ForegroundColor Green
Write-Host "  $jsonPath"
Write-Host "  $csvPath"
Write-Host "  $txtPath"

# ---------- Upload to Google Sheet ----------
if ($WebAppUrl -and $Token) {
    Write-Host "Uploading to Google Sheet ..." -ForegroundColor Cyan

    $softText = ($software | ForEach-Object { "$($_.Name) $($_.Version)".Trim() }) -join "; "
    if ($softText.Length -gt 40000) { $softText = $softText.Substring(0, 40000) + " ...[truncated]" }

    # One flat row per machine (cells can't hold nested objects)
    $record = [ordered]@{
        Hostname         = $general.Hostname
        LastUpdated      = $general.CollectedOn
        Domain_Workgroup = $general.Domain_Workgroup
        CurrentUser      = $general.CurrentUser
        Manufacturer     = $general.Manufacturer
        Model            = $general.Model
        SerialNumber     = $general.SerialNumber
        OSName           = $osInfo.OSName
        OSVersion        = $osInfo.OSVersion
        OSBuild          = $osInfo.OSBuild
        OSArchitecture   = $osInfo.OSArchitecture
        LastBootTime     = "$($osInfo.LastBootTime)"
        CPU              = $hardware.CPU_Name
        CPU_Cores        = $hardware.CPU_Cores
        RAM_GB           = $hardware.TotalRAM_GB
        BIOS_Version     = $hardware.BIOS_Version
        Disks            = ($volumes | ForEach-Object { "$($_.Drive) $($_.SizeGB)GB (free $($_.FreeGB)GB)" }) -join "; "
        IPAddress        = ($network | ForEach-Object { $_.IPAddress }) -join "; "
        MACAddress       = ($network | ForEach-Object { $_.MACAddress }) -join "; "
        Antivirus        = $security.AntivirusProducts
        Firewall         = $security.FirewallProfiles
        BitLocker        = $security.BitLocker
        TPM_Ready        = $security.TPM_Ready
        SecureBoot       = "$($security.SecureBoot)"
        LocalAdmins      = ($localAdmins | ForEach-Object { $_.Name }) -join "; "
        HotfixCount      = @($hotfixes).Count
        LatestHotfix     = ($hotfixes | Select-Object -First 1).HotFixID
        SoftwareCount    = @($software).Count
        InstalledSoftware= $softText
    }

    $body = @{ token = $Token; record = $record } | ConvertTo-Json -Depth 4
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

    try {
        $resp = Invoke-RestMethod -Uri $WebAppUrl -Method Post `
                -ContentType "application/json; charset=utf-8" `
                -Body ([Text.Encoding]::UTF8.GetBytes($body)) `
                -TimeoutSec 60 -ErrorAction Stop
        Write-Host "Upload result: $($resp.status) - $($resp.message)" -ForegroundColor Green
    } catch {
        Write-Host "Upload failed: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "Local copy is still saved in $OutputDir"
    }
}
