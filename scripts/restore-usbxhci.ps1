# restore-usbxhci.ps1
# Remove the Imag xHCI test driver and give the USB controller back to the
# inbox Microsoft driver (usbxhci). Run as Administrator.
#
#   powershell -ExecutionPolicy Bypass -File .\restore-usbxhci.ps1
#
# After this, keyboards / mice / Bluetooth / USB disks work normally again.
# A reboot is usually not required, but reboot if anything looks odd.

$ErrorActionPreference = 'Continue'

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Admin)) {
    Write-Host "ERROR: please run this in an elevated PowerShell (Run as administrator)." -ForegroundColor Red
    exit 1
}

Write-Host "=== 1. stopping driver service ===" -ForegroundColor Cyan
sc.exe stop ImagXhci 2>&1 | Out-Null

Write-Host "=== 2. removing driver package(s) ===" -ForegroundColor Cyan
$txt = (pnputil /enum-drivers 2>&1 | Out-String)
# driver blocks are separated by blank lines; find the ones mentioning imagxhci
$blocks = $txt -split "(\r?\n){2,}"
$removed = 0
foreach ($b in $blocks) {
    if ($b -match 'imagxhci' -and $b -match '(oem\d+\.inf)') {
        $inf = $Matches[1]
        Write-Host "  removing $inf"
        pnputil /delete-driver $inf /uninstall /force 2>&1 | Out-Null
        $removed++
    }
}
if ($removed -eq 0) {
    Write-Host "  (no imagxhci package found - already clean)"
}

Write-Host "=== 3. rescanning hardware ===" -ForegroundColor Cyan
pnputil /scan-devices 2>&1 | Out-Null
Start-Sleep -Seconds 5

Write-Host "=== 4. result ===" -ForegroundColor Cyan
$c = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
     Where-Object { $_.InstanceId -like 'PCI\VEN_8086&DEV_A0ED*' } |
     Select-Object -First 1
if ($c) {
    $svc = (Get-PnpDeviceProperty -InstanceId $c.InstanceId -KeyName 'DEVPKEY_Device_Service' -ErrorAction SilentlyContinue).Data
    $inf = (Get-PnpDeviceProperty -InstanceId $c.InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath' -ErrorAction SilentlyContinue).Data
    Write-Host ("  controller : {0}  (problem: {1})" -f $c.Status, $c.Problem)
    Write-Host ("  service    : {0}" -f $svc)
    Write-Host ("  inf        : {0}" -f $inf)
    if ($svc -eq 'usbxhci') {
        Write-Host "  OK - back to the Microsoft USB driver." -ForegroundColor Green
    } else {
        Write-Host "  NOT restored yet. Reboot the machine and run this check again." -ForegroundColor Yellow
    }
} else {
    Write-Host "  controller not present - reboot and check again." -ForegroundColor Yellow
}

Write-Host ""
Write-Host "If USB devices still behave oddly, reboot once." -ForegroundColor Gray
