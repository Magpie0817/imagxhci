# Restore xHCI controller to inbox usbxhci (silent, for scheduled task)
$ErrorActionPreference = "Continue"
$log = Join-Path $PSScriptRoot "boot.log"
function Log($m) { $m | Out-File -FilePath $log -Append -Encoding UTF8 }

try {
    Log "  [restore] deleting imagxhci package"
    $txt = (pnputil /enum-drivers 2>&1 | Out-String)
    foreach ($b in ($txt -split "`r`n`r`n")) {
        if ($b -match "imagxhci") {
            $pub = ($b | Select-String "Published Name:\s+(\S+)" | ForEach-Object { $_.Matches[0].Groups[1].Value })
            if ($pub) {
                Log "    uninstall $pub"
                pnputil /delete-driver $pub /uninstall /force 2>&1 | Out-File -FilePath $log -Append -Encoding UTF8
            }
        }
    }
    Log "  [restore] rescan devices"
    pnputil /scan-devices 2>&1 | Out-File -FilePath $log -Append -Encoding UTF8
    Start-Sleep -Seconds 6

    $c = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
         Where-Object { $_.InstanceId -like "PCI\VEN_8086*DEV_A0ED*" } | Select-Object -First 1
    if ($c) {
        $inf = (Get-PnpDeviceProperty -InstanceId $c.InstanceId -KeyName "DEVPKEY_Device_DriverInfPath" -ErrorAction SilentlyContinue).Data
        Log "  [restore] controller status=$($c.Status) INF=$inf"
        if ($inf -like "*usbxhci*") { Log "  [restore] OK - handed back to usbxhci" }
        else { Log "  [restore] WARN - not usbxhci, reboot needed" }
    } else {
        Log "  [restore] WARN - controller missing, reboot needed"
    }
} catch {
    Log "  [restore] exception: $_"
}
