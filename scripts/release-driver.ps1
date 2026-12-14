# 把 xHCI 控制器交还给系统自带的 usbxhci（不重启、不拔线）
# 用法：右键"用 PowerShell 运行"，或在终端里
#   powershell -NoProfile -ExecutionPolicy Bypass -File release-driver.ps1

$ErrorActionPreference = "Continue"
$ctrlPattern = "PCI\VEN_8086*DEV_A0ED*"

function Say($m) { Write-Host $m }

Say "=== 交还 USB 控制器 ==="

$devices = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
           Where-Object { $_.InstanceId -like $ctrlPattern }
if (-not $devices) { Say "找不到 Intel xHCI 控制器（DEV_A0ED），请确认主板型号"; exit 1 }

$cur = (Get-PnpDeviceProperty -InstanceId $devices[0].InstanceId `
        -KeyName "DEVPKEY_Device_DriverInfPath" -ErrorAction SilentlyContinue).Data
Say "当前驱动：$cur"

if ($cur -like "*usbxhci*") {
    Say "已经是系统驱动，无需操作。"
    exit 0
}

Say "1) 删除 imagxhci 驱动包"
$txt = (pnputil /enum-drivers 2>&1 | Out-String)
foreach ($b in ($txt -split "`r`n`r`n")) {
    if ($b -match "imagxhci") {
        $pub = ($b | Select-String "Published Name:\s+(\S+)" |
                ForEach-Object { $_.Matches[0].Groups[1].Value })
        if ($pub) {
            Say "   $pub"
            pnputil /delete-driver $pub /uninstall /force 2>&1 | Out-Null
        }
    }
}

Say "2) 重新扫描设备"
pnputil /scan-devices 2>&1 | Out-Null
Start-Sleep -Seconds 5

Say "3) 检查结果"
$c = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
     Where-Object { $_.InstanceId -like $ctrlPattern } | Select-Object -First 1
if ($c) {
    $inf = (Get-PnpDeviceProperty -InstanceId $c.InstanceId `
            -KeyName "DEVPKEY_Device_DriverInfPath" -ErrorAction SilentlyContinue).Data
    Say "   状态=$($c.Status)  驱动=$inf"
    if ($inf -like "*usbxhci*") {
        Say ""
        Say "完成：控制器已交还系统，USB 设备（键鼠等）应已恢复。"
        Say "注意：我们自己的工具现在无法再访问该控制器，直到重新安装 imagxhci。"
        exit 0
    }
}
Say ""
Say "未能自动交还。请重启电脑，或手动在设备管理器里把控制器驱动改回 USB xHCI。"
exit 2
