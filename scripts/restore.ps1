# 把 xHCI 控制器交还给系统的 usbxhci
# 用法：右键"以管理员身份运行 PowerShell" → .\restore.ps1

[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'Continue'
$id = 'PCI\VEN_8086&DEV_A0ED&SUBSYS_1301152D&REV_20\3&11583659&2&A0'

Write-Host "=== 1. 卸载 Imag 驱动包 ===" -ForegroundColor Yellow
$txt = (pnputil /enum-drivers 2>&1 | Out-String)
$done = $false
foreach ($b in ($txt -split "`r`n`r`n")) {
    if ($b -match 'imagxhci') {
        $pub = ($b | Select-String '发布名称:\s+(\S+)|Published Name:\s+(\S+)' |
                ForEach-Object { $_.Matches[0].Groups[1].Value + $_.Matches[0].Groups[2].Value })
        if ($pub) {
            Write-Host "  卸载 $pub"
            pnputil /delete-driver $pub /uninstall /force 2>&1 | Out-Null
            $done = $true
        }
    }
}
if (-not $done) { Write-Host "  驱动存储里没有 imagxhci 包（可能已经交还）" }

Write-Host "=== 2. 让 PnP 重新选驱动 ===" -ForegroundColor Yellow
pnputil /scan-devices 2>&1 | Out-Null
Start-Sleep -Seconds 6

$c = Get-PnpDevice -InstanceId $id -ErrorAction SilentlyContinue
if ($c) {
    $inf = (Get-PnpDeviceProperty -InstanceId $c.InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath' -ErrorAction SilentlyContinue).Data
    Write-Host "控制器: $($c.Status)  INF=$inf" -ForegroundColor Green
    if ($inf -like '*usbxhci*') { Write-Host "✅ 已交还系统 usbxhci" -ForegroundColor Green }
    else { Write-Host "⚠ 仍不是 usbxhci，建议重启" -ForegroundColor Red }
} else {
    Write-Host "⚠ 找不到控制器，建议重启" -ForegroundColor Red
}
