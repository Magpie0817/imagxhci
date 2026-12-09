# 接管 xHCI 控制器：安装 Imag xHCI 驱动并强制绑定
# 用法：右键"以管理员身份运行 PowerShell" → .\install.ps1

[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'Continue'
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$id  = 'PCI\VEN_8086&DEV_A0ED&SUBSYS_1301152D&REV_20\3&11583659&2&A0'

Write-Host "=== 1. 复制驱动文件 ===" -ForegroundColor Yellow
Copy-Item "$dir\imagxhci.sys" 'C:\Windows\System32\drivers\imagxhci.sys' -Force
Write-Host "  ok"

Write-Host "=== 2. 添加驱动包 ===" -ForegroundColor Yellow
pnputil /add-driver "$dir\imagxhci.inf" /install 2>&1 | Out-String | Write-Host

Write-Host "=== 3. 强制绑定到控制器 ===" -ForegroundColor Yellow
& "$dir\forcebind.exe" 'PCI\VEN_8086&DEV_A0ED&SUBSYS_1301152D&REV_20' "$dir\imagxhci.inf"

Write-Host "=== 4. 重启设备节点 ===" -ForegroundColor Yellow
Disable-PnpDevice -InstanceId $id -Confirm:$false -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2
Enable-PnpDevice  -InstanceId $id -Confirm:$false -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2

$c = Get-PnpDevice -InstanceId $id -ErrorAction SilentlyContinue
Write-Host "控制器: $($c.Status)  $($c.FriendlyName)" -ForegroundColor Green
if ($c.FriendlyName -like '*Imag*') { Write-Host "✅ 已接管" -ForegroundColor Green }
else { Write-Host "⚠ 还没接管，可能需要重启" -ForegroundColor Red }
