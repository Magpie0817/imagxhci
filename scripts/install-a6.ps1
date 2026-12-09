# iMag xHCI 驱动安装脚本（换机适配版）
# 用法：管理员 PowerShell 中执行
#   .\install-a6.ps1                       # 自动找 xHCI 控制器
#   .\install-a6.ps1 -Controller <实例ID>   # 指定控制器
#
# 会做四件事：
#   1. 检查测试签名（没开就提示命令，需重启）
#   2. 把自签证书装进 LocalMachine\Root / TrustedPublisher
#   3. 用 pnputil /add-driver 注册驱动包（**不加 /install**，避免绑定所有控制器）
#   4. 用 forcebind 只把选中的那个控制器绑到本驱动

param(
    [string]$Controller = "",
    [switch]$Force
)

[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'Continue'
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$cerThumb = '9CDFB2AF039E896F7CA853FDF76454D2A594F63D'

function Info($m) { Write-Host "  $m" }
function Step($m) { Write-Host "`n=== $m ===" -ForegroundColor Yellow }
function Warn($m) { Write-Host "  ! $m" -ForegroundColor Red }

# ---------------- 1. 测试签名 ----------------
Step "1. 检查测试签名"
$ts = (bcdedit /enum '{current}' | Select-String 'testsigning').ToString()
if ($ts -match 'Yes') {
    Info "testsigning = Yes   OK"
} else {
    Warn "未开启测试签名，驱动无法加载。请以管理员执行："
    Write-Host "     bcdedit /set testsigning on" -ForegroundColor Cyan
    Write-Host "     然后重启电脑，再运行本脚本。" -ForegroundColor Cyan
    if (-not $Force) { exit 1 }
    bcdedit /set testsigning on
    Warn "已设置，需要重启后生效。"
}

# ---------------- 2. 证书 ----------------
Step "2. 安装证书"
$cerPath = Join-Path $dir 'imagxhci.cer'
if (Test-Path $cerPath) {
    Import-Certificate -FilePath $cerPath -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
    Import-Certificate -FilePath $cerPath -CertStoreLocation Cert:\LocalMachine\TrustedPublisher | Out-Null
    Info "已导入 imagxhci.cer"
} else {
    $c = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Thumbprint -eq $cerThumb }
    if ($c) {
        $tmp = Join-Path $env:TEMP 'imagxhci.cer'
        Export-Certificate -Cert $c -FilePath $tmp | Out-Null
        Import-Certificate -FilePath $tmp -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
        Import-Certificate -FilePath $tmp -CertStoreLocation Cert:\LocalMachine\TrustedPublisher | Out-Null
        Info "已从本机证书库导出并导入"
    } else {
        Warn "找不到证书（imagxhci.cer 或 CN=iMag USB Driver），驱动将无法加载"
    }
}

# ---------------- 3. 注册驱动包 ----------------
Step "3. 注册驱动包"
Copy-Item (Join-Path $dir 'imagxhci.sys') 'C:\Windows\System32\drivers\imagxhci.sys' -Force
Info "imagxhci.sys 已复制"
# 只用 /add-driver（不进驱动库自动绑定），/install 会把所有 xHCI 都绑上
$out = pnputil /add-driver (Join-Path $dir 'imagxhci.inf') 2>&1 | Out-String
if ($out -match '成功|Successfully|已成功') { Info "驱动包已加入驱动库" }
else { Warn "add-driver 输出：$out" }

# ---------------- 4. 选择控制器 ----------------
Step "4. 选择你要接管的 xHCI 控制器"
$ctrls = Get-PnpDevice -PresentOnly -Class USB | Where-Object { $_.InstanceId -like 'PCI\*' }
if (-not $ctrls) { $ctrls = Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like 'PCI\*CC_0C0330*' } }

if ($Controller -eq "") {
    Write-Host "  本机的 USB 控制器：" -ForegroundColor Cyan
    $i = 0
    foreach ($c in $ctrls) {
        $i++
        Write-Host ("   [{0}] {1}" -f $i, $c.InstanceId)
        Write-Host ("       {0}  状态={1}" -f $c.FriendlyName, $c.Status)
    }
    Write-Host ""
    Write-Host "  提示：iPhone 要插在哪个控制器上，就选哪个。" -ForegroundColor Yellow
    Write-Host "  用 -Controller '<上面的实例ID>' 指定；不确定时看「设备管理器 → USB 控制器」。" -ForegroundColor Yellow
    exit 0
}

$target = $ctrls | Where-Object { $_.InstanceId -eq $Controller }
if (-not $target) {
    Warn "找不到控制器：$Controller"
    exit 1
}
Info "目标：$($target.FriendlyName)"
Info "$Controller"

Step "5. 绑定驱动"
& (Join-Path $dir 'forcebind.exe') $Controller (Join-Path $dir 'imagxhci.inf')
Start-Sleep -Seconds 2
sc.exe start ImagXhci | Out-Null

$s = (sc.exe query ImagXhci | Select-String 'STATE').ToString()
Info $s
Write-Host "`n完成。用 xtest.exe find 确认设备所在的端口。" -ForegroundColor Green
Write-Host "恢复系统驱动：.\restore-usbxhci.ps1" -ForegroundColor DarkGray
