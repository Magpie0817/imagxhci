/* 强制把指定 INF 绑定到设备上（等价 devcon update） */
#include <stdio.h>
#include <windows.h>
#include <setupapi.h>
#include <newdev.h>

int main(int argc, char **argv)
{
    if (argc < 3) {
        printf("用法: forcebind <硬件ID> <INF路径>\n");
        return 1;
    }
    BOOL reboot = FALSE;
    BOOL ok = UpdateDriverForPlugAndPlayDevicesA(NULL, argv[1], argv[2],
                                                 INSTALLFLAG_FORCE, &reboot);
    if (!ok) {
        DWORD e = GetLastError();
        printf("失败 err=%lu\n", e);
        if (e == ERROR_NO_SUCH_DEVINST) printf("  → 硬件 ID 没有对应设备\n");
        if (e == ERROR_NO_DRIVER_SELECTED) printf("  → INF 里没有匹配这个 ID 的条目\n");
        return 1;
    }
    printf("成功%s\n", reboot ? "（需要重启）" : "");
    return 0;
}
