/*
 * imagxhci_setup.c - standalone install/uninstall/status tool for the
 * imagxhci kernel driver (Windows 10/11 x64).
 *
 * Usage:
 *   imagxhci-setup.exe status
 *   imagxhci-setup.exe install [--controller "PCI\\VEN_...\\..."] [--no-restart]
 *   imagxhci-setup.exe uninstall
 *   imagxhci-setup.exe restore          (alias of uninstall)
 *
 * New 2026-12-29 (imagxhci). Requires admin for install/uninstall.
 * Keep imagxhci.sys / imagxhci.inf / imagxhci.cat / imagxhci.cer next to the exe.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <windows.h>
#include <setupapi.h>
#include <newdev.h>
#include <cfgmgr32.h>
#include <devguid.h>

#define IMAG_SETUP_VERSION "1.0.0"

static char g_dir[MAX_PATH];

static void init_dir(void)
{
    DWORD n = GetModuleFileNameA(NULL, g_dir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) { g_dir[0] = 0; return; }
    char *s = strrchr(g_dir, '\\');
    if (s) s[1] = 0; else g_dir[0] = 0;
}

static void dir_file(char *out, size_t n, const char *name)
{
    snprintf(out, n, "%s%s", g_dir, name);
}

static int file_exists(const char *p)
{
    DWORD a = GetFileAttributesA(p);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static int is_admin(void)
{
    BOOL admin = FALSE;
    PSID sid = NULL;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID,
            DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &sid)) {
        CheckTokenMembership(NULL, sid, &admin);
        FreeSid(sid);
    }
    return admin ? 1 : 0;
}

/* run a command, stream output to stdout; return exit code (or -1) */
static int run_cmd(const char *cmd)
{
    char full[2048];
    snprintf(full, sizeof(full), "%s >nul 2>&1", cmd);
    int rc = system(cmd);
    (void)full;
    return rc;
}

static int run_capture(const char *cmd, char *out, size_t outn)
{
    if (outn) out[0] = 0;
    FILE *p = _popen(cmd, "r");
    if (!p) return -1;
    size_t used = 0;
    char buf[1024];
    while (fgets(buf, sizeof(buf), p)) {
        if (out && used + 1 < outn) {
            size_t l = strlen(buf);
            if (used + l >= outn) l = outn - used - 1;
            memcpy(out + used, buf, l);
            used += l;
            out[used] = 0;
        }
    }
    int rc = _pclose(p);
    return rc;
}

static int str_has_ci(const char *hay, const char *needle)
{
    size_t nl = strlen(needle);
    if (!nl) return 1;
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nl && p[i] && tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) i++;
        if (i == nl) return 1;
    }
    return 0;
}

/* ---------- system guards ---------- */

static int secure_boot_enabled(void)
{
    DWORD v = 0, sz = sizeof(v), type = 0;
    LONG r = RegGetValueA(HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
        "UEFISecureBootEnabled", RRF_RT_REG_DWORD, &type, &v, &sz);
    return (r == ERROR_SUCCESS && v != 0) ? 1 : 0;
}

/* returns 1 enabled, 0 disabled, -1 unknown */
static int testsigning_state(void)
{
    char out[4096];
    if (run_capture("bcdedit /enum {current}", out, sizeof(out)) < 0)
        return -1;
    char *line = strstr(out, "testsigning");
    if (!line) {
        /* localized output still uses the literal "testsigning" token */
        char *p = out;
        while ((p = strchr(p, '\n')) != NULL) {
            p++;
            if (str_has_ci(p, "testsigning")) { line = p; break; }
        }
    }
    if (!line) return -1;
    char *eol = strchr(line, '\n');
    if (eol) *eol = 0;
    if (str_has_ci(line, "yes") || strstr(line, "是")) return 1;
    if (str_has_ci(line, "no") || strstr(line, "否")) return 0;
    return -1;
}

/* ---------- device helpers ---------- */

static void wide_to_ansi(const wchar_t *w, char *out, size_t outn)
{
    if (outn) out[0] = 0;
    if (!w) return;
    WideCharToMultiByte(CP_ACP, 0, w, -1, out, (int)outn, NULL, NULL);
}

static int get_prop(HDEVINFO set, SP_DEVINFO_DATA *did, DWORD prop,
                    char *out, size_t outn)
{
    if (outn) out[0] = 0;
    DWORD type = 0, need = 0;
    char buf[2048];
    if (!SetupDiGetDeviceRegistryPropertyA(set, did, prop, &type,
            (PBYTE)buf, sizeof(buf), &need))
        return 0;
    if (type == REG_MULTI_SZ) {
        strncpy(out, buf, outn - 1);
        out[outn - 1] = 0;
    } else if (type == REG_SZ) {
        strncpy(out, buf, outn - 1);
        out[outn - 1] = 0;
    } else {
        return 0;
    }
    return 1;
}

static int instance_id(HDEVINFO set, SP_DEVINFO_DATA *did, char *out, size_t outn)
{
    if (outn) out[0] = 0;
    return SetupDiGetDeviceInstanceIdA(set, did, out, (DWORD)outn, NULL) ? 1 : 0;
}

/* Is this instance a PCI USB controller (not hub / i2c / serial)? */
static int is_pci_usb_controller(HDEVINFO set, SP_DEVINFO_DATA *did)
{
    char id[512], desc[512], svc[128];
    if (!instance_id(set, did, id, sizeof(id))) return 0;
    if (_strnicmp(id, "PCI\\", 4) != 0) return 0;
    get_prop(set, did, SPDRP_SERVICE, svc, sizeof(svc));
    get_prop(set, did, SPDRP_DEVICEDESC, desc, sizeof(desc));
    if (str_has_ci(desc, "I2C") || str_has_ci(desc, "Serial") || str_has_ci(desc, "Hub"))
        return 0;
    if (str_has_ci(svc, "usbxhci") || str_has_ci(svc, "imagxhci") || str_has_ci(desc, "xHCI") ||
        str_has_ci(desc, "USB 3") || str_has_ci(desc, "USB 主机控制器") || str_has_ci(desc, "USB Host Controller"))
        return 1;
    return 0;
}

struct ctrl_info {
    char instance[512];
    char desc[256];
    char service[128];
    char hwid[512];
    int  present;
};

static int enum_controllers(struct ctrl_info *arr, int max)
{
    int n = 0;
    HDEVINFO set = SetupDiGetClassDevsA(&GUID_DEVCLASS_USB, NULL, NULL, DIGCF_PRESENT);
    if (set == INVALID_HANDLE_VALUE) return 0;
    SP_DEVINFO_DATA did;
    did.cbSize = sizeof(did);
    for (DWORD i = 0; n < max && SetupDiEnumDeviceInfo(set, i, &did); i++) {
        if (!is_pci_usb_controller(set, &did)) continue;
        struct ctrl_info *c = &arr[n];
        memset(c, 0, sizeof(*c));
        instance_id(set, &did, c->instance, sizeof(c->instance));
        get_prop(set, &did, SPDRP_DEVICEDESC, c->desc, sizeof(c->desc));
        get_prop(set, &did, SPDRP_SERVICE, c->service, sizeof(c->service));
        get_prop(set, &did, SPDRP_HARDWAREID, c->hwid, sizeof(c->hwid));
        c->present = 1;
        n++;
    }
    SetupDiDestroyDeviceInfoList(set);
    return n;
}

/* Fill ctrl_info for any PCI device instance using the configuration manager
 * (works even if it wasn't returned by the class-filtered enumeration). */
static int fill_ctrl_by_instance(const char *instance, struct ctrl_info *c)
{
    DEVINST dev;
    memset(c, 0, sizeof(*c));
    if (CM_Locate_DevNodeA(&dev, (DEVINSTID_A)instance, CM_LOCATE_DEVNODE_NORMAL) != CR_SUCCESS)
        return 0;
    strncpy(c->instance, instance, sizeof(c->instance) - 1);
    ULONG sz = sizeof(c->desc);
    CM_Get_DevNode_Registry_PropertyA(dev, CM_DRP_DEVICEDESC, NULL, c->desc, &sz, 0);
    sz = sizeof(c->service);
    CM_Get_DevNode_Registry_PropertyA(dev, CM_DRP_SERVICE, NULL, c->service, &sz, 0);
    char hw[1024];
    sz = sizeof(hw);
    hw[0] = 0;
    if (CM_Get_DevNode_Registry_PropertyA(dev, CM_DRP_HARDWAREID, NULL, hw, &sz, 0) == CR_SUCCESS) {
        /* REG_MULTI_SZ: first string is the most specific id */
        strncpy(c->hwid, hw, sizeof(c->hwid) - 1);
    }
    c->present = 1;
    return 1;
}

/* walk parent chain from a device instance to its PCI ancestor */
static int find_pci_ancestor(const char *instance, char *out, size_t outn)
{
    DEVINST dev;
    if (CM_Locate_DevNodeA(&dev, (DEVINSTID_A)instance, CM_LOCATE_DEVNODE_NORMAL) != CR_SUCCESS)
        return 0;
    for (int i = 0; i < 12; i++) {
        DEVINST parent;
        if (CM_Get_Parent(&parent, dev, 0) != CR_SUCCESS) break;
        char id[MAX_DEVICE_ID_LEN];
        if (CM_Get_Device_IDA(parent, id, sizeof(id), 0) == CR_SUCCESS) {
            if (_strnicmp(id, "PCI\\", 4) == 0) {
                strncpy(out, id, outn - 1);
                out[outn - 1] = 0;
                return 1;
            }
        }
        dev = parent;
    }
    return 0;
}

/* find Apple USB device (DFU/Recovery/Restore/Normal) and return its PCI parent */
static int find_apple_pci_parent(char *out, size_t outn)
{
    HDEVINFO set = SetupDiGetClassDevsA(NULL, "USB", NULL, DIGCF_PRESENT | DIGCF_ALLCLASSES);
    if (set == INVALID_HANDLE_VALUE)
        set = SetupDiGetClassDevsA(NULL, NULL, NULL, DIGCF_PRESENT | DIGCF_ALLCLASSES);
    if (set == INVALID_HANDLE_VALUE) return 0;
    int found = 0;
    SP_DEVINFO_DATA did;
    did.cbSize = sizeof(did);
    for (DWORD i = 0; !found && SetupDiEnumDeviceInfo(set, i, &did); i++) {
        char id[512];
        if (!instance_id(set, &did, id, sizeof(id))) continue;
        if (_strnicmp(id, "USB\\VID_05AC", 12) != 0) continue;
        char pci[512];
        if (find_pci_ancestor(id, pci, sizeof(pci))) {
            strncpy(out, pci, outn - 1);
            out[outn - 1] = 0;
            found = 1;
        }
    }
    SetupDiDestroyDeviceInfoList(set);
    return found;
}

static int driver_ready(void)
{
    HANDLE h = CreateFileA("\\\\.\\ImagXhci", GENERIC_READ | GENERIC_WRITE, 0, NULL,
                           OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    CloseHandle(h);
    return 1;
}

static void print_controllers(void)
{
    struct ctrl_info arr[16];
    int n = enum_controllers(arr, 16);
    if (n == 0) { printf("  (no PCI USB controller found)\n"); return; }
    for (int i = 0; i < n; i++) {
        printf("  [%d] %s\n      %s\n      service: %s\n", i + 1,
               arr[i].instance, arr[i].desc, arr[i].service[0] ? arr[i].service : "(none)");
    }
}

/* ---------- commands ---------- */

static int cmd_status(void)
{
    printf("imagxhci-setup %s\n", IMAG_SETUP_VERSION);
    printf("  driver node \\.\\ImagXhci : %s\n", driver_ready() ? "READY" : "not available");
    int ts = testsigning_state();
    printf("  testsigning              : %s\n",
           ts == 1 ? "enabled" : ts == 0 ? "disabled" : "unknown");
    printf("  secure boot              : %s\n", secure_boot_enabled() ? "ON (must be OFF for imagxhci)" : "off");
    printf("  PCI USB controllers:\n");
    print_controllers();
    return 0;
}

static int import_cert(const char *cer)
{
    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "certutil -addstore -f Root \"%s\" >nul", cer);
    if (system(cmd) != 0) {
        printf("  [ERR] certutil Root failed\n");
        return -1;
    }
    snprintf(cmd, sizeof(cmd), "certutil -addstore -f TrustedPublisher \"%s\" >nul", cer);
    if (system(cmd) != 0) {
        printf("  [ERR] certutil TrustedPublisher failed\n");
        return -1;
    }
    return 0;
}

static int cmd_install(const char *forced_ctrl, int restart)
{
    char syspath[MAX_PATH], inf[MAX_PATH], cer[MAX_PATH], drv[MAX_PATH];
    dir_file(syspath, sizeof(syspath), "imagxhci.sys");
    dir_file(inf, sizeof(inf), "imagxhci.inf");
    dir_file(cer, sizeof(cer), "imagxhci.cer");
    snprintf(drv, sizeof(drv), "C:\\Windows\\System32\\drivers\\imagxhci.sys");

    if (!file_exists(syspath) || !file_exists(inf)) {
        printf("[ERR] imagxhci.sys / imagxhci.inf not found next to exe\n");
        return 1;
    }

    printf("=== 1. permissions ===\n");
    if (!is_admin()) {
        printf("[ERR] need Administrator: right-click -> Run as administrator\n");
        return 1;
    }
    printf("  ok\n");

    printf("=== 2. testsigning ===\n");
    if (secure_boot_enabled())
        printf("  [WARN] Secure Boot is ON. Disable it in BIOS/UEFI before using testsigning.\n");
    int ts = testsigning_state();
    if (ts != 1) {
        printf("  testsigning not enabled, trying: bcdedit /set testsigning on\n");
        if (system("bcdedit /set testsigning on >nul") == 0) {
            printf("  [ACTION] testsigning enabled. REBOOT Windows, then run this install again.\n");
            return 2;
        } else {
            printf("  [ERR] could not enable testsigning (disable Secure Boot first).\n");
            return 2;
        }
    }
    printf("  enabled\n");

    printf("=== 3. certificate ===\n");
    if (file_exists(cer)) {
        if (import_cert(cer) != 0) return 3;
        printf("  imported imagxhci.cer -> Root + TrustedPublisher\n");
    } else {
        printf("  [WARN] imagxhci.cer missing; assuming the test cert is already installed\n");
    }

    printf("=== 4. copy driver & register package ===\n");
    if (!CopyFileA(syspath, drv, FALSE)) {
        DWORD e = GetLastError();
        if (e == ERROR_SHARING_VIOLATION || e == ERROR_ACCESS_DENIED) {
            printf("  old driver in use, stopping service...\n");
            system("sc stop ImagXhci >nul 2>&1");
            Sleep(1500);
            if (!CopyFileA(syspath, drv, FALSE)) {
                printf("  [ERR] cannot overwrite %s (err=%lu). Reboot and retry.\n", drv, GetLastError());
                return 4;
            }
        } else {
            printf("  [ERR] CopyFile err=%lu\n", e);
            return 4;
        }
    }
    printf("  driver copied\n");
    {
        char cmd[2048];
        snprintf(cmd, sizeof(cmd), "pnputil /add-driver \"%s\" /install", inf);
        printf("  pnputil /add-driver ...\n");
        if (system(cmd) != 0) {
            printf("  [WARN] pnputil returned non-zero (package may already exist)\n");
        }
    }

    printf("=== 5. pick controller ===\n");
    struct ctrl_info arr[16];
    int n = enum_controllers(arr, 16);
    struct ctrl_info *t = NULL;
    struct ctrl_info tmp;
    if (forced_ctrl && forced_ctrl[0]) {
        for (int i = 0; i < n; i++)
            if (_stricmp(arr[i].instance, forced_ctrl) == 0) { t = &arr[i]; break; }
        if (!t) {
            if (fill_ctrl_by_instance(forced_ctrl, &tmp)) t = &tmp;
            else {
                printf("  [ERR] --controller instance not found: %s\n", forced_ctrl);
                print_controllers();
                return 5;
            }
        }
    }
    if (!t) {
        for (int i = 0; i < n; i++)
            if (str_has_ci(arr[i].service, "imagxhci")) { t = &arr[i]; printf("  already bound: %s\n", t->instance); break; }
    }
    if (!t) {
        char pci[512];
        if (find_apple_pci_parent(pci, sizeof(pci))) {
            for (int i = 0; i < n; i++)
                if (_stricmp(arr[i].instance, pci) == 0) { t = &arr[i]; break; }
            if (!t) {
                if (fill_ctrl_by_instance(pci, &tmp)) {
                    t = &tmp;
                    printf("  Apple device parent: %s\n", pci);
                }
            }
        }
    }
    if (!t && n == 1) {
        t = &arr[0];
        printf("  only one PCI USB controller: %s\n", t->instance);
    }
    if (!t) {
        printf("  [ERR] cannot decide which controller to take over.\n");
        printf("  Plug in the iPhone (DFU) and retry, or pass --controller <id>:\n");
        print_controllers();
        return 5;
    }
    if (!t->hwid[0]) {
        printf("  [ERR] no hardware id for %s\n", t->instance);
        return 5;
    }
    printf("  target: %s\n  hwid  : %s\n", t->instance, t->hwid);

    printf("=== 6. bind imagxhci ===\n");
    if (str_has_ci(t->service, "imagxhci")) {
        printf("  already using imagxhci\n");
    } else {
        BOOL reboot = FALSE;
        if (!UpdateDriverForPlugAndPlayDevicesA(NULL, t->hwid, inf, INSTALLFLAG_FORCE, &reboot)) {
            printf("  [ERR] UpdateDriverForPlugAndPlayDevices err=%lu\n", GetLastError());
            return 6;
        }
        printf("  bound%s\n", reboot ? " (reboot suggested)" : "");
    }

    system("sc start ImagXhci >nul 2>&1");
    if (restart) {
        char cmd[1024];
        snprintf(cmd, sizeof(cmd), "pnputil /restart-device \"%s\" >nul 2>&1", t->instance);
        system(cmd);
    }
    Sleep(2500);
    if (driver_ready()) {
        printf("  \\.\\ImagXhci is READY\n");
        printf("\nDone. Driver active. Run 'imagxhci-setup.exe uninstall' to give the controller back to usbxhci.\n");
        return 0;
    }
    printf("  driver installed, but \\.\\ImagXhci not ready yet -> reboot Windows once.\n");
    return 7;
}

static int cmd_uninstall(void)
{
    if (!is_admin()) {
        printf("[ERR] need Administrator\n");
        return 1;
    }
    printf("=== 1. stop service ===\n");
    system("sc stop ImagXhci >nul 2>&1");
    Sleep(800);

    printf("=== 2. delete driver package(s) ===\n");
    char out[65536];
    if (run_capture("pnputil /enum-drivers", out, sizeof(out)) >= 0) {
        /* blocks separated by blank lines; find blocks mentioning imagxhci + oemNN.inf */
        char *p = out;
        while (p && *p) {
            char *end = strstr(p, "\r\n\r\n");
            if (!end) end = strstr(p, "\n\n");
            size_t len = end ? (size_t)(end - p) : strlen(p);
            char block[4096];
            if (len >= sizeof(block)) len = sizeof(block) - 1;
            memcpy(block, p, len);
            block[len] = 0;
            if (str_has_ci(block, "imagxhci")) {
                /* find "oem<digits>.inf" inside the block */
                char *oem = block;
                int deleted = 0;
                while ((oem = strstr(oem, "oem")) != NULL) {
                    char *q = oem + 3;
                    int digits = 0;
                    while (isdigit((unsigned char)*q)) { q++; digits++; }
                    if (digits > 0 && _strnicmp(q, ".inf", 4) == 0) {
                        char inf[32];
                        size_t l = (size_t)(q - oem) + 4;
                        if (l >= sizeof(inf)) l = sizeof(inf) - 1;
                        memcpy(inf, oem, l);
                        inf[l] = 0;
                        printf("  deleting %s\n", inf);
                        char cmd[256];
                        snprintf(cmd, sizeof(cmd), "pnputil /delete-driver %s /uninstall /force >nul 2>&1", inf);
                        system(cmd);
                        deleted = 1;
                        break;
                    }
                    oem++;
                }
                (void)deleted;
            }
            if (!end) break;
            p = end;
            while (*p == '\r' || *p == '\n') p++;
        }
    }

    printf("=== 3. rescan ===\n");
    system("pnputil /scan-devices >nul 2>&1");
    Sleep(5000);

    struct ctrl_info arr[16];
    int n = enum_controllers(arr, 16);
    int bad = 0;
    for (int i = 0; i < n; i++) {
        printf("  %s\n    service: %s\n", arr[i].instance, arr[i].service[0] ? arr[i].service : "(none)");
        if (str_has_ci(arr[i].service, "imagxhci")) bad++;
    }
    if (bad == 0) {
        printf("\nDone. Controllers are back on the inbox USB driver (usbxhci).\n");
        return 0;
    }
    printf("\n[WARN] some controller is still on imagxhci; reboot Windows and run status.\n");
    return 2;
}

static void usage(void)
{
    printf("imagxhci-setup %s - install/uninstall the imagxhci xHCI driver\n\n", IMAG_SETUP_VERSION);
    printf("Usage:\n");
    printf("  imagxhci-setup status\n");
    printf("  imagxhci-setup install [--controller \"PCI\\...\"] [--no-restart]\n");
    printf("  imagxhci-setup uninstall\n");
    printf("\nKeep imagxhci.sys / imagxhci.inf / imagxhci.cer next to this exe.\n");
}

int main(int argc, char **argv)
{
    SetConsoleOutputCP(65001);
    init_dir();
    if (argc < 2) { usage(); return 1; }
    const char *cmd = argv[1];
    if (!strcmp(cmd, "status")) return cmd_status();
    if (!strcmp(cmd, "uninstall") || !strcmp(cmd, "restore")) return cmd_uninstall();
    if (!strcmp(cmd, "install") || !strcmp(cmd, "update")) {
        const char *ctrl = NULL;
        int restart = 1;
        for (int i = 2; i < argc; i++) {
            if (!strcmp(argv[i], "--controller") && i + 1 < argc) ctrl = argv[++i];
            else if (!strcmp(argv[i], "--no-restart")) restart = 0;
        }
        return cmd_install(ctrl, restart);
    }
    if (!strcmp(cmd, "-h") || !strcmp(cmd, "--help")) { usage(); return 0; }
    if (!strcmp(cmd, "--version")) { printf("%s\n", IMAG_SETUP_VERSION); return 0; }
    printf("unknown command: %s\n", cmd);
    usage();
    return 1;
}
