/*
 * xHCI 控制器驱动（KMDF）—— 只服务于 checkm8
 *
 * 作为**功能驱动**替换 usbxhci 绑定到 PCI 上的 xHCI 控制器，直接操作 MMIO。
 * 用完必须把设备节点交还（禁用本驱动 → 系统重新装上 usbxhci）。
 */
#include "xhci.h"

static ULONG g_UseBsr = 0;   /* 0=BSR=0(真发SET_ADDRESS) 1=BSR=1(保持地址0) */

#define IMAG_XHCI_DEVICE  L"\\Device\\ImagXhci"
#define IMAG_XHCI_SYMLINK L"\\DosDevices\\ImagXhci"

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
#define IMAG_XHCI_PROBE   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x90E, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_CAPS    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x90F, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_STOPEP  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x910, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_SETADDR CTL_CODE(FILE_DEVICE_UNKNOWN, 0x911, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_ASYNC   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x912, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_CMDLOOP CTL_CODE(FILE_DEVICE_UNKNOWN, 0x913, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_SUBMIT  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x914, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_ABORT   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x915, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_BULK    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x916, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_REBUILD CTL_CODE(FILE_DEVICE_UNKNOWN, 0x917, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_STATS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x91B, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IMAG_XHCI_SETFLAGS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x918, METHOD_BUFFERED, FILE_ANY_ACCESS)

extern BOOLEAN g_SkipResetEp;

/* 异步传输 + 取消：checkm8 的 leak / 已发送长度测量都靠它 */
typedef struct _XHCI_ASYNC_REQ {
    UCHAR  RequestType;
    UCHAR  Request;
    USHORT Value;
    USHORT Index;
    USHORT Length;      /* SETUP 里声明的 wLength */
    USHORT DataLen;     /* 数据阶段实际长度，0 = 与 Length 相同 */
    ULONG  SetupDelayUs; /* SETUP 与数据之间的间隙（模拟 Arduino 的软件开销） */
    ULONG  DelayUs;
    ULONG  OutCc;
    ULONG  OutSent;
    ULONG  OutNt;
    ULONG  OutRestart;
    ULONG  OutResid;        /* Transfer Event 原始 residual（诊断：sent = dlen - resid） */
    ULONG  OutData[4];      /* 数据阶段收到的前 16 字节，诊断用 */
    ULONG  SplitLen;        /* >0：数据阶段在 SplitLen 字节处分段，两段之间停 SplitDelayUs */
    ULONG  SplitDelayUs;
    ULONG  NoStatus;        /* 1=不写 Status TRB（raw OUT 流：发完数据就停/续下一条 SETUP） */
} XHCI_ASYNC_REQ;

typedef struct _XHCI_CTRL_REQ {
    UCHAR  RequestType;
    UCHAR  Request;
    USHORT Value;
    USHORT Index;
    USHORT Length;
    ULONG  TimeoutMs;
    ULONG  OutCc;
    ULONG  OutNt;
    ULONG  DataLen;    /* 数据阶段实际长度；0 = 与 Length 相同（A5 溢出用） */
    ULONG  OutResid;   /* Transfer Event 原始 residual */
} XHCI_CTRL_REQ;

typedef struct _XHCI_LEAK_REQ {
    UCHAR  RequestType;
    UCHAR  Request;
    USHORT Value;
    USHORT Index;
    USHORT Length;
    ULONG  DelayUs;
    ULONG  OutCc;
} XHCI_LEAK_REQ;

typedef struct _XHCI_INFO {
    ULONG MaxSlots;
    ULONG MaxPorts;
    ULONG SlotId;
    ULONG Port;
    ULONG Connected;
    ULONG CmdRingLo;      /* 我们分配的命令环物理地址 */
    ULONG EvtRingLo;
    ULONG DcbaLo;
    ULONG CrcrAtInit;     /* 写完 CRCR 后立刻回读的值 */
    ULONG CrcrNow;        /* 当前 CRCR */
    ULONG UsbStsNow;
    ULONG MaxScratch;
} XHCI_INFO;

typedef struct _DEV_CTX {
    XHCI_CTRL X;
    PVOID     Mmio;
    SIZE_T    MmioLen;
    BOOLEAN   Inited;
} DEV_CTX, *PDEV_CTX;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(DEV_CTX, GetDevCtx)

static NTSTATUS EvtPrepareHardware(WDFDEVICE dev, WDFCMRESLIST resRaw, WDFCMRESLIST resXlat)
{
    PDEV_CTX ctx = GetDevCtx(dev);
    ULONG count = WdfCmResourceListGetCount(resXlat);
    PHYSICAL_ADDRESS pa = {0};
    ULONG len = 0;
    BOOLEAN got = FALSE;

    UNREFERENCED_PARAMETER(resRaw);

    for (ULONG i = 0; i < count; i++) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR d = WdfCmResourceListGetDescriptor(resXlat, i);
        if (!d) continue;
        if (d->Type == CmResourceTypeMemory && !got) {
            pa  = d->u.Memory.Start;
            len = d->u.Memory.Length;
            got = TRUE;
        }
    }
    if (!got) return STATUS_DEVICE_CONFIGURATION_ERROR;

    ctx->Mmio = MmMapIoSpaceEx(pa, len, PAGE_READWRITE | PAGE_NOCACHE);
    if (!ctx->Mmio) return STATUS_INSUFFICIENT_RESOURCES;
    ctx->MmioLen = len;
    ctx->Inited  = FALSE;
    DbgPrint("ImagXhci build v7 diag\n");
    DbgPrint("ImagXhci: BAR0 %08llX len %X\n", pa.QuadPart, len);
    return STATUS_SUCCESS;
}

static void EvtReleaseHardware(WDFDEVICE dev, WDFCMRESLIST res)
{
    PDEV_CTX ctx = GetDevCtx(dev);
    UNREFERENCED_PARAMETER(res);
    if (ctx->Mmio) {
        MmUnmapIoSpace(ctx->Mmio, ctx->MmioLen);
        ctx->Mmio = NULL;
    }
}

/* 提交一个控制 IN 的 SETUP+DATA（不发状态阶段），供 leak 用 */
static void SubmitInNoStatus(PXHCI_CTRL c, UCHAR rt, UCHAR req, USHORT val,
                             USHORT idx, USHORT len, PVOID buf)
{
    TRB setup = {0}, data = {0};
    PUCHAR p = (PUCHAR)&setup.Param;

    p[0] = rt; p[1] = req;
    p[2] = (UCHAR)(val & 0xFF); p[3] = (UCHAR)(val >> 8);
    p[4] = (UCHAR)(idx & 0xFF); p[5] = (UCHAR)(idx >> 8);
    p[6] = (UCHAR)(len & 0xFF); p[7] = (UCHAR)(len >> 8);

    setup.Control = TRB_TYPE(TRB_TYPE_SETUP) | TRB_IDT | TRB_CH | (3u << 16);
    setup.Status  = 8;

    c->Ep0Ring[c->Ep0Idx].Param   = setup.Param;
    c->Ep0Ring[c->Ep0Idx].Status  = setup.Status;
    c->Ep0Ring[c->Ep0Idx].Control = setup.Control | c->Ep0Cycle;
    c->Ep0Idx = (c->Ep0Idx + 1) % RING_TRBS;

    data.Param   = MmGetPhysicalAddress(buf).QuadPart;
    data.Status  = len;
    data.Control = TRB_TYPE(TRB_TYPE_DATA) | TRB_DIR_IN | c->Ep0Cycle;
    c->Ep0Ring[c->Ep0Idx] = data;
    c->Ep0Idx = (c->Ep0Idx + 1) % RING_TRBS;

    KeMemoryBarrier();
    *(volatile ULONG *)((PUCHAR)c->Doorbell + c->SlotId * 4) = 1;
}

static void EvtIoControl(WDFQUEUE q, WDFREQUEST req, size_t outLen, size_t inLen, ULONG code)
{
    WDFDEVICE dev = WdfIoQueueGetDevice(q);
    PDEV_CTX ctx = GetDevCtx(dev);
    PVOID in = NULL, out = NULL;
    size_t got = 0;
    NTSTATUS st = STATUS_INVALID_DEVICE_REQUEST;

    UNREFERENCED_PARAMETER(outLen);
    UNREFERENCED_PARAMETER(inLen);

    switch (code) {

    case IMAG_XHCI_INIT:
        /* 若控制器已停机或报过主机系统错误，强制重新初始化 */
        if (ctx->Inited && ctx->X.Op) {
            ULONG sts = *(volatile ULONG *)((PUCHAR)ctx->X.Op + 0x04);
            if ((sts & 0x1) || (sts & 0x4)) ctx->Inited = FALSE;
        }
        if (ctx->Inited) { st = STATUS_SUCCESS; break; }
        ctx->X.Mmio = (PUCHAR)ctx->Mmio;
        st = XhciInit(&ctx->X, (PUCHAR)ctx->Mmio, (ULONG)ctx->MmioLen);
        if (NT_SUCCESS(st)) ctx->Inited = TRUE;
        break;

    case IMAG_XHCI_INFO:
        if (!ctx->Inited) { st = STATUS_DEVICE_NOT_READY; break; }
        if (!NT_SUCCESS(WdfRequestRetrieveOutputBuffer(req, sizeof(XHCI_INFO), &out, NULL))) {
            st = STATUS_BUFFER_TOO_SMALL; break;
        }
        {
            XHCI_INFO *info = (XHCI_INFO *)out;
            RtlZeroMemory(info, sizeof(*info));
            info->MaxSlots = ctx->X.MaxSlots;
            info->MaxPorts = ctx->X.MaxPorts;
            info->SlotId   = ctx->X.SlotId;
            info->CmdRingLo  = (ULONG)(ctx->X.CmdRingPhys & 0xFFFFFFFF);
            info->EvtRingLo  = (ULONG)(ctx->X.EvtRingPhys & 0xFFFFFFFF);
            info->DcbaLo     = (ULONG)(ctx->X.DcbaPhys & 0xFFFFFFFF);
            info->CrcrAtInit = ctx->X.CrcrAtInit;
            info->CrcrNow    = (ULONG)(*(volatile ULONGLONG *)((PUCHAR)ctx->X.Op + 0x18) & 0xFFFFFFFF);
            info->UsbStsNow  = *(volatile ULONG *)((PUCHAR)ctx->X.Op + 0x04);
            info->MaxScratch = ctx->X.MaxScratch;
            info->Port     = ctx->X.Port;
            for (ULONG p = 1; p <= ctx->X.MaxPorts; p++) {
                ULONG v = *(volatile ULONG *)((PUCHAR)ctx->X.Op + XHCI_PORTSC(p));
                if (v & PORTSC_CCS) info->Connected |= (1u << (p - 1));
            }
            WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, sizeof(*info));
            return;
        }

    case IMAG_XHCI_PORT: {
        /* 输入: [ULONG 端口][ULONG 最大阶段 1/2/3]；输出诊断: [stage][portsc][slot][ntstatus] */
        if (!ctx->Inited || !ctx->X.Op) { st = STATUS_DEVICE_NOT_READY; break; }
        if (!NT_SUCCESS(WdfRequestRetrieveInputBuffer(req, sizeof(ULONG) * 2, &in, &got))) {
            st = STATUS_BUFFER_TOO_SMALL; break;
        }
        ULONG diag[4] = {0, 0, 0, 0};
        ULONG port = ((ULONG *)in)[0];
        ULONG maxstage = ((ULONG *)in)[1];
        BOOLEAN force = (maxstage & 0x100) ? TRUE : FALSE;
        BOOLEAN noReset = (maxstage & 0x200) ? TRUE : FALSE;   /* 只寻址，不复位端口 */
        maxstage &= 0xFF;
        PXHCI_CTRL xc = &ctx->X;

        if (maxstage == 0) maxstage = 3;
        if (port < 1 || port > xc->MaxPorts) {          /* 关键：挡住越界偏移 */
            diag[0] = 99;
            diag[3] = STATUS_INVALID_PARAMETER;
            goto port_done;
        }

        /* 换端口前必须把上一个设备放回地址 0：
           插槽号就是 USB 地址，两个设备同时占同一个地址会互相抢答。 */
        if (xc->PortAddressed && xc->PortAddressed != port && xc->SlotId)
            XhciReleasePort(xc);

        /* 已经枚举过的端口不重复复位/寻址：这个控制器连续硬复位会把端口
           打进 Polling 死状态（实测四个口全废）。真实驱动也是枚举一次、
           之后只做传输。force 位 = 0x100 可强制重来一次。 */
        /* 快速路径只在端口仍"已使能且处于 U0"时成立：设备重启/USB 复位后
           端口会停在 Polling（CCS=1 PED=0 PLS=7），此时 PortAddressed/SlotId
           还是上一轮的旧值，但设备地址已经丢了，必须走下面的强制复位+重新寻址。 */
        {
            ULONG psc = *(volatile ULONG *)((PUCHAR)xc->Op + XHCI_PORTSC(port));
            if (!force && maxstage >= 3 && xc->PortAddressed == port && xc->SlotId &&
                (psc & PORTSC_PED) && ((psc & PORTSC_PLS_MASK) == 0)) {
                diag[0] = 3;
                goto do_ctrl;
            }
        }

        diag[0] = 1;
        if (noReset) {
            /* 设备自己已经重枚举过（CSC 置位、落在地址 0），
               再发一次总线复位会干扰设备侧刚建立的状态。Linux 也不做。 */
            xc->Port = port;
            st = STATUS_SUCCESS;
        } else {
            st = XhciPortReset(xc, port);
        }
        diag[1] = *(volatile ULONG *)((PUCHAR)xc->Op + XHCI_PORTSC(port));
        diag[3] = (ULONG)st;
        if (!NT_SUCCESS(st) || maxstage < 2) goto port_done;

        diag[0] = 2;
        st = XhciEnableSlot(xc);
        diag[2] = xc->LastCc;   /* 最近一次命令完成码（11=槽未启用 17=参数错 19=上下文状态错 4=事务错） */
        diag[3] = (ULONG)st;
        if (!NT_SUCCESS(st) || maxstage < 3) goto port_done;

        diag[0] = 3;
        /* 按 Ben Lunt 的建议（也是 OpenBSD 的实际做法）：Address Device 发两次。
           第一次 BSR=1 —— 只建立插槽、不分配地址，让插槽进入 Default；
           第二次 BSR=0 —— 真正发 SET_ADDRESS，把插槽推进到 Addressed。
           我们之前只发一次，可能因此让插槽停在 Default 上。 */
        if (!g_UseBsr) {
            XhciAddressDeviceEx(xc, 1);      /* 第一次：BSR=1 */
            st = XhciAddressDeviceEx(xc, 0); /* 第二次：BSR=0（真正寻址） */
        } else {
            st = XhciAddressDeviceEx(xc, 1); /* 诊断模式：只做 BSR=1 */
        }
        diag[1] = *(volatile ULONG *)((PUCHAR)xc->Op + XHCI_PORTSC(port));
        diag[2] = xc->LastCc;   /* 寻址命令的真实完成码 */
        diag[3] = (ULONG)st;
        if (NT_SUCCESS(st)) xc->PortAddressed = port;

    do_ctrl:

port_done:
        /* 失败时也要把诊断拷回去：Windows 在请求失败时不会回写输出缓冲区 */
        if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(req, sizeof(diag), &out, NULL))) {
            RtlCopyMemory(out, diag, sizeof(diag));
        }
        WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, sizeof(diag));
        return;
    }

    case IMAG_XHCI_BULK: {
        ULONG *h;
        if (!ctx->Inited) { st = STATUS_DEVICE_NOT_READY; break; }
        if (!NT_SUCCESS(WdfRequestRetrieveInputBuffer(req, 16, &in, &got))) {
            st = STATUS_BUFFER_TOO_SMALL; break;
        }
        h = (ULONG *)in;                       /* [0]=ep [1]=len(-1=配置, -2=IN) [2]=cc/len [3]=got(IN) */
        if (h[1] == 0xFFFFFFFFu) {             /* 配置批量端点：h[0]=端点地址(0x04/0x81), h[2]=maxpkt */
            st = XhciConfigBulk(&ctx->X, (UCHAR)h[0], h[2] ? h[2] : 512, &h[2]);
        } else if (h[1] == 0xFFFFFFFEu) {      /* 批量 IN：h[0]=端点地址, h[2]=请求长度, h[3]=超时ms(0=5000)；输出 [16B][数据] */
            ULONG cc = 0, n = 0;
            ULONG len = h[2];
            ULONG tmo = h[3];
            if (len > 0x10000) { st = STATUS_BUFFER_TOO_SMALL; break; }
            st = XhciBulkIn(&ctx->X, (UCHAR)h[0], ctx->X.BulkInBuf, len, &cc, &n, tmo);
            h[2] = cc;
            h[3] = n;
            if (NT_SUCCESS(st) && n) {
                if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(req, 16 + n, &out, NULL)))
                    RtlCopyMemory((PUCHAR)out + 16, ctx->X.BulkInBuf, n);
            }
            if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(req, 16, &out, NULL)))
                RtlCopyMemory(out, h, 16);
            WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, 16 + (NT_SUCCESS(st) ? n : 0));
            return;
        } else {
            if (h[1] > 0x10000 || got < 16 + h[1]) { st = STATUS_BUFFER_TOO_SMALL; break; }
            st = XhciBulkOut(&ctx->X, (UCHAR)h[0], (PUCHAR)in + 16, h[1], &h[2]);
        }
        if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(req, 16, &out, NULL)))
            RtlCopyMemory(out, h, 16);
        WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, 16);
        return;
        break;
    }

    case IMAG_XHCI_CTRL:
        if (!ctx->Inited) { st = STATUS_DEVICE_NOT_READY; break; }
        if (!NT_SUCCESS(WdfRequestRetrieveInputBuffer(req, sizeof(XHCI_CTRL_REQ), &in, &got))) {
            st = STATUS_BUFFER_TOO_SMALL; break;
        }
        {
            XHCI_CTRL_REQ *r = (XHCI_CTRL_REQ *)in;
            ULONG cc = 0, outLen = 0, resid = 0;

            /* METHOD_BUFFERED 下输入/输出是同一块系统缓冲区，而 r 就住在这块内存里。
               必须用独立的临时缓冲区做 DMA，否则设备回来的数据会被 r 自己覆盖。
               DFU 的块大小常见是 0x800，512 字节装不下 —— 用 4KB 静态缓冲
               （IOCTL 队列是串行的，不会并发）。 */
            static UCHAR tmp[4096];
            PVOID data = NULL;
            ULONG dlen = r->DataLen ? r->DataLen : r->Length;
            if (dlen != r->Length && !(r->RequestType & 0x80)) {
                /* 数据阶段超过 SETUP 声明的长度：设备侧会按 wLength 截断收，
                   多余字节在总线上照发 —— 这正是 A5 的溢出原语。 */
            }
            if (dlen > sizeof(tmp)) { st = STATUS_BUFFER_TOO_SMALL; break; }
            if (dlen) {
                if (r->RequestType & 0x80) {
                    RtlZeroMemory(tmp, dlen);
                    data = tmp;
                } else {
                    if (got < sizeof(*r) + dlen) { st = STATUS_BUFFER_TOO_SMALL; break; }
                    RtlCopyMemory(tmp, (PUCHAR)in + sizeof(*r), dlen);
                    data = tmp;
                }
            }

            /* 传输出错后 EP0 会进入 Halted，必须 Reset Endpoint + Set TR Dequeue
               才能继续。刚寻址完的第一次传输经常报事务错误（cc=4），
               真实驱动都靠重试跨过去；而 STALL(6) 是设备明确的答复，
               重试只会把真码覆盖掉，所以只重试 cc=4 和"完全没事件"。 */
            {
                int tries = 0;
                BOOLEAN noRetry = (r->TimeoutMs & 0x80000000u) ? TRUE : FALSE;
                ULONG toMs = r->TimeoutMs & 0x7FFFFFFFu;
                for (;;) {
                    st = XhciControl(&ctx->X, r->RequestType, r->Request, r->Value, r->Index,
                                     data, r->Length, dlen, toMs ? toMs : 100, &cc, &resid);
                    if (NT_SUCCESS(st) && (cc == 1 || cc == 13)) break;   /* Success / Short Packet */
                    /* STALL 是设备明确的答复，但 EP0 会停在 Halted，
                       必须立刻清 halt，否则下一条请求根本不会执行
                       （checkm8 的 SET_FEATURE(HALT) 之后就靠这个继续）。 */
                    /* STALL 是设备明确的答复。正常寻址（BSR=0）下 EP0 会停在
                       Halted，Reset Endpoint + Set TR Dequeue 能救回来。
                       裸模式（BSR=1）的插槽停在 Default，xHCI 规定这两条命令
                       只对 Addressed/Configured 生效 —— 发了只会得到
                       Context State Error，EP0 依旧是 Halted。
                       办法是重新发一次 Address Device(BSR=1)：它会重建
                       插槽上下文和 EP0 环指针，而且因为 BSR 仍为 1，
                       不会给设备分配地址，设备侧的堆状态完全不动。 */
                    if (cc == 6) {
                        if (!g_UseBsr) {
                            XhciRecoverEp0(&ctx->X);
                        } else {
                            /* 裸模式：Default 插槽不吃 Reset Endpoint，
                               只能拆掉重建（仍然 BSR=1，不发 SET_ADDRESS） */
                            XhciRebuildSlot(&ctx->X);
                        }
                        break;
                    }
                    BOOLEAN noEvent = ((cc & 0xFFFF0000u) == 0xFFFF0000u);
                    if (cc != 4 && !noEvent && cc != 0) break;            /* 设备给了明确答复 */
                    if (noRetry) {
                        /* TimeoutMs bit31：绝不重发（对齐 Linux usbfs 一次就是一发）。
                           checkm8 里 CLR_STATUS(193)/abort 的 EPROTO(cc=4) 与 leak 的
                           1ms 超时都必须只发生一次，重发会改变 bootrom 堆状态。 */
                        XhciRecoverEp0(&ctx->X);
                        break;
                    }
                    if (++tries > 3) break;
                    XhciRecoverEp0(&ctx->X);
                    KeStallExecutionProcessor(tries * 5 * 1000);         /* 5/10/15ms 退避 */
                }
            }

            if ((r->RequestType & 0x80) && r->Length) outLen = r->Length;
            r->OutCc = cc;
            r->OutNt = (ULONG)st;
            r->OutResid = resid;

            /* 输出布局: [XHCI_CTRL_REQ][数据...]。状态写在头部，
               数据从 sizeof(*r) 开始 —— 两者不能重叠。 */
            if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(req, sizeof(*r) + outLen, &out, NULL))) {
                RtlCopyMemory(out, r, sizeof(*r));
                if (outLen) RtlCopyMemory((PUCHAR)out + sizeof(*r), tmp, outLen);
            }
            WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, sizeof(*r) + outLen);
            return;
        }

    case IMAG_XHCI_ASYNC: {
        if (!ctx->Inited) { st = STATUS_DEVICE_NOT_READY; break; }
        if (!NT_SUCCESS(WdfRequestRetrieveInputBuffer(req, sizeof(XHCI_ASYNC_REQ), &in, &got))) {
            st = STATUS_BUFFER_TOO_SMALL; break;
        }
        {
            XHCI_ASYNC_REQ *r = (XHCI_ASYNC_REQ *)in;
            static UCHAR abuf[4096];
            PVOID data = NULL;
            ULONG cc = 0, sent = 0, resid = 0, rst = 0;

            {
                USHORT dl = r->DataLen ? r->DataLen : r->Length;
                if (dl > sizeof(abuf)) { st = STATUS_BUFFER_TOO_SMALL; break; }
                if (dl) {
                    RtlZeroMemory(abuf, sizeof(abuf));
                    if ((r->RequestType & 0x80) == 0) {
                        if (got < sizeof(*r) + dl) { st = STATUS_BUFFER_TOO_SMALL; break; }
                        RtlCopyMemory(abuf, (PUCHAR)in + sizeof(*r), dl);
                    }
                    data = abuf;
                }
                st = XhciAsyncCtrl(&ctx->X, r->RequestType, r->Request, r->Value, r->Index,
                                   data, r->Length, dl, r->SetupDelayUs, r->DelayUs,
                                   r->SplitLen, r->SplitDelayUs, r->NoStatus,
                                   &cc, &sent, &resid, &rst);
            }
            r->OutCc = cc;
            r->OutSent = sent;
            r->OutNt = (ULONG)st;
            r->OutRestart = rst;
            r->OutResid = resid;
            RtlZeroMemory(r->OutData, sizeof(r->OutData));
            if (data) RtlCopyMemory(r->OutData, abuf, sizeof(r->OutData));
            if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(req, sizeof(*r), &out, NULL)))
                RtlCopyMemory(out, r, sizeof(*r));
            WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, sizeof(*r));
            return;
        }
    }

    case IMAG_XHCI_ABORT: {
        if (!ctx->Inited) { st = STATUS_DEVICE_NOT_READY; break; }
        XhciStopEp0NoWait(&ctx->X);
        WdfRequestComplete(req, STATUS_SUCCESS);
        return;
    }

    case IMAG_XHCI_SUBMIT: {
        if (!ctx->Inited) { st = STATUS_DEVICE_NOT_READY; break; }
        if (!NT_SUCCESS(WdfRequestRetrieveInputBuffer(req, sizeof(XHCI_ASYNC_REQ), &in, &got))) {
            st = STATUS_BUFFER_TOO_SMALL; break;
        }
        {
            XHCI_ASYNC_REQ *r = (XHCI_ASYNC_REQ *)in;
            static UCHAR sbuf[4096];
            PVOID data = NULL;
            ULONG cc = 0;
            USHORT dlen = r->DataLen ? r->DataLen : r->Length;

            if (dlen > sizeof(sbuf) || got < sizeof(*r)) { st = STATUS_BUFFER_TOO_SMALL; break; }
            if (dlen) {
                RtlZeroMemory(sbuf, sizeof(sbuf));
                if ((r->RequestType & 0x80) == 0) {
                    if (got < sizeof(*r) + dlen) { st = STATUS_BUFFER_TOO_SMALL; break; }
                    RtlCopyMemory(sbuf, (PUCHAR)in + sizeof(*r), dlen);
                }
                data = sbuf;
            }
            XhciSubmitCtrl(&ctx->X, r->RequestType, r->Request, r->Value, r->Index,
                           data, r->Length, dlen, &cc);
            if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(req, sizeof(ULONG), &out, NULL)))
                *(ULONG *)out = cc;
            WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, sizeof(ULONG));
            return;
        }
    }

    case IMAG_XHCI_CMDLOOP: {
        if (!ctx->Inited) { st = STATUS_DEVICE_NOT_READY; break; }
        ULONG n = 300, ok = 0, ff = 0;
        if (NT_SUCCESS(WdfRequestRetrieveInputBuffer(req, sizeof(ULONG), &in, &got)))
            n = *(ULONG *)in;
        if (n == 0 || n > 5000) n = 300;
        XhciNoOpCommands(&ctx->X, n, &ok, &ff);
        {
            ULONG d[2] = { ok, ff };
            if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(req, sizeof(d), &out, NULL)))
                RtlCopyMemory(out, d, sizeof(d));
            WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, sizeof(d));
            return;
        }
    }

    case IMAG_XHCI_STOP:
        if (!ctx->Inited) { st = STATUS_DEVICE_NOT_READY; break; }
        {
            ULONG cc = 0;
            st = XhciStopEp0(&ctx->X, &cc);
            if (NT_SUCCESS(st)) st = XhciResetEp0(&ctx->X);
        }
        break;

    case IMAG_XHCI_LEAK:
        if (!ctx->Inited) { st = STATUS_DEVICE_NOT_READY; break; }
        if (!NT_SUCCESS(WdfRequestRetrieveInputBuffer(req, sizeof(XHCI_LEAK_REQ), &in, &got))) {
            st = STATUS_BUFFER_TOO_SMALL; break;
        }
        {
            XHCI_LEAK_REQ *r = (XHCI_LEAK_REQ *)in;
            USHORT len = r->Length ? r->Length : 0x40;
            /* 必须用控制传输专用的物理连续缓冲：栈/静态数组不保证物理连续，
               控制器按物理地址 DMA，跨页时会写到别处。 */
            if (!ctx->X.CtrlBuf) { st = STATUS_DEVICE_NOT_READY; break; }
            if (len > 2048) len = 2048;
            RtlZeroMemory(ctx->X.CtrlBuf, 4096);

            SubmitInNoStatus(&ctx->X, r->RequestType, r->Request, r->Value, r->Index, len, ctx->X.CtrlBuf);
            if (r->DelayUs) KeStallExecutionProcessor(r->DelayUs);

            ULONG cc = 0;
            st = XhciStopEp0(&ctx->X, &cc);
            if (NT_SUCCESS(st)) st = XhciResetEp0(&ctx->X);
            r->OutCc = cc;
            if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(req, sizeof(*r), &out, NULL)))
                RtlCopyMemory(out, r, sizeof(*r));
            WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, sizeof(*r));
            return;
        }
        break;

    case IMAG_XHCI_SETADDR: {
        if (!ctx->Inited) { st = STATUS_DEVICE_NOT_READY; break; }
        ULONG a = 0;
        if (NT_SUCCESS(WdfRequestRetrieveInputBuffer(req, sizeof(ULONG), &in, &got)))
            a = *(ULONG *)in;
        st = XhciForceAddr(&ctx->X, a);
        WdfRequestCompleteWithInformation(req, st, 0);
        return;
    }

    case IMAG_XHCI_STOPEP: {
        if (!ctx->Inited) { st = STATUS_DEVICE_NOT_READY; break; }
        ULONG d7[2] = {0, 0};
        XhciStopEp0(&ctx->X, &d7[0]);
        if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(req, sizeof(d7), &out, NULL)))
            RtlCopyMemory(out, d7, sizeof(d7));
        WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, sizeof(d7));
        return;
    }

    case IMAG_XHCI_CAPS: {
        if (!ctx->Inited) { st = STATUS_DEVICE_NOT_READY; break; }
        ULONG cap[40] = {0};
        if (!ctx->X.Mmio) ctx->X.Mmio = (PUCHAR)ctx->Mmio;
        XhciWalkCaps(&ctx->X, cap, 39);
        if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(req, sizeof(cap), &out, NULL)))
            RtlCopyMemory(out, cap, sizeof(cap));
        WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, sizeof(cap));
        return;
    }

    case IMAG_XHCI_PROBE: {
        if (!ctx->Inited) { st = STATUS_DEVICE_NOT_READY; break; }
        ULONG d6[2] = {0, 0};
        XhciProbe(&ctx->X, &d6[0], &d6[1]);
        if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(req, sizeof(d6), &out, NULL)))
            RtlCopyMemory(out, d6, sizeof(d6));
        WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, sizeof(d6));
        return;
    }

    case IMAG_XHCI_STATS: {
        /* 返回 {restart_ok, restart_fail, stopep_fail}。
           a5x 每泄漏一次就会 restart 一次，这里的数字能直接说明
           "EP0 到底有没有被复位干净"。 */
        extern ULONG g_RestartOk, g_RestartFail, g_StopEpFail;
        ULONG *o = NULL;
        if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(req, 3 * sizeof(ULONG), &out, &got)) &&
            got >= 3 * sizeof(ULONG)) {
            o = (ULONG *)out;
            o[0] = g_RestartOk;
            o[1] = g_RestartFail;
            o[2] = g_StopEpFail;
            WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, 3 * sizeof(ULONG));
            return;
        }
        st = STATUS_BUFFER_TOO_SMALL;
        break;
    }

    case IMAG_XHCI_SETFLAGS: {
        ULONG f = 0;
        if (NT_SUCCESS(WdfRequestRetrieveInputBuffer(req, sizeof(ULONG), &in, &got)) && got >= sizeof(ULONG)) {
            f = *(ULONG *)in;
            g_SkipResetEp = (f & 1) ? TRUE : FALSE;
            st = STATUS_SUCCESS;
            DbgPrint("ImagXhci: SkipResetEp=%u\n", g_SkipResetEp);
        } else {
            st = STATUS_BUFFER_TOO_SMALL;
        }
        break;
    }

    case IMAG_XHCI_REBUILD: {
        /* 拆掉插槽重建（Disable Slot + Enable Slot + Address Device）。
           只动主机侧上下文，**不发总线复位**，设备内存里的东西原样保留 ——
           async 那套把 EP0 搞僵之后，用它修主机而不破坏设备堆。 */
        if (!ctx->Inited) { st = STATUS_DEVICE_NOT_READY; break; }
        {
            ULONG d6[2] = {0, 0};
            d6[1] = (ULONG)XhciRebuildSlot(&ctx->X);
            d6[0] = ctx->X.SlotId;
            if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(req, sizeof(d6), &out, NULL)))
                RtlCopyMemory(out, d6, sizeof(d6));
            WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, sizeof(d6));
            return;
        }
    }

    case IMAG_XHCI_SETBSR: {
        if (NT_SUCCESS(WdfRequestRetrieveInputBuffer(req, sizeof(ULONG), &in, &got)))
            g_UseBsr = *(ULONG *)in ? 1 : 0;
        st = STATUS_SUCCESS;
        WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, 0);
        return;
    }

    case IMAG_XHCI_EVALCTX: {
        if (!ctx->Inited) { st = STATUS_DEVICE_NOT_READY; break; }
        ULONG d5[2] = {0, 0};
        ULONG mps = 64;
        if (NT_SUCCESS(WdfRequestRetrieveInputBuffer(req, sizeof(ULONG), &in, &got)))
            mps = *(ULONG *)in;
        if (mps != 8 && mps != 16 && mps != 32 && mps != 64 && mps != 512) mps = 64;
        st = XhciEvaluateContext(&ctx->X, mps, &d5[0]);
        d5[1] = (ULONG)st;
        if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(req, sizeof(d5), &out, NULL)))
            RtlCopyMemory(out, d5, sizeof(d5));
        WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, sizeof(d5));
        return;
    }

    case IMAG_XHCI_CFGEP: {
        if (!ctx->Inited) { st = STATUS_DEVICE_NOT_READY; break; }
        ULONG d4[2] = {0, 0};
        st = XhciConfigureEp(&ctx->X, &d4[0]);
        d4[1] = (ULONG)st;
        if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(req, sizeof(d4), &out, NULL)))
            RtlCopyMemory(out, d4, sizeof(d4));
        WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, sizeof(d4));
        return;
    }

    case IMAG_XHCI_CMDTEST: {
        if (!ctx->Inited) { st = STATUS_DEVICE_NOT_READY; break; }
        ULONG d3[2] = {0, 0};
        st = XhciCmdNoDoorbell(&ctx->X, &d3[0], &d3[1]);
        if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(req, sizeof(d3), &out, NULL)))
            RtlCopyMemory(out, d3, sizeof(d3));
        WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, sizeof(d3));
        return;
    }

    case IMAG_XHCI_NOOP: {
        if (!ctx->Inited || !ctx->X.Ep0Ring) { st = STATUS_DEVICE_NOT_READY; break; }
        ULONG d2[2] = {0, 0};
        st = XhciNoOp(&ctx->X, &d2[0], &d2[1]);
        if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(req, sizeof(d2), &out, NULL)))
            RtlCopyMemory(out, d2, sizeof(d2));
        WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, sizeof(d2));
        return;
    }

    case IMAG_XHCI_DUMP: {
        /* 输出: [cmd 64B][evt 64B][8 个状态值] */
        if (!ctx->Inited || !ctx->X.CmdRing) { st = STATUS_DEVICE_NOT_READY; break; }
        if (!NT_SUCCESS(WdfRequestRetrieveOutputBuffer(req, 416 + 160, &out, NULL))) {
            st = STATUS_BUFFER_TOO_SMALL; break;
        }
        RtlCopyMemory(out, ctx->X.CmdRing, 64);
        RtlCopyMemory((PUCHAR)out + 64, ctx->X.EvtRing, 64);
        if (ctx->X.Ep0Ring) RtlCopyMemory((PUCHAR)out + 160, ctx->X.Ep0Ring, 64);
        else RtlZeroMemory((PUCHAR)out + 160, 64);
        if (ctx->X.DevCtx) RtlCopyMemory((PUCHAR)out + 224, ctx->X.DevCtx, 64);
        else RtlZeroMemory((PUCHAR)out + 224, 64);
        if (ctx->X.InCtx) RtlCopyMemory((PUCHAR)out + 288, ctx->X.InCtx, 128);
        else RtlZeroMemory((PUCHAR)out + 288, 96);
        PULONG st8 = (PULONG)((PUCHAR)out + 416);   /* 放到末尾，避免覆盖拷贝区 */
        st8[0] = (ULONG)(*(volatile ULONGLONG *)((PUCHAR)ctx->X.Op + 0x18) & 0xFFFFFFFF);  /* CRCR */
        st8[1] = *(volatile ULONG *)((PUCHAR)ctx->X.Op + 0x04);                            /* USBSTS */
        st8[2] = *(volatile ULONG *)((PUCHAR)ctx->X.Op + 0x00);                            /* USBCMD */
        st8[3] = (ULONG)(*(volatile ULONGLONG *)((PUCHAR)ctx->X.Run + 0x38) & 0xFFFFFFFF); /* ERDP */
        st8[4] = *(volatile ULONG *)((PUCHAR)ctx->X.Run + 0x28);                           /* ERSTSZ */
        st8[5] = ctx->X.CmdIdx;
        st8[6] = ctx->X.EvtIdx;
        st8[7] = ctx->X.SlotId;
        st8[8] = ctx->X.Dcba ? (ULONG)(ctx->X.Dcba[0] & 0xFFFFFFFF) : 0;
        st8[9] = ctx->X.Dcba ? (ULONG)(ctx->X.Dcba[1] & 0xFFFFFFFF) : 0;
        st8[10] = ctx->X.ScratchArray ? (ULONG)(ctx->X.ScratchArray[0] & 0xFFFFFFFF) : 0;
        st8[11] = ctx->X.MaxScratch;
        st8[12] = (ULONG)(ctx->X.Ep0RingPhys & 0xFFFFFFFF);
        st8[13] = (ULONG)(ctx->X.ScratchArrayPhys & 0xFFFFFFFF);
        st8[14] = (ULONG)(ctx->X.DevCtxPhys & 0xFFFFFFFF);
        st8[15] = (ULONG)(ctx->X.CmdRingPhys & 0xFFFFFFFF);
        st8[16] = (ULONG)(ctx->X.InCtxPhys & 0xFFFFFFFF);
        /* 直接读回控制器侧的寄存器：验证我们写的值真的落进去了。
           如果 DCBAAP 读回 0，控制器就会去物理地址 0 读 DCBAA，
           于是 Address Device 把上下文写到地址 0 并照样返回 Success。 */
        if (ctx->X.Op) {
            volatile ULONG *opr = (volatile ULONG *)ctx->X.Op;
            st8[17] = opr[0x30 / 4];                      /* DCBAAP 低 32 位 */
            st8[18] = opr[0x38 / 4];                      /* CONFIG */
            st8[19] = opr[0x18 / 4];                      /* CRCR 低 32 位 */
            st8[20] = opr[0x1C / 4];                      /* CRCR 高 32 位 */
            st8[21] = ctx->X.PortScBefore;
            st8[22] = ctx->X.PortScAfter;
            st8[23] = ctx->X.PortCscAfterReset;
        }
        WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, 416 + 160);
        return;
    }

    case IMAG_XHCI_RDREG: {
        /* 输入: ULONG 偏移（相对 BAR0）; 输出: ULONG 值 */
        if (!NT_SUCCESS(WdfRequestRetrieveInputBuffer(req, sizeof(ULONG), &in, &got))) {
            st = STATUS_BUFFER_TOO_SMALL; break;
        }
        if (!NT_SUCCESS(WdfRequestRetrieveOutputBuffer(req, sizeof(ULONG), &out, NULL))) {
            st = STATUS_BUFFER_TOO_SMALL; break;
        }
        ULONG off = *(ULONG *)in;
        if (off + 4 > ctx->MmioLen) { st = STATUS_INVALID_PARAMETER; break; }
        *(ULONG *)out = *(volatile ULONG *)((PUCHAR)ctx->Mmio + off);
        WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, sizeof(ULONG));
        return;
    }

    case IMAG_XHCI_WRREG: {
        /* 输入: [ULONG 偏移][ULONG 值] */
        if (!NT_SUCCESS(WdfRequestRetrieveInputBuffer(req, sizeof(ULONG) * 2, &in, &got))) {
            st = STATUS_BUFFER_TOO_SMALL; break;
        }
        ULONG off = ((ULONG *)in)[0], v = ((ULONG *)in)[1];
        if (off + 4 > ctx->MmioLen) { st = STATUS_INVALID_PARAMETER; break; }
        *(volatile ULONG *)((PUCHAR)ctx->Mmio + off) = v;
        st = STATUS_SUCCESS;
        break;
    }

    default:
        break;
    }

    WdfRequestComplete(req, st);
}

static NTSTATUS EvtDeviceAdd(WDFDRIVER drv, PWDFDEVICE_INIT init)
{
    NTSTATUS status;
    WDFDEVICE device;
    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_IO_QUEUE_CONFIG qc;
    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    DECLARE_CONST_UNICODE_STRING(devName, IMAG_XHCI_DEVICE);
    DECLARE_CONST_UNICODE_STRING(linkName, IMAG_XHCI_SYMLINK);
    UNREFERENCED_PARAMETER(drv);

    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = EvtPrepareHardware;
    pnp.EvtDeviceReleaseHardware = EvtReleaseHardware;
    WdfDeviceInitSetPnpPowerEventCallbacks(init, &pnp);

    status = WdfDeviceInitAssignName(init, &devName);
    if (!NT_SUCCESS(status)) return status;

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, DEV_CTX);
    status = WdfDeviceCreate(&init, &attrs, &device);
    if (!NT_SUCCESS(status)) return status;

    status = WdfDeviceCreateSymbolicLink(device, &linkName);
    if (!NT_SUCCESS(status)) DbgPrint("ImagXhci: symlink failed 0x%08X\n", status);

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qc, WdfIoQueueDispatchSequential);
    qc.EvtIoDeviceControl = EvtIoControl;
    {
        WDFQUEUE q;
        status = WdfIoQueueCreate(device, &qc, WDF_NO_OBJECT_ATTRIBUTES, &q);
        if (!NT_SUCCESS(status)) return status;
    }
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING reg)
{
    WDF_DRIVER_CONFIG cfg;
    WDF_DRIVER_CONFIG_INIT(&cfg, EvtDeviceAdd);
    return WdfDriverCreate(drv, reg, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
