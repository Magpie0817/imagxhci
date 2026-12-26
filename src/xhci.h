/*
 * xHCI 最小实现 —— 只为 checkm8 服务
 *
 * 目标：不经过 Windows 的 usbxhci，自己给 DFU 设备发 SETUP 包，
 *       并用 Stop Endpoint 命令中止传输（等价 Linux 的 DISCARDURB）。
 *
 * 参考：xHCI spec 1.1，章节 4（初始化）、6.4（TRB）、4.6（命令）
 */
#pragma once
#include <ntddk.h>
#include <wdf.h>

/* ---------------- 能力寄存器（MMIO 偏移）---------------- */
#define XHCI_CAPLENGTH      0x00    /* 1 字节 */
#define XHCI_HCIVERSION     0x02    /* 2 字节 */
#define XHCI_HCSPARAMS1     0x04    /* MaxSlots/MaxIntrs/MaxPorts */
#define XHCI_HCSPARAMS2     0x08
#define XHCI_HCCPARAMS1     0x10
#define XHCI_DBOFF          0x14    /* Doorbell 偏移 */
#define XHCI_RTSOFF         0x18    /* 运行时寄存器偏移 */

/* ---------------- 操作寄存器（相对 CAPLENGTH）---------------- */
#define XHCI_USBCMD         0x00
#define XHCI_USBSTS         0x04
#define XHCI_PAGESIZE       0x08
#define XHCI_DNCTRL         0x14
#define XHCI_CRCR           0x18    /* 64 位: bit0=RCS bit1=CS bit2=CA bit3=CRR */
#define XHCI_DCBAAP         0x30    /* 64 位 */
#define XHCI_CONFIG         0x38

/* USBCMD */
#define USBCMD_RS           (1u << 0)     /* Run/Stop */
#define USBCMD_HCRST        (1u << 1)     /* Host Controller Reset */
#define USBCMD_INTE         (1u << 2)     /* Interrupter Enable */

/* USBSTS */
#define USBSTS_HCH          (1u << 0)     /* Halted */
#define USBSTS_CNR          (1u << 11)    /* Controller Not Ready */

/* ---------------- 端口寄存器（相对操作寄存器 + 0x400）---------------- */
#define XHCI_PORTSC(n)      (0x400 + ((n) - 1) * 0x10)
#define PORTSC_CCS          (1u << 0)     /* Current Connect Status */
#define PORTSC_PED          (1u << 1)     /* Port Enabled/Disabled */
#define PORTSC_PR           (1u << 4)     /* Port Reset */
#define PORTSC_PLS_SHIFT    5
#define PORTSC_PLS_MASK     (0xFu << PORTSC_PLS_SHIFT)
#define PORTSC_PP           (1u << 9)     /* Port Power */
#define PORTSC_LWS          (1u << 16)    /* 写 PLS 时必须同时置 1 */     /* Port Power */
#define PORTSC_CSC          (1u << 17)    /* Connect Status Change */
#define PORTSC_PRC          (1u << 21)    /* Port Reset Change */
#define PORTSC_WPR          (1u << 31)    /* Warm Port Reset（USB3）*/

/* ---------------- 插槽 / 端点上下文字段 ---------------- */
#define CTX_EP_TYPE_CTRL    4
#define CTX_EP_TYPE_BULK    2

/* ---------------- TRB ---------------- */
typedef struct _TRB {
    ULONGLONG Param;
    ULONG     Status;
    ULONG     Control;
} TRB, *PTRB;

#define TRB_CYCLE           (1u << 0)
#define TRB_ENT             (1u << 1)
#define TRB_ISP             (1u << 2)
#define TRB_NS              (1u << 3)
#define TRB_LINK_TC         (1u << 1)   /* Link TRB: Toggle Cycle */
#define TRB_CH              (1u << 4)
#define TRB_IOC             (1u << 5)
#define TRB_IDT             (1u << 6)
#define TRB_TYPE(t)         ((ULONG)(t) << 10)
#define TRB_DIR_IN          (1u << 16)   /* 数据传输方向：1=IN */

#define TRB_TYPE_NORMAL         1
#define TRB_TYPE_SETUP          2
#define TRB_TYPE_DATA           3
#define TRB_TYPE_STATUS         4
#define TRB_TYPE_LINK           6
#define TRB_TYPE_NOOP         8
#define TRB_TYPE_ENABLE_SLOT    9
#define TRB_TYPE_DISABLE_SLOT   10
#define TRB_TYPE_EVALUATE_CTX 13
#define TRB_TYPE_CONFIGURE_EP 12
#define TRB_TYPE_ADDRESS_DEV    11
#define TRB_TYPE_STOP_EP        15
#define TRB_TYPE_SET_TR_DEQ     16
#define TRB_TYPE_RESET_EP       14    /* 规范值：14。17 是 Reset Device（会复位整个插槽） */
#define TRB_TYPE_TRANSFER_EVENT 32
#define TRB_TYPE_CMD_COMPLETION 33
#define TRB_TYPE_PORT_STATUS    34

/* 命令完成码 */
#define CC_SUCCESS          1
#define CC_STALL            6
#define CC_SHORT_PACKET     13
#define CC_STOPPED          26
#define CC_STOPPED_LEN_INVALID 27

/* 事件环段 */
typedef struct _ERST_ENTRY {
    ULONGLONG RingSegBase;
    ULONG     RingSegSize;
    ULONG     Rsvd;
} ERST_ENTRY, *PERST_ENTRY;

/* 设备上下文（设备模式，31 个端点各 4 个 DWORD）×32 字节 */
typedef struct _SLOT_CTX {
    ULONG dword[8];          /* [0]=route+speed+ctxentries, [1]=port+hub, [2]=TT, [3]=state */
} XSLOT_CTX;

typedef struct _EP_CTX {
    ULONG dword[8];          /* [0]=state+type+maxpkt, [1]=CErr+type+burst, [2..3]=TR deq */
} XEP_CTX;

/* 输入控制上下文：1 个控制 + 32 个端点上下文，每个 32 字节 */
typedef struct _INPUT_CTX {
    ULONG     drop[8];       /* 控制上下文（32 字节） */
    XSLOT_CTX  slot;
    XEP_CTX    ep[31];
} XINPUT_CTX;

/* 设备上下文基址数组项 */
typedef struct _DEVICE_CTX {
    XSLOT_CTX slot;
    XEP_CTX   ep[31];
} XDEVICE_CTX, *PXDEVICE_CTX;

#define XHCI_MAX_SLOTS  64
#define RING_TRBS       256
#define EVT_TRBS        1024   /* 事件环单独放大：它回绕最频繁 */

/* 控制器对象 */
typedef struct _XHCI_CTRL {
    PUCHAR      Mmio;            /* BAR0 */
    ULONG       CapLen;
    PULONG      Op;              /* Mmio + CapLen */
    PULONG      Run;             /* Mmio + RTSOFF */
    PULONG      Doorbell;        /* Mmio + DBOFF */
    ULONG       MaxSlots;
    ULONG       MaxPorts;

    PTRB        CmdRing;         /* 命令环 */
    ULONG       CmdIdx;
    UCHAR       CmdCycle;
    ULONGLONG   CmdRingPhys;

    PTRB        EvtRing;         /* 事件环 */
    ULONG       EvtIdx;
    UCHAR       EvtCycle;
    ULONGLONG   EvtRingPhys;

    PERST_ENTRY Erst;
    ULONGLONG   ErstPhys;

    PULONGLONG  Dcba;             /* 设备上下文基址数组（每项 8 字节） */
    ULONGLONG   DcbaPhys;
    PXDEVICE_CTX DevCtx;          /* 本插槽的设备上下文 */
    ULONGLONG   DevCtxPhys;

    PTRB        Ep0Ring;         /* EP0 传输环 */
    ULONG       Ep0Idx;
    UCHAR       Ep0Cycle;
    ULONGLONG   Ep0RingPhys;

    /* 批量端点（Recovery 阶段的 ramdisk / devicetree / kernelcache 上传） */
    PTRB        BulkRing;
    ULONGLONG   BulkRingPhys;
    ULONG       BulkIdx;
    UCHAR       BulkCycle;
    UCHAR       BulkDci;
    PVOID       BulkBuf;          /* 物理连续的暂存缓冲 */
    ULONGLONG   BulkBufPhys;
    ULONG       BulkBufSize;
    /* 批量 IN 端点（Recovery 模式 usbmux / Pongo shell 读数据） */
    PTRB        BulkInRing;
    ULONGLONG   BulkInRingPhys;
    ULONG       BulkInIdx;
    UCHAR       BulkInCycle;
    UCHAR       BulkInDci;
    PVOID       BulkInBuf;
    ULONGLONG   BulkInBufPhys;
    ULONG       BulkInBufSize;

    ULONG       SlotId;
    ULONG       Port;
    ULONG       CrcrAtInit;      /* 写 CRCR 后立即回读，用于诊断 */
    ULONG       LastCc;          /* 最近一次命令完成码 */
    TRB         EvtFifo[32];    /* 未被消费的事件先排队，绝不丢弃 */
    ULONG       EvtFifoHead;
    ULONG       EvtFifoTail;
    ULONG       LastEvtSlot;     /* 最近一个传输事件的槽位号（诊断用） */
    ULONG       LastEvtType;     /* 最近一次收到的事件类型 */
    ULONGLONG   LastCmdTrbPhys;  /* 最近一次提交的命令 TRB 物理地址（校验完成事件用） */
    ULONGLONG   InCtxPhys;
    PVOID       InCtx;           /* 输入上下文（诊断用，不释放） */
    PULONGLONG  ScratchArray;    /* 暂存缓冲区指针数组（DCBAA[0] 指向它） */
    ULONGLONG   ScratchArrayPhys;
    ULONG       MaxScratch;      /* HCSPARAMS2 里的 MaxScratchpadBufs */
    PVOID       CtrlBuf;         /* 控制传输专用 DMA 缓冲（非缓存、物理连续） */
    ULONGLONG   CtrlBufPhys;
    ULONG       PortScBefore;    /* 复位前 PORTSC 快照 */
    ULONG       PortScAfter;     /* 复位后 PORTSC 快照 */
    ULONG       PortCscAfterReset; /* 复位后 CSC 是否重新置位：1=设备真的断开重连过 */
    ULONG       PortAddressed;   /* 已经完成寻址的端口号；0=未寻址 */
} XHCI_CTRL, *PXHCI_CTRL;

/* 换端口前释放旧设备：禁插槽 + 复位旧端口（让设备回到地址 0） */
NTSTATUS XhciReleasePort(PXHCI_CTRL c);

/* 同步控制传输（dataLen 可 > wLength：xHCI 不检查 Data Stage 总长是否等于 wLength） */
NTSTATUS XhciControl(PXHCI_CTRL c, UCHAR rt, UCHAR req, USHORT val, USHORT idx,
                     PVOID buf, USHORT len, ULONG dataLen, ULONG timeoutMs,
                     PULONG pcc, PULONG presid);

/* 异步控制传输 + 取消（checkm8 的 leak / 长度测量） */
NTSTATUS XhciSubmitCtrl(PXHCI_CTRL c, UCHAR rt, UCHAR req, USHORT val, USHORT idx,
                        PVOID buf, USHORT len, USHORT dataLen, PULONG pcc);

NTSTATUS XhciAsyncCtrl(PXHCI_CTRL c, UCHAR rt, UCHAR req, USHORT val, USHORT idx,
                       PVOID buf, USHORT len, USHORT dataLen, ULONG setupDelayUs, ULONG delayUs,
                       ULONG splitLen, ULONG splitDelayUs, ULONG noStatus,
                       PULONG pcc, PULONG psent, PULONG presid, PULONG prestart);
NTSTATUS XhciConfigBulk(PXHCI_CTRL c, UCHAR epAddr, ULONG maxpkt, PULONG pcc);
NTSTATUS XhciBulkOut(PXHCI_CTRL c, UCHAR epAddr, const void *data, ULONG len, PULONG pcc);
NTSTATUS XhciBulkIn(PXHCI_CTRL c, UCHAR epAddr, PVOID buf, ULONG len, PULONG pcc, PULONG pgot, ULONG timeoutMs);
