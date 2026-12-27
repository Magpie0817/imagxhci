/*
 * xHCI 核心：初始化、命令/事件环、EP0 控制传输、Stop Endpoint
 */
#include "xhci.h"

NTSTATUS XhciResetEp0(PXHCI_CTRL c);
NTSTATUS XhciRecoverEp0(PXHCI_CTRL c);
static ULONG XhciRestartEp0Ex(PXHCI_CTRL c, BOOLEAN doStop, BOOLEAN doReset);

/* 1 = 传输结束后不 Reset EP（保留主机侧数据 toggle）。
   Arduino 的 send_out 从不重置端点，A5 的参考实现也从不重置；
   而 Reset EP 会把主机 toggle 打回 DATA0，设备若还停在 DATA1 就会丢包。 */
BOOLEAN g_SkipResetEp = FALSE;

/* 诊断计数器：EP0 复位到底成不成功。
   a5x 的 620 次泄漏，每条都会 Stop + Set TR Deq；
   如果 restartFail 一直在涨，说明环根本没复位，后面所有传输都会超时。 */
ULONG g_RestartOk   = 0;
ULONG g_RestartFail = 0;
ULONG g_StopEpFail  = 0;

/* 中断器 0 的寄存器（相对 RTSOFF + 0x20） */
#define IR0_IMAN     0x00
#define IR0_ERSTSZ   0x08
#define IR0_ERSTBA   0x10
#define IR0_ERDP     0x18

static ULONG Rd(PUCHAR base, ULONG off) { return *(volatile ULONG *)(base + off); }
static void  Wr(PUCHAR base, ULONG off, ULONG v) { *(volatile ULONG *)(base + off) = v; }
/* 64 位 MMIO 寄存器必须拆成两次 32 位访问：先低后高（xHCI 规范要求） */
static ULONGLONG Rd64(PUCHAR base, ULONG off)
{
    return *(volatile ULONGLONG *)(base + off);
}
/* 64 位 MMIO 寄存器用单条 64 位存储访问。
   注：Linux 注释里"拆两次 32 位"是针对 32 位内核的；
   64 位内核的 lo_hi_writeq 编译出来就是一条 64 位存储。
   实测拆成两次写会让 CRCR / ERDP 这类寄存器不认。 */
static void Wr64(PUCHAR base, ULONG off, ULONGLONG v)
{
    *(volatile ULONGLONG *)(base + off) = v;
    KeMemoryBarrier();
}

static PVOID AllocPhys(SIZE_T size, PHYSICAL_ADDRESS *pa)
{
    PHYSICAL_ADDRESS lo, hi, bnd;
    lo.QuadPart  = 0;                    /* 最低地址：不限 */
    hi.QuadPart  = 0xFFFFFFFFull;        /* 最高地址：4GB 内，最保险 */
    bnd.QuadPart = 0;
    /* 必须用非缓存内存：缓存内存里的 TRB 不保证在敲门铃前落到物理内存，
       控制器 DMA 读到的是 0，命令环就永远不执行。事件环同理。 */
    PVOID p = MmAllocateContiguousMemorySpecifyCache(size, lo, hi, bnd, MmNonCached);
    if (p) {
        RtlZeroMemory(p, size);
        *pa = MmGetPhysicalAddress(p);
    }
    return p;
}

/* 等 USBSTS 的某位清零 */
static NTSTATUS WaitClr(PUCHAR op, ULONG off, ULONG mask, ULONG timeoutMs)
{
    LARGE_INTEGER iv;
    iv.QuadPart = -10000LL * 10;          /* 10ms */
    for (ULONG i = 0; i < timeoutMs / 10; i++) {
        if ((Rd(op, off) & mask) == 0) return STATUS_SUCCESS;
        KeDelayExecutionThread(KernelMode, FALSE, &iv);
    }
    return STATUS_IO_TIMEOUT;
}

static NTSTATUS WaitSet(PUCHAR op, ULONG off, ULONG mask, ULONG timeoutMs)
{
    LARGE_INTEGER iv;
    iv.QuadPart = -10000LL * 10;
    for (ULONG i = 0; i < timeoutMs / 10; i++) {
        if ((Rd(op, off) & mask) == mask) return STATUS_SUCCESS;
        KeDelayExecutionThread(KernelMode, FALSE, &iv);
    }
    return STATUS_IO_TIMEOUT;
}

/* ---------------- 命令环 ---------------- */

static NTSTATUS CmdSendNoDb(PXHCI_CTRL c, PTRB trb);

static NTSTATUS CmdSend(PXHCI_CTRL c, PTRB trb)
{
    if (!c || !c->CmdRing || !c->Doorbell) return STATUS_DEVICE_NOT_READY;
    PTRB slot = &c->CmdRing[c->CmdIdx];
    *slot = *trb;
    slot->Control &= ~0x3u;
    slot->Control |= c->CmdCycle;
    /* 必须记录本次命令 TRB 的物理地址：EvtWaitCmd 靠它校验完成事件，
       否则会读到上一条命令的完成事件，误判"命令成功"。 */
    c->LastCmdTrbPhys = c->CmdRingPhys + (ULONGLONG)c->CmdIdx * sizeof(TRB);

    c->CmdIdx = (c->CmdIdx + 1) % RING_TRBS;
    if (c->CmdIdx == RING_TRBS - 1) {
        /* 环尾放 Link TRB 指回头部。TC=1 让控制器跟随链接后翻转自己的 CCS，
           和我们这边的 CmdCycle 翻转保持同步；cycle 必须用当前生产周期，
           不能硬编码 1。 */
        PTRB link = &c->CmdRing[c->CmdIdx];
        link->Param = c->CmdRingPhys;
        link->Status = 0;
        link->Control = TRB_TYPE(TRB_TYPE_LINK) | TRB_LINK_TC | c->CmdCycle;
        c->CmdIdx = 0;
        c->CmdCycle ^= 1;
    }
    KeMemoryBarrier();
    *(volatile ULONG *)((PUCHAR)c->Doorbell + 0) = 0;
    (void)*(volatile ULONG *)((PUCHAR)c->Doorbell + 0);   /* 读回刷新 PCI posted write */   /* 命令环门铃 = 0 */
    return STATUS_SUCCESS;
}

/* 只把 TRB 写进命令环，不敲门铃 —— 用于判断控制器是否会自动轮询 */
static NTSTATUS CmdSendNoDb(PXHCI_CTRL c, PTRB trb)
{
    if (!c || !c->CmdRing) return STATUS_DEVICE_NOT_READY;
    c->CmdRing[c->CmdIdx] = *trb;
    c->LastCmdTrbPhys = c->CmdRingPhys + (ULONGLONG)c->CmdIdx * sizeof(TRB);
    c->CmdRing[c->CmdIdx].Control &= ~0x3u;
    c->CmdRing[c->CmdIdx].Control |= c->CmdCycle;
    KeMemoryBarrier();
    c->CmdIdx = (c->CmdIdx + 1) % RING_TRBS;
    return STATUS_SUCCESS;
}

/* 诊断：发 Enable Slot 但不敲门铃，看是否照样完成 */
NTSTATUS XhciCmdNoDoorbell(PXHCI_CTRL c, PULONG pcc, PULONG pslot)
{
    TRB cmd = {0}, evt;
    NTSTATUS st;

    if (!c || !c->CmdRing) return STATUS_DEVICE_NOT_READY;
    cmd.Control = TRB_TYPE(TRB_TYPE_ENABLE_SLOT);
    CmdSendNoDb(c, &cmd);
    st = EvtWaitCmd(c, &evt, 400);
    if (!NT_SUCCESS(st)) { if (pcc) *pcc = 0xFFFF0000u | c->LastEvtType; return st; }
    if (pcc) *pcc = (evt.Status >> 24) & 0xFF;
    if (pslot) *pslot = (evt.Control >> 24) & 0xFF;
    return STATUS_SUCCESS;
}

/* 从事件环取一个事件；-1 表示暂无 */
static BOOLEAN EvtPoll(PXHCI_CTRL c, PTRB out)
{
    if (!c || !c->EvtRing || !c->Run) return FALSE;
    PTRB e = &c->EvtRing[c->EvtIdx];
    if ((e->Control & 0x1) != c->EvtCycle) return FALSE;

    *out = *e;
    /* 绝对不要把 TRB 清零！清了以后 cycle 位变 0，等事件环回绕、我们的
       周期位也翻成 0，这些空槽就会被当成"有效事件"（类型 0 的垃圾），
       真正的事件反而永远读不到 —— 表现为回绕后命令全部超时。
       cycle 位本身就是唯一的新旧标记，保持原样即可。 */
    c->EvtIdx++;
    if (c->EvtIdx == EVT_TRBS) {        /* 回绕时必须翻转周期位 */
        c->EvtIdx = 0;
        c->EvtCycle ^= 1;
    }
    /* 更新 ERDP（带 EHB 位）。
       注意：中断器 0 的寄存器组从 Run + 0x20 开始，
       ERDP 在 Run + 0x20 + 0x18 = Run + 0x38。写错偏移会让控制器
       以为我们一直没处理事件，发完最初几条就彻底停止投递。 */
    ULONGLONG erdp = c->EvtRingPhys + (ULONGLONG)c->EvtIdx * sizeof(TRB);
    /* EHB 是 RW1C：写 1 才清除"处理程序忙"标志（Circle / Linux 都这么写） */
    Wr64((PUCHAR)c->Run + 0x20, IR0_ERDP, erdp | (1ull << 3));
    KeMemoryBarrier();
    return TRUE;
}

/* 事件 FIFO：任何被 EvtPoll 取出的原始事件都先进这里，再由各个等待者
   按类型取走。以前的做法是"不匹配就丢弃"，导致传输事件的完成码在恢复流程
   里被吃掉 —— 明明设备回了 STALL，我们却只知道"超时"。 */
static void EvtFifoPush(PXHCI_CTRL c, const TRB *e)
{
    ULONG next = (c->EvtFifoHead + 1) % 32;
    /* 端口状态变化事件没人消费，积多了会把命令完成事件挤掉，
       导致命令环失步（表现为 Enable Slot 超时、整个控制器"卡死"）。 */
    if (((e->Control >> 10) & 0x3F) == 34) return;
    if (next == c->EvtFifoTail) return;          /* 满了就丢最老的之外的不处理 */
    c->EvtFifo[c->EvtFifoHead] = *e;
    c->EvtFifoHead = next;
}

static BOOLEAN EvtFifoPop(PXHCI_CTRL c, PTRB out, ULONG wantType)
{
    ULONG i = c->EvtFifoTail;
    while (i != c->EvtFifoHead) {
        ULONG type = (c->EvtFifo[i].Control >> 10) & 0x3F;
        if (type == wantType) {
            *out = c->EvtFifo[i];
            /* 把后续元素前移，保持顺序 */
            ULONG j = i;
            while (j != c->EvtFifoHead) {
                ULONG k = (j + 1) % 32;
                if (k == c->EvtFifoHead) break;
                c->EvtFifo[j] = c->EvtFifo[k];
                j = k;
            }
            c->EvtFifoHead = (c->EvtFifoHead + 31) % 32;
            return TRUE;
        }
        i = (i + 1) % 32;
    }
    return FALSE;
}

/* 丢掉 FIFO 里某一类残留事件。
   短包（cc=13）会让控制器在数据阶段提前结束 TD 并跳过状态阶段，
   于是这条 TD 的 Status TRB 永远不被消费；下一次传输如果先读到它的
   完成事件，就会得到"cc=1、0 字节"的假成功。每次传输前必须先清干净。 */
void XhciDrainCmdEvt(PXHCI_CTRL c);

static void EvtFifoFlushType(PXHCI_CTRL c, ULONG type)
{
    TRB tmp;
    while (EvtFifoPop(c, &tmp, type)) { /* 丢弃 */ }
}

/* 只接受"传输事件"（类型 32），跳过端口变化等其它事件 */
static NTSTATUS EvtWaitTransfer(PXHCI_CTRL c, PTRB out, ULONG timeoutMs)
{
    for (ULONG i = 0; i < timeoutMs * 20; i++) {
        TRB evt;
        while (EvtPoll(c, &evt)) EvtFifoPush(c, &evt);
        if (EvtFifoPop(c, out, TRB_TYPE_TRANSFER_EVENT)) {
            c->LastEvtType = TRB_TYPE_TRANSFER_EVENT;
            c->LastEvtSlot = (out->Control >> 24) & 0xFF;
            return STATUS_SUCCESS;
        }
        KeStallExecutionProcessor(50);
    }
    return STATUS_IO_TIMEOUT;
}

/* 只认"属于指定 TRB"的传输事件（evt.Param == TRB 物理地址）。
   以前 BulkOut/BulkIn 用 EvtWaitTransfer 抓任意一条传输事件：一次 Bulk OUT
   如果拆了多个 TRB（>32KB 的 mux 帧），第一条的完成事件返回后其余 TRB 的
   完成事件还留在环里/FIFO；紧接着的 Bulk IN 会把那条残留的 Bulk OUT
   事件当成自己的（resid=0、cc=success），算出 got=16384，而 BulkInBuf
   刚被清零 → 上层收到一整块 16KB 全零数据。 */
static NTSTATUS EvtWaitTransferMatch(PXHCI_CTRL c, ULONGLONG trbPhys, PTRB out, ULONG timeoutMs)
{
    for (ULONG i = 0; i < timeoutMs * 20; i++) {
        TRB evt;
        while (EvtPoll(c, &evt)) EvtFifoPush(c, &evt);
        while (EvtFifoPop(c, &evt, TRB_TYPE_TRANSFER_EVENT)) {
            if (evt.Param == trbPhys) {
                c->LastEvtType = TRB_TYPE_TRANSFER_EVENT;
                c->LastEvtSlot = (evt.Control >> 24) & 0xFF;
                *out = evt;
                return STATUS_SUCCESS;
            }
            /* 不是本条 TD 的事件：丢弃，继续等 */
        }
        KeStallExecutionProcessor(50);
    }
    return STATUS_IO_TIMEOUT;
}

/* 只接受"命令完成事件"，跳过端口状态变化等其它事件 */
static NTSTATUS EvtWaitCmd(PXHCI_CTRL c, PTRB out, ULONG timeoutMs)
{
    /* 必须用 50µs 忙等而不是 KeDelayExecutionThread：
       后者的实际精度是 15.6ms（系统时钟节拍），checkm8 一轮要取消 659 次，
       每次多等 15ms 就会把整个流程拖到十几秒，节奏也跟 Linux 对不上。 */
    for (ULONG i = 0; i < timeoutMs * 200; i++) {
        TRB evt;
        while (EvtPoll(c, &evt)) EvtFifoPush(c, &evt);
        while (EvtFifoPop(c, &evt, TRB_TYPE_CMD_COMPLETION)) {
            /* 完成事件的 Parameter 是命令 TRB 的物理地址，必须校验 */
            if (c->LastCmdTrbPhys && evt.Param != c->LastCmdTrbPhys) continue;
            *out = evt;
            return STATUS_SUCCESS;
        }
        KeStallExecutionProcessor(5);
    }
    return STATUS_IO_TIMEOUT;
}

static NTSTATUS EvtWait(PXHCI_CTRL c, PTRB out, ULONG timeoutMs)
{
    for (ULONG i = 0; i < timeoutMs * 20; i++) {
        if (EvtPoll(c, out)) return STATUS_SUCCESS;
        KeStallExecutionProcessor(50);
    }
    return STATUS_IO_TIMEOUT;
}

/* ---------------- 初始化 ---------------- */

NTSTATUS XhciInit(PXHCI_CTRL c, PUCHAR mmio, ULONG mmioLen)
{
    PHYSICAL_ADDRESS pa;
    NTSTATUS st;

    c->Mmio = mmio;
    c->CapLen = Rd(mmio, XHCI_CAPLENGTH) & 0xFF;
    ULONG hcs1 = Rd(mmio, XHCI_HCSPARAMS1);
    c->MaxSlots = hcs1 & 0xFF;
    c->MaxPorts = (hcs1 >> 24) & 0xFF;
    ULONG dboff = Rd(mmio, XHCI_DBOFF) & ~0x3u;
    ULONG rtsoff = Rd(mmio, XHCI_RTSOFF) & ~0x1Fu;

    c->Op       = (PULONG)(mmio + c->CapLen);
    c->Run      = (PULONG)(mmio + rtsoff);
    c->Doorbell = (PULONG)(mmio + dboff);
    PUCHAR op   = mmio + c->CapLen;

    if (c->MaxSlots == 0 || c->MaxPorts == 0 || c->MaxSlots > XHCI_MAX_SLOTS)
        return STATUS_DEVICE_CONFIGURATION_ERROR;

    /* 1) 先停控制器，等 HCH=1。
       xHCI 规范 5.4.2 要求：置 HCRST 前控制器必须已停止（RS=0 且 HCH=1）。
       Linux 的 xhci_reset() 甚至会直接拒绝"host controller not halted"的情况。
       我们接管时 usbxhci 刚走，RS 通常是 1 —— 在运行状态下强发 HCRST，
       控制器会停在半复位状态：命令环/端口都正常，但端点调度器不工作。
       这正是"命令能跑、传输全哑"的样子。 */
    {
        ULONG cmd = Rd(op, XHCI_USBCMD);
        if (cmd & USBCMD_RS) {
            Wr(op, XHCI_USBCMD, cmd & ~USBCMD_RS);
            DbgPrint("ImagXhci: halting controller (RS was 1)\n");
        }
        st = WaitSet(op, XHCI_USBSTS, USBSTS_HCH, 1000);
        if (!NT_SUCCESS(st)) {
            DbgPrint("ImagXhci: WARN halt timeout, USBSTS=%08lX\n", Rd(op, XHCI_USBSTS));
            /* 不返回失败：至少尝试继续，但记录在案 */
        }
    }

    /* 2) 控制器复位 */
    Wr(op, XHCI_USBCMD, USBCMD_HCRST);
    /* Intel 控制器在置 HCRST 后必须延迟 1ms 才能访问其它 HC 寄存器。
       Linux：if (quirks & XHCI_INTEL_HOST) udelay(1000); */
    KeStallExecutionProcessor(1000);
    st = WaitClr(op, XHCI_USBCMD, USBCMD_HCRST, 500);
    if (!NT_SUCCESS(st)) return st;
    st = WaitClr(op, XHCI_USBSTS, USBSTS_CNR, 500);
    if (!NT_SUCCESS(st)) return st;

    /* 3) 命令环（先分配，CRCR 留到 DCBAAP/CONFIG 之后再写） */
    c->CmdRing = (PTRB)AllocPhys(sizeof(TRB) * RING_TRBS, &pa);
    if (!c->CmdRing) return STATUS_INSUFFICIENT_RESOURCES;
    c->CmdRingPhys = pa.QuadPart;
    RtlZeroMemory(c->CmdRing, sizeof(TRB) * RING_TRBS);   /* 残留 TRB 可能带 cycle=1 被执行 */
    c->CmdIdx = 0;
    c->CmdCycle = 1;

    /* 4) 事件环 + ERST */
    c->EvtRing = (PTRB)AllocPhys(sizeof(TRB) * EVT_TRBS, &pa);
    if (!c->EvtRing) return STATUS_INSUFFICIENT_RESOURCES;
    c->EvtRingPhys = pa.QuadPart;
    RtlZeroMemory(c->EvtRing, sizeof(TRB) * EVT_TRBS);
    c->EvtFifoHead = 0;
    c->EvtFifoTail = 0;   /* 否则可能立刻读到假事件 */
    c->EvtIdx = 0;
    c->EvtCycle = 1;

    c->Erst = (PERST_ENTRY)AllocPhys(sizeof(ERST_ENTRY), &pa);
    if (!c->Erst) return STATUS_INSUFFICIENT_RESOURCES;
    c->ErstPhys = pa.QuadPart;
    c->Erst[0].RingSegBase = c->EvtRingPhys;
    c->Erst[0].RingSegSize = EVT_TRBS;
    c->Erst[0].Rsvd = 0;

    PUCHAR ir0 = (PUCHAR)c->Run + 0x20;
    Wr(ir0, IR0_ERSTSZ, 1);
    Wr64(ir0, IR0_ERSTBA, c->ErstPhys);
    Wr64(ir0, IR0_ERDP, c->EvtRingPhys);   /* EHB=0：处理器空闲 */

    /* 5) 设备上下文基址数组（DCBAA 里放的是"指针数组"，不是上下文本体） */
    c->Dcba = (PULONGLONG)AllocPhys(sizeof(ULONGLONG) * (XHCI_MAX_SLOTS + 1), &pa);
    if (!c->Dcba) return STATUS_INSUFFICIENT_RESOURCES;
    c->DcbaPhys = pa.QuadPart;
    RtlZeroMemory(c->Dcba, sizeof(ULONGLONG) * (XHCI_MAX_SLOTS + 1));

    /* EP0 传输环：在暂存数组之前分配，避免两者拿到同一页 */
    if (!c->Ep0Ring) {
        c->Ep0Ring = (PTRB)AllocPhys(sizeof(TRB) * RING_TRBS, &pa);
        if (!c->Ep0Ring) return STATUS_INSUFFICIENT_RESOURCES;
        c->Ep0RingPhys = pa.QuadPart;
    }
    RtlZeroMemory(c->Ep0Ring, sizeof(TRB) * RING_TRBS);
    c->Ep0Idx = 0;
    c->Ep0Cycle = 1;

    /* 控制传输专用 DMA 缓冲：必须是物理连续 + 非缓存。
       用栈变量当 DMA 缓冲区会导致控制器写进去的数据被 CPU 缓存遮住（读回全 0），
       而且栈内存不保证物理连续。 */
    if (!c->CtrlBuf) {
        c->CtrlBuf = AllocPhys(4096, &pa);
        if (!c->CtrlBuf) return STATUS_INSUFFICIENT_RESOURCES;
        c->CtrlBufPhys = pa.QuadPart;
    }
    RtlZeroMemory(c->CtrlBuf, 4096);

    /* 暂存缓冲区（Scratchpad）：HCSPARAMS2 里 MaxScratchpadBufs > 0 时必须分配。
       数组本身要 64 字节对齐，每块暂存页 4KB 对齐，指针挂在 DCBAA[0] 上。
       缺了它控制器会出现"命令能执行、端点传输全哑"的怪异行为。 */
    {
        ULONG hcs2 = Rd(mmio, 0x08);
        /* Max Scratchpad Buffers 是 10 位、跨两段拆开，且命名是反直觉的：
           bits 25:21 = HI（高 5 位），bits 31:27 = LO（低 5 位）。
           见 Linux xhci-caps.h 的 HCS_MAX_SP_HI / HCS_MAX_SP_LO。
           本机 0x14200054 → HI=1, LO=2 → (1<<5)|2 = 34 块。
           只取 bits31:27（Circle 头文件的简化写法）会算成 2 块，远远不够，
           数组后半全是 0，控制器会往地址 0 做 DMA。 */
        ULONG maxsp = (((hcs2 >> 21) & 0x1Fu) << 5) | ((hcs2 >> 27) & 0x1Fu);
        c->MaxScratch = maxsp;
        if (maxsp) {
            ULONG arrsize = 4096;                        /* 整页：避免和别的小分配共用同一页 */
            c->ScratchArray = (PULONGLONG)AllocPhys(arrsize, &pa);
            if (!c->ScratchArray) return STATUS_INSUFFICIENT_RESOURCES;
            c->ScratchArrayPhys = pa.QuadPart;
            RtlZeroMemory(c->ScratchArray, arrsize);
            /* 整块连续分配（和 Circle 一致）：一次拿 maxsp 页，再按页切给数组。
               逐页单独分配虽然规范允许（数组里存的是各自指针），但整块更稳妥，
               也能排除"控制器要求连续"这一类未证实的假设。 */
            {
                ULONG total = maxsp * 4096;
                PHYSICAL_ADDRESS base;
                PVOID block = AllocPhys(total, &base);
                if (!block) return STATUS_INSUFFICIENT_RESOURCES;
                RtlZeroMemory(block, total);
                for (ULONG i = 0; i < maxsp; i++)
                    c->ScratchArray[i] = base.QuadPart + (ULONGLONG)i * 4096;
                DbgPrint("ImagXhci: scratch block=%08lX pages=%lu\n",
                         (ULONG)base.QuadPart, maxsp);
            }
            c->Dcba[0] = c->ScratchArrayPhys;            /* DCBAA[0] 保留给暂存数组 */
            DbgPrint("ImagXhci: scratchpads=%lu array=%08lX\n",
                     maxsp, (ULONG)c->ScratchArrayPhys);
        } else {
            DbgPrint("ImagXhci: no scratchpads required\n");
        }
        KeMemoryBarrier();
    }
    Wr64(op, XHCI_DCBAAP, c->DcbaPhys);

    /* 6) 配置 → 命令环 → 启动（按规范顺序：CRCR 在 DCBAAP/CONFIG 之后写） */
    Wr(op, XHCI_CONFIG, c->MaxSlots);
    KeMemoryBarrier();
    Wr64(op, XHCI_CRCR, c->CmdRingPhys | 1);      /* RCS=1 */
    c->CrcrAtInit = (ULONG)(Rd64(op, XHCI_CRCR) & 0xFFFFFFFF);
    DbgPrint("ImagXhci: cmdring=%08lX crcr_readback=%08lX\n",
             (ULONG)c->CmdRingPhys, c->CrcrAtInit);
    KeMemoryBarrier();
    Wr(op, XHCI_USBCMD, USBCMD_RS | USBCMD_INTE);
    st = WaitClr(op, XHCI_USBSTS, USBSTS_HCH, 500);
    if (!NT_SUCCESS(st)) return st;

    return STATUS_SUCCESS;
}

/* ---------------- 端口 / 插槽 ---------------- */

NTSTATUS XhciPortReset(PXHCI_CTRL c, ULONG port)
{
    XhciDrainCmdEvt(c);   /* 清掉 Stop NoWait 之类遗留的完成事件 */
    PUCHAR op = (PUCHAR)c->Op;
    ULONG off = XHCI_PORTSC(port);
    ULONG v;
    ULONG i;

    /* 等设备出现（复位后可能要几百毫秒） */
    for (i = 0; i < 500; i++) {
        if (Rd(op, off) & PORTSC_CCS) break;
        KeStallExecutionProcessor(1000);
    }
    v = Rd(op, off);
    if (!(v & PORTSC_CCS)) return STATUS_NO_SUCH_DEVICE;

    /* 上电（若支持电源控制且当前未上电） */
    if (!(v & PORTSC_PP)) {
        Wr(op, off, (v & (PORTSC_PLS_MASK | PORTSC_LWS)) | PORTSC_PP);
        KeStallExecutionProcessor(50 * 1000);
    }

    /* 每次都做真正的 USB 复位：如果跳过（端口已 PED），设备会停在上一轮的
       地址上，后续 SET_ADDRESS 就会失败（实测表现为 cc=4 事务错误）。
       复位会把设备地址打回 0，这是每轮测试的干净起点。 */
    v = Rd(op, off);

    /* 按 Linux 的 xhci_port_state_to_neutral()：只能写 PLS / PP / LWS 这三个
       可写状态位，其余（尤其是 PED）必须清零。
       PED 是 RW1CS —— 写 1 等于"禁用端口"。把读到的 PED=1 原样写回去，
       实际执行的是"禁用 + 复位"的混合操作，很多控制器因此不会产生真正的
       USB 复位，设备仍停在旧地址上（表现为地址 0/1 发什么都无响应）。 */
    /* 关键诊断：先清 CSC，再复位。
       如果复位是"真的"，设备会断开重连，CSC 会重新置 1；
       如果复位只改了控制器的状态位、设备根本没动，CSC 会保持 0。
       这是区分"控制器复位"和"设备复位"的唯一软件手段。 */
    c->PortScBefore = Rd(op, off);
    Wr(op, off, (v & PORTSC_PP) | PORTSC_CSC);     /* 写 1 清 CSC（必须带 PP，否则断电） */
    KeStallExecutionProcessor(2000);
    c->PortCscAfterReset = 0;

    /* 复位时绝对不能同时写 PLS：此时 PLS 往往还是 7（Polling），
       "把链路置成 Polling" 与 "发起复位" 是两个冲突的动作，同一次写入
       会让复位失效 —— 设备不会真正被复位，地址仍停在上一次枚举的值上。
       只保留 PP，并单独清掉旧的变化位。 */
    Wr(op, off, PORTSC_PP | PORTSC_PRC);           /* 清旧 PRC 时必须带上 PP，否则等于给端口断电 */
    KeStallExecutionProcessor(2000);
    Wr(op, off, (v & PORTSC_PP) | PORTSC_PR);      /* 只带 PP + PR */

    for (i = 0; i < 500; i++) {                     /* 最多 500ms */
        v = Rd(op, off);
        if (v & PORTSC_PRC) break;
        KeStallExecutionProcessor(1000);
    }

    /* USB3 端口普通复位无效时，改用热复位 */
    if (!(v & PORTSC_PED)) {
        v = Rd(op, off);
        Wr(op, off, (v & (PORTSC_PLS_MASK | PORTSC_PP | PORTSC_LWS)) | PORTSC_WPR);
        for (i = 0; i < 200; i++) {
            v = Rd(op, off);
            if (v & PORTSC_PRC) break;
            KeStallExecutionProcessor(1000);
        }
    }

    c->Port = port;
    c->PortAddressed = 0;   /* 复位后设备回到地址 0，需重新寻址 */
    c->PortScAfter = Rd(op, off);
    c->PortCscAfterReset = (c->PortScAfter & PORTSC_CSC) ? 1 : 0;
    if (!(Rd(op, off) & PORTSC_PED)) return STATUS_DEVICE_NOT_READY;
    KeStallExecutionProcessor(50 * 1000);      /* Circle 等 50ms */
    return STATUS_SUCCESS;
}

/* 速度：1=full 2=low 3=high 4=super（PORTSC 高位） */
static ULONG PortSpeed(PXHCI_CTRL c, ULONG port)
{
    ULONG v = Rd((PUCHAR)c->Op, XHCI_PORTSC(port));
    return (v >> 10) & 0xF;
}

NTSTATUS XhciEnableSlot(PXHCI_CTRL c)
{
    TRB cmd = {0}, evt;
    NTSTATUS st;

    /* 只保留一个插槽：先释放上一轮的旧插槽，否则多个 slot 会共用同一个
       设备上下文（DCBAA[slot] 指向同一块内存），控制器状态会混乱。
       注意：必须在这里做 —— 在 AddressDevice 里做会把刚拿到的插槽禁掉。 */
    if (c->SlotId) {
        TRB d = {0}, de;
        d.Control = TRB_TYPE(TRB_TYPE_DISABLE_SLOT) | ((ULONG)c->SlotId << 24);
        CmdSend(c, &d);
        EvtWaitCmd(c, &de, 300);
        if (c->Dcba) c->Dcba[c->SlotId] = 0;
        c->SlotId = 0;
        KeStallExecutionProcessor(2000);
    }

    cmd.Control = TRB_TYPE(TRB_TYPE_ENABLE_SLOT);
    CmdSend(c, &cmd);
    st = EvtWaitCmd(c, &evt, 500);
    if (!NT_SUCCESS(st)) return st;

    ULONG cc = (evt.Status >> 24) & 0xFF;
    c->LastCc = cc;
    if (cc != CC_SUCCESS) return STATUS_UNSUCCESSFUL;

    c->SlotId = (evt.Control >> 24) & 0xFF;
    if (c->SlotId == 0 || c->SlotId > c->MaxSlots) {   /* 防呆：越界会写坏 DCBAA */
        c->SlotId = 0;
        return STATUS_UNSUCCESSFUL;
    }
    return STATUS_SUCCESS;
}

NTSTATUS XhciAddressDevice(PXHCI_CTRL c) { return XhciAddressDeviceEx(c, 0); }

/* 换端口前把上一台设备放回地址 0。
   插槽号就是 USB 地址，两个设备同时占同一个地址会互相抢答。 */
NTSTATUS XhciReleasePort(PXHCI_CTRL c)
{
    ULONG oldPort;

    if (!c || !c->SlotId) return STATUS_SUCCESS;
    oldPort = c->PortAddressed;

    {
        TRB d = {0}, de;
        d.Control = TRB_TYPE(TRB_TYPE_DISABLE_SLOT) | ((ULONG)c->SlotId << 24);
        CmdSend(c, &d);
        EvtWaitCmd(c, &de, 200);
    }
    if (c->Dcba) c->Dcba[c->SlotId] = 0;
    c->SlotId = 0;
    c->PortAddressed = 0;

    if (oldPort >= 1 && oldPort <= c->MaxPorts) {
        XhciPortReset(c, oldPort);
        c->PortAddressed = 0;
    }
    return STATUS_SUCCESS;
}

NTSTATUS XhciAddressDeviceEx(PXHCI_CTRL c, ULONG useBsr)
{
    PHYSICAL_ADDRESS pa;
    TRB cmd = {0}, evt;
    NTSTATUS st;

    /* EP0 传输环：只分配一次，之后复用。
       每次重建环会让 c->Ep0Ring 与控制器设备上下文里的旧地址脱节。 */
    if (!c->Ep0Ring) {
        c->Ep0Ring = (PTRB)AllocPhys(sizeof(TRB) * RING_TRBS, &pa);
        if (!c->Ep0Ring) return STATUS_INSUFFICIENT_RESOURCES;
        c->Ep0RingPhys = pa.QuadPart;
    }
    RtlZeroMemory(c->Ep0Ring, sizeof(TRB) * RING_TRBS);
    c->Ep0Idx = 0;
    c->Ep0Cycle = 1;

    /* 输入上下文只分配一次并复用。
       每次重建会让地址漂移，而且一旦分配器和设备上下文拿到同一页，
       命令就会"读自己被写坏的那份数据" —— 表现为 cc=1 但状态毫无变化。 */
    if (!c->InCtx) {
        XINPUT_CTX *fresh = (XINPUT_CTX *)AllocPhys(sizeof(XINPUT_CTX), &pa);
        if (!fresh) return STATUS_INSUFFICIENT_RESOURCES;
        c->InCtx = fresh;
        c->InCtxPhys = pa.QuadPart;
    }
    XINPUT_CTX *in = (XINPUT_CTX *)c->InCtx;
    ULONGLONG inPhys = c->InCtxPhys;
    RtlZeroMemory(in, sizeof(XINPUT_CTX));

    /* 防御：两者地址绝不能相同 */
    if (inPhys && inPhys == c->DevCtxPhys) {
        DbgPrint("ImagXhci: FATAL input/dev context aliasing\n");
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    }

    ULONG speed = PortSpeed(c, c->Port);
    if (speed == 0) speed = 3;                        /* 默认当高速 */

    /* 控制上下文：drop=0，add = Slot(bit0) + EP0(bit1) */
    in->drop[0] = 0;
    in->drop[1] = 0x3;                                /* A0=1, A1=1 */

    /* 插槽上下文 */
    in->slot.dword[0] = (1u << 27)                   /* ContextEntries = 1 */
                       | ((speed & 0xF) << 20)
                       | (0 << 16);
    in->slot.dword[1] = (c->Port << 16);
    in->slot.dword[2] = 0;
    in->slot.dword[3] = 0;

    /* EP0 上下文 */
    /* 按 USB 规范：SS=512, HS=64, FS/LS 的控制端点默认 MPS 是 8。
       之前把 FS 也写成 64，导致全速设备的数据阶段对不上，
       只能收到零长度包（cc=13 但 0 字节）。 */
    ULONG maxpkt = (speed == 4) ? 512 : (speed == 3 ? 64 : 8);
    /* EP 上下文的字段分布（xHCI 规范 Table 6-7）：
         dword0: EPState(2:0) Mult(9:8) MaxPStreams(14:10) LSA(15)
                 Interval(23:16) MaxESITPayloadHi(31:24)
         dword1: CErr(2:1) EPType(5:3) HID(7) MaxBurst(15:8) MaxPacketSize(31:16)
       以前把 Type 和 MaxPacketSize 写进 dword0，等于把 Interval 写成了 64，
       控制器会按错误的周期调度端点 —— 这是"端点不工作"的直接嫌疑。 */
    in->ep[0].dword[0] = 0;                                  /* EPState=0, Interval=0 */
    in->ep[0].dword[1] = (3u << 1) | (CTX_EP_TYPE_CTRL << 3) | ((maxpkt & 0xFFFF) << 16);
    in->ep[0].dword[2] = (ULONG)(c->Ep0RingPhys & 0xFFFFFFFF) | 1;  /* DCS=1 */
    in->ep[0].dword[3] = (ULONG)(c->Ep0RingPhys >> 32);
    in->ep[0].dword[4] = 8;   /* AverageTRBLength */

    /* 本插槽的设备上下文，挂到 DCBAA 对应项上 */
    if (!c->DevCtx) {
        c->DevCtx = (PXDEVICE_CTX)AllocPhys(sizeof(XDEVICE_CTX), &pa);
        if (!c->DevCtx) { MmFreeContiguousMemory(in); return STATUS_INSUFFICIENT_RESOURCES; }
        c->DevCtxPhys = pa.QuadPart;
    }
    RtlZeroMemory(c->DevCtx, sizeof(XDEVICE_CTX));
    /* 两者都在这里之后才定下来，必须再查一次别名 */
    if (c->InCtxPhys == c->DevCtxPhys) {
        DbgPrint("ImagXhci: FATAL in/dev ctx alias %08lX\n", (ULONG)c->DevCtxPhys);
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    }
    c->Dcba[c->SlotId] = c->DevCtxPhys;
    KeMemoryBarrier();

    cmd.Param = inPhys;
    cmd.Control = TRB_TYPE(TRB_TYPE_ADDRESS_DEV) | (c->SlotId << 24) | (useBsr ? (1u << 9) : 0);
    CmdSend(c, &cmd);
    st = EvtWaitCmd(c, &evt, 500);
    /* 不释放：控制器可能仍引用输入上下文，交给驱动卸载时回收 */
    if (!NT_SUCCESS(st)) { c->LastCc = 0xFFFF0000u | c->LastEvtType; return st; }
    c->LastCc = (evt.Status >> 24) & 0xFF;
    if (c->LastCc != CC_SUCCESS) return STATUS_UNSUCCESSFUL;

    /* 实测该控制器会把 EP0 上下文的 MaxPacketSize 写成 0，导致端点无法调度任何包。
       这里按端口速度补正，并保持 EP State=Running。 */
    if (c->DevCtx) {
        /* 只修状态位；Interval 保持 0，MPS/Type 留在 dword1 */
        c->DevCtx->ep[0].dword[0] = 1u;                                   /* EPState=Running, Interval=0 */
        c->DevCtx->ep[0].dword[1] = (3u << 1) | (4u << 3) | ((maxpkt & 0xFFFF) << 16);
        KeMemoryBarrier();
    }

    /* 重新寻址后插槽上下文是全新的：批量端点必须重新配置 */
    c->BulkDci = 0;
    c->BulkInDci = 0;

    /* Address Device 之后显式把控制器的 EP0 出队指针拉回环首。
       端口复位后紧接着发大包会 cc=27(Length Invalid)，而复位前不会 ——
       症状与 XhciNoOp 里那个坑一致：软件索引归零了，控制器还停在旧位置，
       于是它把 DATA TRB 当成 TD 的第一段（控制 TD 必须是 Setup 开头）→ Length Invalid。
       BSR=1 那次还没分配地址，跳过；只在真正寻址后做。 */
    if (!useBsr) XhciRecoverEp0(c);

    return STATUS_SUCCESS;
}

/* Configure Endpoint：让控制器重新评估并真正启用 EP0。
   有时 Address Device 之后 EP0 的 MPS 会被写成 0，靠这条命令补正。 */
NTSTATUS XhciConfigureEp(PXHCI_CTRL c, PULONG pcc)
{
    PHYSICAL_ADDRESS pa;
    TRB cmd = {0}, evt;
    NTSTATUS st;

    if (!c || !c->Ep0Ring || !c->SlotId) return STATUS_DEVICE_NOT_READY;

    XINPUT_CTX *in = (XINPUT_CTX *)AllocPhys(sizeof(XINPUT_CTX), &pa);
    if (!in) return STATUS_INSUFFICIENT_RESOURCES;
    ULONGLONG inPhys = pa.QuadPart;

    ULONG speed = PortSpeed(c, c->Port);
    if (speed == 0) speed = 3;
    ULONG maxpkt = (speed == 4) ? 512 : (speed == 3 ? 64 : 8);

    in->drop[0] = 0;
    in->drop[1] = 0x3;                                  /* A0 + A1 */

    in->slot.dword[0] = (1u << 27) | ((speed & 0xF) << 20);
    in->slot.dword[1] = (c->Port << 16);
    in->slot.dword[2] = 0;
    in->slot.dword[3] = 0;

    in->ep[0].dword[0] = 0;                                  /* EPState=0, Interval=0 */
    in->ep[0].dword[1] = (3u << 1) | (CTX_EP_TYPE_CTRL << 3) | ((maxpkt & 0xFFFF) << 16);
    in->ep[0].dword[2] = (ULONG)(c->Ep0RingPhys & 0xFFFFFFFF) | 1;
    in->ep[0].dword[3] = (ULONG)(c->Ep0RingPhys >> 32);
    in->ep[0].dword[4] = 8;   /* AverageTRBLength */

    cmd.Param = inPhys;
    cmd.Control = TRB_TYPE(TRB_TYPE_CONFIGURE_EP) | (c->SlotId << 24);
    CmdSend(c, &cmd);
    st = EvtWaitCmd(c, &evt, 500);

    if (pcc) *pcc = NT_SUCCESS(st) ? ((evt.Status >> 24) & 0xFF) : (0xFFFF0000u | c->LastEvtType);
    return st;
}

/* Evaluate Context：按 Circle 的做法用 A1/D1 替换 EP0 上下文，
   用来把 Max Packet Size 设成设备描述符里的值（Address Device 后必须做）。 */
NTSTATUS XhciEvaluateContext(PXHCI_CTRL c, ULONG maxpkt, PULONG pcc)
{
    PHYSICAL_ADDRESS pa;
    TRB cmd = {0}, evt;
    NTSTATUS st;

    if (!c || !c->Ep0Ring || !c->SlotId) return STATUS_DEVICE_NOT_READY;

    /* 复用同一块输入上下文：每次重新分配会让地址漂移，
       万一和别的分配撞页，命令就会读到自己刚写坏的数据。 */
    if (!c->InCtx) {
        XINPUT_CTX *fresh = (XINPUT_CTX *)AllocPhys(sizeof(XINPUT_CTX), &pa);
        if (!fresh) return STATUS_INSUFFICIENT_RESOURCES;
        c->InCtx = fresh;
        c->InCtxPhys = pa.QuadPart;
    }
    XINPUT_CTX *in = (XINPUT_CTX *)c->InCtx;
    ULONGLONG inPhys = c->InCtxPhys;
    RtlZeroMemory(in, sizeof(XINPUT_CTX));

    ULONG speed = PortSpeed(c, c->Port);
    if (speed == 0) speed = 3;

    in->drop[0] = 0x0;                                  /* 不能丢弃 EP0（会报 Parameter Error） */
    in->drop[1] = 0x3;                                  /* A0+A1：槽上下文必须评估 */

    in->slot.dword[0] = (1u << 27) | ((speed & 0xF) << 20);
    in->slot.dword[1] = (c->Port << 16);
    in->slot.dword[2] = 0;
    in->slot.dword[3] = 0;

    in->ep[0].dword[0] = 0;
    in->ep[0].dword[1] = (3u << 1) | (CTX_EP_TYPE_CTRL << 3) | ((maxpkt & 0xFFFF) << 16);
    in->ep[0].dword[2] = (ULONG)(c->Ep0RingPhys & 0xFFFFFFFF) | 1;
    in->ep[0].dword[3] = (ULONG)(c->Ep0RingPhys >> 32);
    in->ep[0].dword[4] = 8;   /* AverageTRBLength */

    cmd.Param = inPhys;
    cmd.Control = TRB_TYPE(TRB_TYPE_EVALUATE_CTX) | (c->SlotId << 24);
    CmdSend(c, &cmd);
    st = EvtWaitCmd(c, &evt, 500);

    if (pcc) *pcc = NT_SUCCESS(st) ? ((evt.Status >> 24) & 0xFF) : (0xFFFF0000u | c->LastEvtType);
    return st;
}

/* ---------------- EP0 控制传输 ---------------- */

/* 把一条 TRB 压进 EP0 环。到环尾时先写 Link TRB 指回头部并翻转 cycle，
   再从头继续。**没有这段，环转一圈（约 256 个 TRB）之后控制器就找不到后续 TRB**，
   表现为大文件传到 32 块左右就全部超时（每块 2048B × 5 TRB ≈ 256）。 */
static void Ep0Push(PXHCI_CTRL c, TRB t, PULONGLONG pPhys)
{
    if (c->Ep0Idx >= RING_TRBS - 1) {
        PTRB link = &c->Ep0Ring[RING_TRBS - 1];
        link->Param = c->Ep0RingPhys;
        link->Status = 0;
        link->Control = TRB_TYPE(TRB_TYPE_LINK) | TRB_LINK_TC | c->Ep0Cycle;
        KeMemoryBarrier();
        c->Ep0Idx = 0;
        c->Ep0Cycle ^= 1;
    }
    t.Control = (t.Control & ~0x1u) | c->Ep0Cycle;
    c->Ep0Ring[c->Ep0Idx] = t;
    if (pPhys) *pPhys = c->Ep0RingPhys + (ULONGLONG)c->Ep0Idx * sizeof(TRB);
    c->Ep0Idx++;
}

NTSTATUS XhciControl(PXHCI_CTRL c, UCHAR rt, UCHAR req, USHORT val, USHORT idx,
                     PVOID buf, USHORT len, ULONG dataLen, ULONG timeoutMs,
                     PULONG pcc, PULONG presid)
{
    TRB setup = {0}, data = {0}, status = {0}, evt;
    PUCHAR p = (PUCHAR)&setup.Param;
    ULONGLONG tdPhys[8];
    ULONG tdN = 0;

    /* 必须先完成 Address Device：没有 EP0 环就等于没有端点，直接访问会蓝屏 */
    if (!c || !c->Ep0Ring || !c->SlotId || c->SlotId > c->MaxSlots)
        return STATUS_DEVICE_NOT_READY;
    if (dataLen > 4096) return STATUS_BUFFER_TOO_SMALL;   /* CtrlBuf 固定 4KB */
    if (dataLen && !c->CtrlBuf) return STATUS_DEVICE_NOT_READY;

    /* 上一条 TD 可能留下未消费的完成事件（短包后的状态阶段），
       先清掉，否则本条传输会读到它的结果：看起来"成功"，实际 0 字节。 */
    EvtFifoFlushType(c, TRB_TYPE_TRANSFER_EVENT);

    p[0] = rt; p[1] = req;
    p[2] = (UCHAR)(val & 0xFF); p[3] = (UCHAR)(val >> 8);
    p[4] = (UCHAR)(idx & 0xFF); p[5] = (UCHAR)(idx >> 8);
    p[6] = (UCHAR)(len & 0xFF); p[7] = (UCHAR)(len >> 8);

    BOOLEAN in = (rt & 0x80) ? TRUE : FALSE;
    /* 数据阶段有无，看实际数据长度（A5 需要"wLength=0x40 但发 0x80 字节"） */
    ULONG trt = (dataLen == 0) ? 0 : (in ? 3 : 2);

    /* 与 Tendril（可工作的 C99 实现）一致：Setup 不带 Chain 位。 */
    setup.Control = TRB_TYPE(TRB_TYPE_SETUP) | TRB_IDT | (trt << 16);
    setup.Status = 8;                                  /* TRB transfer length = 8 */

    /* 把三个 TRB 写进环 */
    Ep0Push(c, setup, &tdPhys[tdN++]);

    if (dataLen) {
        /* 用专用 DMA 缓冲，不直接把调用者的指针交给控制器 */
        if (!in && buf) {
            RtlCopyMemory(c->CtrlBuf, buf, dataLen);
            KeMemoryBarrier();
        } else {
            RtlZeroMemory(c->CtrlBuf, dataLen);
        }
        KeMemoryBarrier();

        /* 单条 Data Stage TD：长度直接取实际数据长度（可以 > wLength）。
           xHCI 1.1 §4.11.2.2 明确写明 xHC shall NOT check
           "total size of the Data Stage TD is not equal to wLength"，
           传输长度完全由 TRB Length 决定。之前拆成多个 Data Stage TRB
           反而违反 §6.4.1.2.2（Data Stage TD = Data Stage TRB + Normal TRB），
           害得旧实验得出"硬件截断"的错误结论。 */
        data.Param = c->CtrlBufPhys;
        data.Status = dataLen;
        /* Data：不带 Chain，也**不设 ISP**。
           单 TRB 的 Data Stage TD 本来就是链尾（CH=0）。
           ISP 会让控制器在短包处提前终止 TD、跳过状态阶段，
           那条 Status TRB 就留在环里没人消费。 */
        data.Control = TRB_TYPE(TRB_TYPE_DATA) | (in ? TRB_DIR_IN : 0);
        Ep0Push(c, data, &tdPhys[tdN++]);
    }

    /* 状态阶段方向：有数据且是 IN 传输时状态阶段是 OUT，其余一律 IN。
       无数据也有状态阶段（IN），这条之前写漏了。 */
    status.Control = TRB_TYPE(TRB_TYPE_STATUS) | TRB_IOC
                   | ((dataLen && in) ? 0 : TRB_DIR_IN);
    Ep0Push(c, status, &tdPhys[tdN++]);

    KeMemoryBarrier();
    *(volatile ULONG *)((PUCHAR)c->Doorbell + c->SlotId * 4) = 1;
    (void)*(volatile ULONG *)((PUCHAR)c->Doorbell + c->SlotId * 4);  /* 读回刷新 */   /* EP0 = DCI 1 */

    /* 只认"属于本条 TD"的完成事件：用 TRB 物理地址比对。
       以前不比对，抓到环里任何一条传输事件就当自己的结果 ——
       上一条 TD 的残留事件正好会被误认。 */
    {
        BOOLEAN got = FALSE;
        for (ULONG i = 0; i < timeoutMs * 20; i++) {
            TRB e;
            while (EvtPoll(c, &e)) EvtFifoPush(c, &e);
            while (EvtFifoPop(c, &e, TRB_TYPE_TRANSFER_EVENT)) {
                for (ULONG k = 0; k < tdN; k++) {
                    if (e.Param == tdPhys[k]) { evt = e; got = TRUE; break; }
                }
                if (got) break;
                /* 不是本条 TD 的事件：丢掉，继续等 */
            }
            if (got) break;
            KeStallExecutionProcessor(50);
        }
        if (!got) {
            /* 超时也必须把 EP0 收尾：否则它永远挂着一个未完成的 TD，
               之后每条传输都超时。端点还在 Running：Stop 之后 SetTRDeq 即可。 */
            XhciRestartEp0Ex(c, TRUE, FALSE);
            c->LastEvtType = TRB_TYPE_TRANSFER_EVENT;
            if (pcc) *pcc = 0xFFFF0000u | c->LastEvtType;
            if (presid) *presid = 0;
            return STATUS_IO_TIMEOUT;
        }
    }

    ULONG cc = (evt.Status >> 24) & 0xFF;
    ULONG residRaw = evt.Status & 0xFFFFFF;
    if (pcc) *pcc = cc;
    if (presid) *presid = residRaw;

    /* 传输结束后把 DMA 缓冲里的数据拷回调用者（IN 方向）。
       短包时 resid 是真实剩余量；失败时（如 STALL）resid 不可信，按 0 处理。 */
    if (in && buf && len && c->CtrlBuf) {
        ULONG resid = evt.Status & 0xFFFFFF;
        ULONG got = 0;
        if ((cc == CC_SUCCESS || cc == CC_SHORT_PACKET) && resid <= len) got = len - resid;
        RtlCopyMemory(buf, c->CtrlBuf, got);
    }
    /* 同步路径以前从来不复位 EP0 —— 只要遇到一次 STALL（设备把端点挂了），
       后续所有传输都"无事件超时"，而且永远恢复不了。
       这就是 checkm8-a5 在 stall 之后彻底卡死的真正原因。 */
    /* only rebuild EP0 on failure; skip Stop+Reset+SetTRDeq on success (~400us/call).
       STALL/错误后端点处于 Halted：Reset EP 再 SetTRDeq（省掉一次 Stop）。 */
    if (cc != CC_SUCCESS && cc != CC_SHORT_PACKET) XhciRestartEp0Ex(c, FALSE, TRUE);

    return (cc == CC_SUCCESS || cc == CC_SHORT_PACKET) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

/* 隔离测试：往 EP0 环塞一条 No-Op TRB（不下发任何 USB 包），敲门铃，
   看控制器会不会产生传输事件。
   会 -> 环/门铃/端点都是好的，问题在控制传输内容或设备；
   不会 -> EP0 端点根本没运行。 */
NTSTATUS XhciNoOp(PXHCI_CTRL c, PULONG pcc, PULONG pevtType)
{
    TRB t = {0}, evt;

    if (!c || !c->Ep0Ring || !c->SlotId) return STATUS_DEVICE_NOT_READY;

    /* 关键：必须先让控制器把 EP0 的出队指针拉回环首。
       只清空内存是不够的 —— 控制器还停在原来的索引上，永远不会去看索引 0，
       于是"No-Op 无事件"这种结论完全是假象（今天的诊断就是被这个坑了）。 */
    XhciRecoverEp0(c);

    RtlZeroMemory(c->Ep0Ring, sizeof(TRB) * RING_TRBS);
    c->Ep0Idx = 0;
    c->Ep0Cycle = 1;

    t.Control = TRB_TYPE(TRB_TYPE_NOOP) | TRB_IOC | c->Ep0Cycle;
    c->Ep0Ring[c->Ep0Idx] = t;
    c->Ep0Idx = (c->Ep0Idx + 1) % RING_TRBS;
    KeMemoryBarrier();

    *(volatile ULONG *)((PUCHAR)c->Doorbell + c->SlotId * 4) = 1;
    (void)*(volatile ULONG *)((PUCHAR)c->Doorbell + c->SlotId * 4);

    for (ULONG i = 0; i < 6000; i++) {
        TRB e;
        while (EvtPoll(c, &e)) {
            ULONG type = (e.Control >> 10) & 0x3F;
            c->LastEvtType = type;
            if (type == TRB_TYPE_TRANSFER_EVENT && ((e.Control >> 24) & 0xFF) == c->SlotId) {
                if (pevtType) *pevtType = (e.Status >> 24) & 0xFF;
                if (pcc) *pcc = (e.Status >> 24) & 0xFF;
                return STATUS_SUCCESS;
            }
        }
        KeStallExecutionProcessor(50);
    }
    if (pevtType) *pevtType = c->LastEvtType;
    if (pcc) *pcc = 0xFFFF0000u | c->LastEvtType;
    return STATUS_IO_TIMEOUT;
}

/* ---------------- 异步控制传输 + 取消 ----------------
 *
 * 发 SETUP + DATA（**不发状态阶段**），忙等 delayUs，然后 Stop Endpoint。
 * 返回：完成码 + 实际传输字节数（residual 反推）。
 *
 * 这是 checkm8 的核心原语：Linux 靠"提交 URB 后取消"制造 heap hole 和
 * 测量已发送长度；Windows 标准 USB 栈无法取消已提交的 URB，只能靠
 * 控制器级的 Stop Endpoint 做到。
 */
NTSTATUS XhciAsyncCtrl(PXHCI_CTRL c, UCHAR rt, UCHAR req, USHORT val, USHORT idx,
                       PVOID buf, USHORT len, USHORT dataLen, ULONG setupDelayUs, ULONG delayUs,
                       ULONG splitLen, ULONG splitDelayUs, ULONG noStatus,
                       PULONG pcc, PULONG psent, PULONG presid, PULONG prestart)
{
    TRB setup = {0}, data = {0}, status = {0}, evt = {0}, cmd = {0}, ce;
    BOOLEAN in = (rt & 0x80) ? TRUE : FALSE;
    BOOLEAN got = FALSE;
    ULONG cc = 0, sent = 0, resid = 0;
    ULONGLONG setupPhys = 0, dataPhys = 0;
    PUCHAR p = (PUCHAR)&setup.Param;

    USHORT dlen = dataLen ? dataLen : len;   /* 数据阶段实际长度 */

    if (presid) *presid = 0;
    if (!c || !c->Ep0Ring || !c->SlotId || !c->CtrlBuf) return STATUS_DEVICE_NOT_READY;
    if (dlen > 4096) return STATUS_BUFFER_TOO_SMALL;

    EvtFifoFlushType(c, TRB_TYPE_TRANSFER_EVENT);

    p[0] = rt; p[1] = req;
    p[2] = (UCHAR)(val & 0xFF); p[3] = (UCHAR)(val >> 8);
    p[4] = (UCHAR)(idx & 0xFF); p[5] = (UCHAR)(idx >> 8);
    p[6] = (UCHAR)(len & 0xFF); p[7] = (UCHAR)(len >> 8);

    ULONG trt = (dlen == 0) ? 0 : (in ? 3 : 2);
    /* Setup Stage TRB 的 bits 4:1 是 RsvdZ，没有 Chain 位（xHCI 1.1 Table 6-26）。
       Setup / Data / Status 是三个彼此独立的 TD，靠环上顺序衔接。 */
    setup.Control = TRB_TYPE(TRB_TYPE_SETUP) | TRB_IDT | (trt << 16);
    setup.Status = 8;

    if (dlen) {
        if (!in && buf) RtlCopyMemory(c->CtrlBuf, buf, dlen);
        else RtlZeroMemory(c->CtrlBuf, dlen);
        KeMemoryBarrier();
    }

    Ep0Push(c, setup, &setupPhys);

    /* SETUP 单独开门铃，等 setupDelayUs 再推数据。 */
    if (setupDelayUs && dlen) {
        KeMemoryBarrier();
        *(volatile ULONG *)((PUCHAR)c->Doorbell + c->SlotId * 4) = 1;
        (void)*(volatile ULONG *)((PUCHAR)c->Doorbell + c->SlotId * 4);
        KeStallExecutionProcessor(setupDelayUs);
    }

    if (dlen) {
        if (splitLen > 0 && splitLen < dlen) {
            /* ---- 分段数据阶段（复刻 Arduino 的包间延迟）----
               Data Stage TRB 只写前 splitLen 字节（CH=1，表示后面还有），
               敲门铃让 xHC 先发这一段；此时环上下一格还没写（cycle 不匹配），
               xHC 取不到下一个 TRB 就会停在那里等。软件延时 splitDelayUs 后
               再补 Normal TRB（余下字节，CH=0）和 Status TRB，再次敲门铃，
               xHC 接着发剩余包。等价于参考里两包之间 400~1800µs 的软件间隔。 */
            TRB norm = {0};
            data.Param = c->CtrlBufPhys;
            data.Status = (USHORT)splitLen;
            data.Control = TRB_TYPE(TRB_TYPE_DATA) | TRB_CH | (in ? TRB_DIR_IN : 0);
            Ep0Push(c, data, &dataPhys);

            KeMemoryBarrier();
            *(volatile ULONG *)((PUCHAR)c->Doorbell + c->SlotId * 4) = 1;
            (void)*(volatile ULONG *)((PUCHAR)c->Doorbell + c->SlotId * 4);
            if (splitDelayUs) KeStallExecutionProcessor(splitDelayUs);

            norm.Param = c->CtrlBufPhys + splitLen;
            norm.Status = (USHORT)(dlen - splitLen);
            norm.Control = TRB_TYPE(TRB_TYPE_NORMAL) | (in ? TRB_DIR_IN : 0)
                           | (noStatus ? TRB_IOC : 0);
            Ep0Push(c, norm, NULL);
        } else {
            /* 单条 Data Stage TRB，Length 取实际数据长度（可以 > wLength）。
               xHCI §4.11.2.2 明确写着 xHC shall NOT check
               "total size of the Data Stage TD is not equal to wLength"。
               之前拆成多个 Data Stage TRB 反而违反 §6.4.1.2.2；
               同时统一走 Ep0Push，修复旧代码手写环绕过回绕/Link TRB 的问题。 */
            data.Param = c->CtrlBufPhys;
            data.Status = dlen;
            data.Control = TRB_TYPE(TRB_TYPE_DATA) | (in ? TRB_DIR_IN : 0)
                           | (noStatus ? TRB_IOC : 0);
            Ep0Push(c, data, &dataPhys);
        }
    }

    /* 状态阶段（独立 TD）：OUT 数据/无数据 → IN；IN 数据 → OUT。
       noStatus=1 时不写 Status TRB（a5mate/Arduino 的 raw OUT 流：
       SETUP → 数据包 → 直接下一条 SETUP，不补 status）。数据 TD 带 IOC，
       xHC 在数据包全部 ACK 后直接给 Transfer Event；超长数据的最后一包被
       NAK 时由下面的 Stop 取消并返回 resid。 */
    if (!noStatus) {
        status.Control = TRB_TYPE(TRB_TYPE_STATUS) | TRB_IOC
                       | ((dlen && in) ? 0 : TRB_DIR_IN);
        Ep0Push(c, status, NULL);
    }

    KeMemoryBarrier();
    *(volatile ULONG *)((PUCHAR)c->Doorbell + c->SlotId * 4) = 1;
    (void)*(volatile ULONG *)((PUCHAR)c->Doorbell + c->SlotId * 4);

    if (delayUs) KeStallExecutionProcessor(delayUs);

    /* 取消：Stop Endpoint（设备侧中止，等价 Linux 的 URB 取消） */
    cmd.Control = TRB_TYPE(TRB_TYPE_STOP_EP) | (1u << 16) | ((ULONG)c->SlotId << 24);
    CmdSend(c, &cmd);
    if (NT_SUCCESS(EvtWaitCmd(c, &ce, 200))) {
        ULONG scc = (ce.Status >> 24) & 0xFF;
        /* 23 = Endpoint Not Running：没在跑，也算干净 */
        if (scc != CC_SUCCESS && scc != 23) g_StopEpFail++;
    } else {
        g_StopEpFail++;
    }

    /* 取这条 TD 的完成事件（Stop 会给出 Stopped / Stopped-Length-Invalid） */
    for (ULONG i = 0; i < 1000; i++) {
        TRB e;
        while (EvtPoll(c, &e)) EvtFifoPush(c, &e);
        while (EvtFifoPop(c, &e, TRB_TYPE_TRANSFER_EVENT)) {
            /* 归属判定不能只看 TRB 地址。Stop Endpoint 产生的完成事件，其
               Parameter 指向"被中止时正在处理 / 下一个要取"的那一格 ——
               可能是环里任何地址，甚至是我们没写过的那格（TD 没有状态阶段，
               控制器就停在"等下一个 TRB"上）。只按地址比对会漏掉真实事件，
               表现就是每条 async 都 cc=0xFFFF0000"无事件"，620 次全挂，
               而紧随其后的同步传输却完全正常。
               改成按 Slot ID + Endpoint ID 判定：凡本插槽 EP0 的传输事件都算。 */
            if (((e.Control >> 24) & 0xFF) == c->SlotId &&
                ((e.Control >> 16) & 0x1F) == 1) {
                evt = e; got = TRUE; break;
            }
            if (e.Param == setupPhys || (dlen && e.Param == dataPhys)) { evt = e; got = TRUE; break; }
        }
        if (got) break;
        KeStallExecutionProcessor(50);
    }

    if (got) {
        cc = (evt.Status >> 24) & 0xFF;
        resid = evt.Status & 0xFFFFFF;
        /* sent 必须相对 **数据阶段实际长度 dlen** 算，不能拿 wLength(len) 算：
           旧算法 len-resid 在 dlen=128/len=64、resid=0 时会得出 64，
           把"全发完了"误读成"只发了 wLength"。 */
        if (cc == CC_SUCCESS || cc == CC_SHORT_PACKET || cc == CC_STOPPED) {
            if (dlen && resid <= dlen) sent = dlen - resid;
            else sent = 0;
        }
    } else {
        cc = 0xFFFF0000u | c->LastEvtType;
    }

    /* IN 方向：把 DMA 缓冲里已经收到的数据回拷给调用者。
       之前没有这一步，上层拿到的永远是全 0 —— 诊断时差点被误判成
       "设备一个字节都没回"。xHCI 收到多少就写多少进 CtrlBuf，
       残余量不可信也照样拷，宁可多拷也不要漏。 */
    if (in && buf && c->CtrlBuf && dlen) {
        RtlCopyMemory(buf, c->CtrlBuf, dlen);
    }

    /* 端点已被 Stop 且完成事件已取到：直接 SetTRDeq 回环首（省 2 条命令） */
    {
        ULONG rst = XhciRestartEp0Ex(c, FALSE, FALSE);
        if (prestart) *prestart = rst;
    }

    if (pcc) *pcc = cc;
    if (psent) *psent = sent;
    if (presid) *presid = resid;
    return STATUS_SUCCESS;
}

/* \u53ea\u63d0\u4ea4\u3001\u4e0d\u53d6\u6d88\uff1a\u628a SETUP(+\u53ef\u9009 DATA) \u5199\u8fdb EP0 \u73af\u5e76\u6572\u95e8\u94c3\uff0c\u7acb\u523b\u8fd4\u56de\u3002
   **\u4e0d\u53d1** Stop Endpoint\u3001**\u4e0d**\u91cd\u542f\u7aef\u70b9\u3001**\u4e0d**\u53d1\u72b6\u6001\u9636\u6bb5\u3002
   checkm8 \u6536\u5c3e\u5c31\u9760\u5b83\uff1a\u5148\u6302\u4e00\u6761 leak\uff0c\u518d\u7531\u4e0b\u4e00\u6761 overwrite \u628a\u5b83\u9876\u6389\u2014\u2014
   \u8bbe\u5907\u4fa7\u88ab\u6253\u65ad\u7684\u90a3\u6761\u4f20\u8f93\u624d\u80fd\u628a DFU \u4efb\u52a1\u7ed3\u6784\u6539\u574f\u3002
   \u6293\u5305\u91cc overwrite \u53d1\u51fa\u65f6 leak \u53ea\u6302\u4e86 281\u00b5s\uff08\u53d6\u6d88\u8d85\u65f6\u662f 1ms\uff09\u3002 */
NTSTATUS XhciSubmitCtrl(PXHCI_CTRL c, UCHAR rt, UCHAR req, USHORT val, USHORT idx,
                        PVOID buf, USHORT len, USHORT dataLen, PULONG pcc)
{
    TRB setup = {0}, data = {0};
    PUCHAR p = (PUCHAR)&setup.Param;
    BOOLEAN in = (rt & 0x80) ? TRUE : FALSE;
    USHORT dlen = dataLen ? dataLen : len;    /* 数据阶段实际长度 */

    if (!c || !c->Ep0Ring || !c->SlotId || !c->CtrlBuf) return STATUS_DEVICE_NOT_READY;
    if (dlen > 4096 || len > 4096) return STATUS_BUFFER_TOO_SMALL;

    p[0] = rt; p[1] = req;
    p[2] = (UCHAR)(val & 0xFF); p[3] = (UCHAR)(val >> 8);
    p[4] = (UCHAR)(idx & 0xFF); p[5] = (UCHAR)(idx >> 8);
    p[6] = (UCHAR)(len & 0xFF); p[7] = (UCHAR)(len >> 8);

    ULONG trt = (dlen == 0) ? 0 : (in ? 3 : 2);
    /* Setup / Data 都不带 Chain：Setup Stage TRB 的 bit4 是 RsvdZ；
       单 TRB 的 Data Stage TD 本身就是链尾。 */
    setup.Control = TRB_TYPE(TRB_TYPE_SETUP) | TRB_IDT | (trt << 16);
    setup.Status = 8;

    if (dlen) {
        if (!in && buf) RtlCopyMemory(c->CtrlBuf, buf, dlen);
        else RtlZeroMemory(c->CtrlBuf, dlen);
        KeMemoryBarrier();
    }

    Ep0Push(c, setup, NULL);

    if (dlen) {
        /* 单条 Data Stage TRB，Length = 实际数据长度（可 > wLength） */
        data.Param = c->CtrlBufPhys;
        data.Status = dlen;
        data.Control = TRB_TYPE(TRB_TYPE_DATA) | (in ? TRB_DIR_IN : 0);
        Ep0Push(c, data, NULL);
    }

    KeMemoryBarrier();
    *(volatile ULONG *)((PUCHAR)c->Doorbell + c->SlotId * 4) = 1;
    (void)*(volatile ULONG *)((PUCHAR)c->Doorbell + c->SlotId * 4);

    if (pcc) *pcc = 0xFFFFFFFFu;
    return STATUS_SUCCESS;
}

/* Stop Endpoint 之后让 EP0 回到环首并重新跑起来。
   端点可能停在 Stopped，也可能因为 OUT 传输出错停在 Halted（这时
   Set TR Dequeue 会被拒，cc=19）。和 Linux 的 xhci_endpoint_reset 一样：
   先 Reset Endpoint 再 Set TR Dequeue，最多重试 3 次。 */
static ULONG XhciRestartEp0Ex(PXHCI_CTRL c, BOOLEAN doStop, BOOLEAN doReset)
{
    TRB cmd = {0}, evt;
    NTSTATUS st;

    /* 按调用方已知的端点状态只做必要命令：
       async 取消后（Stop 已完成）只需 SetTRDeq；
       超时后（Running，有挂起 TD）Stop + SetTRDeq；
       STALL/错误后（Halted）Reset + SetTRDeq。失败再升级为全套并重试。 */
    for (ULONG attempt = 0; attempt < 3; attempt++) {
        ULONG cc2 = 0xFFFF;
        if (doStop) {
            cmd.Param = 0;
            cmd.Control = TRB_TYPE(TRB_TYPE_STOP_EP) | (1u << 16) | ((ULONG)c->SlotId << 24);
            CmdSend(c, &cmd);
            EvtWaitCmd(c, &evt, 100);
        }
        if (doReset && !g_SkipResetEp) {
            cmd.Param = 0;
            cmd.Control = TRB_TYPE(TRB_TYPE_RESET_EP) | (1u << 16) | ((ULONG)c->SlotId << 24);
            CmdSend(c, &cmd);
            EvtWaitCmd(c, &evt, 100);
        }
        cmd.Param = c->Ep0RingPhys | 1;
        cmd.Control = TRB_TYPE(TRB_TYPE_SET_TR_DEQ) | (1u << 16) | ((ULONG)c->SlotId << 24);
        CmdSend(c, &cmd);
        st = EvtWaitCmd(c, &evt, 100);
        if (NT_SUCCESS(st)) cc2 = (evt.Status >> 24) & 0xFF;
        if (cc2 == CC_SUCCESS) {
            RtlZeroMemory(c->Ep0Ring, sizeof(TRB) * RING_TRBS);
            c->Ep0Idx = 0;
            c->Ep0Cycle = 1;
            KeMemoryBarrier();
            g_RestartOk++;
            return attempt;
        }
        doStop = TRUE;
        doReset = TRUE;
        KeStallExecutionProcessor(200);
    }
    RtlZeroMemory(c->Ep0Ring, sizeof(TRB) * RING_TRBS);
    c->Ep0Idx = 0;
    c->Ep0Cycle = 1;
    KeMemoryBarrier();
    g_RestartFail++;
    return 3;
}

static ULONG XhciRestartEp0(PXHCI_CTRL c)
{
    return XhciRestartEp0Ex(c, TRUE, TRUE);
}

/* 诊断：连发 n 条 No-Op 命令，统计成功数。
   专门用来验证命令环回绕（Link TRB / 周期位）是否正确。 */
NTSTATUS XhciNoOpCommands(PXHCI_CTRL c, ULONG n, PULONG pok, PULONG pfirstFail)
{
    ULONG ok = 0, firstFail = 0;

    if (!c || !c->CmdRing) return STATUS_DEVICE_NOT_READY;

    /* 用 Set TR Dequeue Pointer （对一个不存在的插槽）做探针：
       No-Op 命令在这个控制器上不会产生完成事件，不能用。
       完成码是 11/19 都无所谓，只要有完成事件就说明命令环在跑。 */
    for (ULONG i = 0; i < n; i++) {
        TRB cmd = {0}, evt;
        cmd.Param = 0x1000;
        cmd.Control = TRB_TYPE(TRB_TYPE_SET_TR_DEQ) | (1u << 16) | (63u << 24);
        CmdSend(c, &cmd);
        if (!NT_SUCCESS(EvtWaitCmd(c, &evt, 20))) {
            if (!firstFail) firstFail = i + 1;
            break;
        }
        ok++;
    }
    if (pok) *pok = ok;
    if (pfirstFail) *pfirstFail = firstFail;
    return STATUS_SUCCESS;
}

/* ---------------- Stop Endpoint（核心） ---------------- */

/*
 * 等价于 Linux 的 DISCARDURB：向控制器发 Stop Endpoint 命令，
 * 让它在设备侧"中止"当前传输，而不是由主机侧取消 IRP。
 */
NTSTATUS XhciStopEp0(PXHCI_CTRL c, ULONG *pcc)
{
    TRB cmd = {0}, evt;
    NTSTATUS st;
    ULONG dci = 1;

    cmd.Control = TRB_TYPE(TRB_TYPE_STOP_EP) | (dci << 16) | (c->SlotId << 24);
    CmdSend(c, &cmd);
    st = EvtWaitCmd(c, &evt, 200);
    if (!NT_SUCCESS(st)) return st;

    ULONG cc = (evt.Status >> 24) & 0xFF;
    if (pcc) *pcc = cc;
    return (cc == CC_SUCCESS || cc == CC_STOPPED || cc == CC_STOPPED_LEN_INVALID)
           ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

/* 发 Stop Endpoint 但**不等完成**就返回。
   libusb 取消 URB 后，push 只隔约 15µs 就发出（抓包实测）；
   我们要是一路 Stop→Reset→SetTRDeq 等完，就要晚约 400µs，
   UaF 踩点会完全变样。这条命令的完成事件稍后由
   XhciDrainCmdEvt 丢掉，避免被下一条命令误当成自己的结果。 */
NTSTATUS XhciStopEp0NoWait(PXHCI_CTRL c)
{
    TRB cmd = {0};
    cmd.Control = TRB_TYPE(TRB_TYPE_STOP_EP) | (1u << 16) | (c->SlotId << 24);
    CmdSend(c, &cmd);
    return STATUS_SUCCESS;
}

/* 丢弃所有尚未消费的命令完成事件 */
void XhciDrainCmdEvt(PXHCI_CTRL c)
{
    TRB e;
    while (EvtFifoPop(c, &e, TRB_TYPE_CMD_COMPLETION)) { /* drop */ }
}

/* 复位端点并恢复环指针（Stop 之后必须做，否则端点不可用） */
NTSTATUS XhciResetEp0(PXHCI_CTRL c)
{
    TRB cmd = {0}, evt;
    NTSTATUS st;

    cmd.Control = TRB_TYPE(TRB_TYPE_RESET_EP) | (1u << 16) | (c->SlotId << 24);
    CmdSend(c, &cmd);
    st = EvtWaitCmd(c, &evt, 200);
    if (!NT_SUCCESS(st)) return st;

    RtlZeroMemory(&cmd, sizeof(cmd));
    cmd.Param = c->Ep0RingPhys + (ULONGLONG)(c->Ep0Idx % RING_TRBS) * sizeof(TRB);
    cmd.Param |= 1;                                   /* DCS */
    cmd.Control = TRB_TYPE(TRB_TYPE_SET_TR_DEQ) | (1u << 16) | (c->SlotId << 24);
    CmdSend(c, &cmd);
    st = EvtWaitCmd(c, &evt, 200);
    return st;
}

/* 探针：发 Set TR Dequeue Pointer（type 16）。
   完成码 11 = Slot Not Enabled，可用来判断控制器是否认为该插槽启用。
   同时发 Disable Slot（type 10）前先看状态。 */
NTSTATUS XhciProbe(PXHCI_CTRL c, PULONG pcc, PULONG pcc2)
{
    TRB cmd = {0}, evt;
    NTSTATUS st;

    if (!c || !c->SlotId) return STATUS_DEVICE_NOT_READY;

    /* Set TR Dequeue Pointer: slot 有效则应返回 1，否则 11 */
    cmd.Param = c->Ep0RingPhys | 1;                       /* DCS=1 */
    cmd.Control = TRB_TYPE(TRB_TYPE_SET_TR_DEQ) | ((ULONG)c->SlotId << 24) | (1u << 16);
    CmdSend(c, &cmd);
    st = EvtWaitCmd(c, &evt, 500);
    if (pcc) *pcc = NT_SUCCESS(st) ? ((evt.Status >> 24) & 0xFF) : (0xFFFF0000u | c->LastEvtType);

    /* Disable Slot: 看控制器认不认这个 slot */
    cmd.Param = 0;
    cmd.Control = TRB_TYPE(TRB_TYPE_DISABLE_SLOT) | ((ULONG)c->SlotId << 24);
    CmdSend(c, &cmd);
    st = EvtWaitCmd(c, &evt, 500);
    if (pcc2) *pcc2 = NT_SUCCESS(st) ? ((evt.Status >> 24) & 0xFF) : (0xFFFF0000u | c->LastEvtType);

    return STATUS_SUCCESS;
}

/* 遍历扩展能力链表：从 HCCPARAMS1 的 xECP（单位 DWORD）开始，
   按每项的 Next 指针逐项走，输出 (偏移, 原始值)。最多 16 项。 */
NTSTATUS XhciWalkCaps(PXHCI_CTRL c, PULONG out, ULONG maxOut)
{
    if (!c || !c->Mmio) return STATUS_DEVICE_NOT_READY;

    ULONG hcc = Rd((PUCHAR)c->Mmio, 0x10);
    ULONG off = ((hcc >> 16) & 0xFFFF) * 4;      /* xECP 单位是 DWORD */
    if (!off) return STATUS_NOT_SUPPORTED;

    ULONG n = 0;
    for (ULONG i = 0; i < 16 && n + 2 <= maxOut; i++) {
        ULONG v = Rd((PUCHAR)c->Mmio, off);
        ULONG id = v & 0xFF;
        ULONG next = (v >> 8) & 0xFF;
        out[n++] = off;
        out[n++] = v;
        if (!next) break;
        ULONG noff = off + next * 4;
        if (noff <= off) break;
        off = noff;
    }
    out[n++] = 0xFFFFFFFF;                        /* 结束标记 */
    return STATUS_SUCCESS;
}

/* USB 事务出错后 EP0 会进入 Halted 状态，必须 Reset Endpoint +
   Set TR Dequeue Pointer 才能继续用。这是真实驱动必备的恢复路径。 */
NTSTATUS XhciRecoverEp0(PXHCI_CTRL c)
{
    TRB cmd = {0}, evt;
    NTSTATUS st;

    if (!c || !c->Ep0Ring || !c->SlotId) return STATUS_DEVICE_NOT_READY;

    /* 第一步必须是 Stop Endpoint：上一条 TD 可能还挂着（比如设备对某个
       非法请求一直不应答），这时端点还是 Running，直接 Reset/SetTRDeq
       都会回 Context State Error，EP0 就永远卡在那条没完成的传输上。
       Stop 会把它中止掉、端点转入 Stopped，后面 Set TR Dequeue 才有效。 */
    cmd.Param = 0;
    cmd.Control = TRB_TYPE(TRB_TYPE_STOP_EP) | ((ULONG)c->SlotId << 24) | (1u << 16);
    CmdSend(c, &cmd);
    EvtWaitCmd(c, &evt, 300);

    /* Reset Endpoint: type 14, EP0 DCI=1（对 Halted 才需要，失败无妨） */
    cmd.Param = 0;
    cmd.Control = TRB_TYPE(TRB_TYPE_RESET_EP) | ((ULONG)c->SlotId << 24) | (1u << 16);
    CmdSend(c, &cmd);
    st = EvtWaitCmd(c, &evt, 300);

    /* Set TR Dequeue Pointer 回到环首 */
    cmd.Param = c->Ep0RingPhys | 1;
    cmd.Control = TRB_TYPE(TRB_TYPE_SET_TR_DEQ) | ((ULONG)c->SlotId << 24) | (1u << 16);
    CmdSend(c, &cmd);
    EvtWaitCmd(c, &evt, 300);

    /* 清环，重新开始 */
    RtlZeroMemory(c->Ep0Ring, sizeof(TRB) * RING_TRBS);
    c->Ep0Idx = 0;
    c->Ep0Cycle = 1;
    KeMemoryBarrier();
    return st;
}

/* 实验工具：直接把设备上下文里的插槽地址改成 addr，并把插槽状态置为
   Addressed(2)、EP0 置为 Running(1)。
   用途：如果 Address Device 命令不生效，就手动改写，逐个地址试，
   找出设备真正在哪个地址上应答。 */
NTSTATUS XhciForceAddr(PXHCI_CTRL c, ULONG addr)
{
    if (!c || !c->DevCtx || !c->Ep0Ring) return STATUS_DEVICE_NOT_READY;
    if (addr > 127) return STATUS_INVALID_PARAMETER;

    c->DevCtx->slot.dword[3] = ((2u & 0x1F) << 27) | (addr & 0x7F);
    c->DevCtx->ep[0].dword[0] = 1u;                              /* Running, Interval=0 */
    c->DevCtx->ep[0].dword[1] = (3u << 1) | (4u << 3) | (64u << 16);
    c->DevCtx->ep[0].dword[2] = (ULONG)(c->Ep0RingPhys & 0xFFFFFFFF) | 1;
    c->DevCtx->ep[0].dword[3] = (ULONG)(c->Ep0RingPhys >> 32);

    RtlZeroMemory(c->Ep0Ring, sizeof(TRB) * RING_TRBS);
    c->Ep0Idx = 0;
    c->Ep0Cycle = 1;
    KeMemoryBarrier();
    return STATUS_SUCCESS;
}

/* ---------------- 批量端点（Recovery 阶段上传 ramdisk 等） ---------------- */

static void BulkPush(PXHCI_CTRL c, TRB t, PULONGLONG pPhys)
{
    if (c->BulkIdx >= RING_TRBS - 1) {
        PTRB link = &c->BulkRing[RING_TRBS - 1];
        link->Param = c->BulkRingPhys;
        link->Status = 0;
        link->Control = TRB_TYPE(TRB_TYPE_LINK) | TRB_LINK_TC | c->BulkCycle;
        KeMemoryBarrier();
        c->BulkIdx = 0;
        c->BulkCycle ^= 1;
    }
    t.Control = (t.Control & ~0x1u) | c->BulkCycle;
    c->BulkRing[c->BulkIdx] = t;
    if (pPhys) *pPhys = c->BulkRingPhys + (ULONGLONG)c->BulkIdx * sizeof(TRB);
    c->BulkIdx++;
}

static void BulkInPush(PXHCI_CTRL c, TRB t, PULONGLONG pPhys)
{
    if (c->BulkInIdx >= RING_TRBS - 1) {
        PTRB link = &c->BulkInRing[RING_TRBS - 1];
        link->Param = c->BulkInRingPhys;
        link->Status = 0;
        link->Control = TRB_TYPE(TRB_TYPE_LINK) | TRB_LINK_TC | c->BulkInCycle;
        KeMemoryBarrier();
        c->BulkInIdx = 0;
        c->BulkInCycle ^= 1;
    }
    t.Control = (t.Control & ~0x1u) | c->BulkInCycle;
    c->BulkInRing[c->BulkInIdx] = t;
    if (pPhys) *pPhys = c->BulkInRingPhys + (ULONGLONG)c->BulkInIdx * sizeof(TRB);
    c->BulkInIdx++;
}

/* epAddr: USB 端点地址（bit7=IN）。0x04 -> OUT EP4（DCI 8），0x81 -> IN EP1（DCI 3）。
   旧调用方传的是纯端点号（如 4），等价于 OUT 端点。 */
NTSTATUS XhciConfigBulk(PXHCI_CTRL c, UCHAR epAddr, ULONG maxpkt, PULONG pcc)
{
    PHYSICAL_ADDRESS pa;
    TRB cmd = {0}, evt;
    NTSTATUS st;
    BOOLEAN isIn = (epAddr & 0x80) ? TRUE : FALSE;
    UCHAR epNum = (UCHAR)(epAddr & 0x0F);
    ULONG dci = (ULONG)epNum * 2 + (isIn ? 1 : 0);
    XINPUT_CTX *in;
    ULONG i, speed;
    ULONGLONG ringPhys;

    if (!c || !c->Ep0Ring || !c->SlotId) return STATUS_DEVICE_NOT_READY;
    if (epNum < 1 || dci < 2 || dci > 31) return STATUS_INVALID_PARAMETER;

    if (isIn) {
        if (!c->BulkInRing) {
            c->BulkInRing = (PTRB)AllocPhys(sizeof(TRB) * RING_TRBS, &pa);
            if (!c->BulkInRing) return STATUS_INSUFFICIENT_RESOURCES;
            c->BulkInRingPhys = pa.QuadPart;
        }
        RtlZeroMemory(c->BulkInRing, sizeof(TRB) * RING_TRBS);
        c->BulkInIdx = 0;
        c->BulkInCycle = 1;
        c->BulkInDci = (UCHAR)dci;
        if (!c->BulkInBuf) {
            c->BulkInBuf = AllocPhys(0x10000, &pa);
            if (!c->BulkInBuf) return STATUS_INSUFFICIENT_RESOURCES;
            c->BulkInBufPhys = pa.QuadPart;
            c->BulkInBufSize = 0x10000;
        }
        ringPhys = c->BulkInRingPhys;
    } else {
        if (!c->BulkRing) {
            c->BulkRing = (PTRB)AllocPhys(sizeof(TRB) * RING_TRBS, &pa);
            if (!c->BulkRing) return STATUS_INSUFFICIENT_RESOURCES;
            c->BulkRingPhys = pa.QuadPart;
        }
        RtlZeroMemory(c->BulkRing, sizeof(TRB) * RING_TRBS);
        c->BulkIdx = 0;
        c->BulkCycle = 1;
        c->BulkDci = (UCHAR)dci;
        if (!c->BulkBuf) {
            c->BulkBuf = AllocPhys(0x10000, &pa);
            if (!c->BulkBuf) return STATUS_INSUFFICIENT_RESOURCES;
            c->BulkBufPhys = pa.QuadPart;
            c->BulkBufSize = 0x10000;
        }
        ringPhys = c->BulkRingPhys;
    }

    in = (XINPUT_CTX *)AllocPhys(sizeof(XINPUT_CTX), &pa);
    if (!in) return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(in, sizeof(XINPUT_CTX));

    speed = PortSpeed(c, c->Port);
    if (speed == 0) speed = 3;

    in->drop[0] = 0;
    in->drop[1] = 0x3 | (1u << dci);             /* A0 + A1 + 新端点（DCI n 对应 bit n） */
    in->slot.dword[0] = (dci << 27) | ((speed & 0xF) << 20);
    in->slot.dword[1] = (c->Port << 16);

    in->ep[0].dword[1] = (3u << 1) | (CTX_EP_TYPE_CTRL << 3) | (64u << 16);
    in->ep[0].dword[2] = (ULONG)(c->Ep0RingPhys & 0xFFFFFFFF) | 1;
    in->ep[0].dword[3] = (ULONG)(c->Ep0RingPhys >> 32);
    in->ep[0].dword[4] = 8;

    i = dci - 1;
    in->ep[i].dword[0] = 0;
    in->ep[i].dword[1] = (3u << 1) | (CTX_EP_TYPE_BULK << 3) | ((maxpkt & 0xFFFF) << 16);
    in->ep[i].dword[2] = (ULONG)(ringPhys & 0xFFFFFFFF) | 1;
    in->ep[i].dword[3] = (ULONG)(ringPhys >> 32);
    in->ep[i].dword[4] = maxpkt;

    cmd.Param = pa.QuadPart;
    cmd.Control = TRB_TYPE(TRB_TYPE_CONFIGURE_EP) | (c->SlotId << 24);
    CmdSend(c, &cmd);
    st = EvtWaitCmd(c, &evt, 500);

    if (pcc) *pcc = NT_SUCCESS(st) ? ((evt.Status >> 24) & 0xFF) : (0xFFFF0000u | c->LastEvtType);
    return st;
}

/* 批量 IN 超时后的收拾：Stop Endpoint → 排掉残留传输事件 → Reset EP →
   Set TR Dequeue 回到环首（EP0 的 XhciRestartEp0 思路，DCI 换成 BulkInDci）。 */
static NTSTATUS XhciRestartBulkIn(PXHCI_CTRL c)
{
    TRB cmd = {0}, evt;
    ULONG dci;

    if (!c || !c->BulkInRing || !c->SlotId || !c->BulkInDci) return STATUS_DEVICE_NOT_READY;
    dci = (ULONG)c->BulkInDci;

    cmd.Param = 0;
    cmd.Control = TRB_TYPE(TRB_TYPE_STOP_EP) | (dci << 16) | ((ULONG)c->SlotId << 24);
    CmdSend(c, &cmd);
    EvtWaitCmd(c, &evt, 100);

    /* 把停止事件等残留从事件环搬到 FIFO，再统一丢掉传输事件 */
    for (ULONG i = 0; i < 40; i++) {
        TRB e;
        while (EvtPoll(c, &e)) EvtFifoPush(c, &e);
        KeStallExecutionProcessor(50);
    }
    EvtFifoFlushType(c, TRB_TYPE_TRANSFER_EVENT);

    for (ULONG attempt = 0; attempt < 3; attempt++) {
        ULONG cc2 = 0xFFFF;

        cmd.Param = 0;
        cmd.Control = TRB_TYPE(TRB_TYPE_RESET_EP) | (dci << 16) | ((ULONG)c->SlotId << 24);
        CmdSend(c, &cmd);
        EvtWaitCmd(c, &evt, 100);

        cmd.Param = c->BulkInRingPhys | 1;
        cmd.Control = TRB_TYPE(TRB_TYPE_SET_TR_DEQ) | (dci << 16) | ((ULONG)c->SlotId << 24);
        CmdSend(c, &cmd);
        if (NT_SUCCESS(EvtWaitCmd(c, &evt, 100))) cc2 = (evt.Status >> 24) & 0xFF;

        if (cc2 == CC_SUCCESS) {
            RtlZeroMemory(c->BulkInRing, sizeof(TRB) * RING_TRBS);
            c->BulkInIdx = 0;
            c->BulkInCycle = 1;
            KeMemoryBarrier();
            return STATUS_SUCCESS;
        }
        KeStallExecutionProcessor(200);
    }

    RtlZeroMemory(c->BulkInRing, sizeof(TRB) * RING_TRBS);
    c->BulkInIdx = 0;
    c->BulkInCycle = 1;
    KeMemoryBarrier();
    return STATUS_UNSUCCESSFUL;
}

NTSTATUS XhciBulkOut(PXHCI_CTRL c, UCHAR epNum, const void *data, ULONG len, PULONG pcc)
{
    ULONG dci = (ULONG)epNum * 2;
    ULONG off = 0;
    TRB evt;
    ULONGLONG trbs[8];
    ULONG ntrb = 0, ti;

    if (!c || !c->BulkRing || !c->SlotId) return STATUS_DEVICE_NOT_READY;
    if (len > c->BulkBufSize) return STATUS_BUFFER_TOO_SMALL;
    if (len) RtlCopyMemory(c->BulkBuf, data, len);

    if (c->BulkDci != (UCHAR)dci) {
        if (pcc) *pcc = 0xFFFE0000u;
        return STATUS_INVALID_PARAMETER;
    }

    EvtFifoFlushType(c, TRB_TYPE_TRANSFER_EVENT);

    if (len == 0) {
        /* 零长度包（ZLP）：mux 协议在包长整除 MPS 时要补一个 */
        TRB z = {0};
        z.Param = c->BulkBufPhys;
        z.Status = 0;
        z.Control = TRB_TYPE(TRB_TYPE_NORMAL) | TRB_IOC;
        BulkPush(c, z, &trbs[ntrb]);
        ntrb++;
    }

    while (off < len) {
        ULONG n = len - off;
        TRB t = {0};
        if (n > 32768) n = 32768;
        if (ntrb >= 8) { if (pcc) *pcc = 0xFFFD0000u; return STATUS_INVALID_PARAMETER; }
        t.Param = c->BulkBufPhys + off;
        t.Status = n;
        t.Control = TRB_TYPE(TRB_TYPE_NORMAL) | TRB_IOC;
        BulkPush(c, t, &trbs[ntrb]);
        ntrb++;
        off += n;
    }

    KeMemoryBarrier();
    *(volatile ULONG *)((PUCHAR)c->Doorbell + c->SlotId * 4) = dci;
    (void)*(volatile ULONG *)((PUCHAR)c->Doorbell + c->SlotId * 4);

    /* 每个 TRB 都要等到属于自己的完成事件（并按 TRB 物理地址核对），
       否则多 TRB 传输的残留事件会被后面的 Bulk IN 误认。 */
    for (ti = 0; ti < ntrb; ti++) {
        ULONG cc;
        if (EvtWaitTransferMatch(c, trbs[ti], &evt, 5000) != STATUS_SUCCESS) {
            if (pcc) *pcc = 0xFFFF0000u | c->LastEvtType;
            return STATUS_IO_TIMEOUT;
        }
        cc = (evt.Status >> 24) & 0xFF;
        if (pcc) *pcc = cc;
        if (cc != CC_SUCCESS && cc != CC_SHORT_PACKET) return STATUS_UNSUCCESSFUL;
    }
    return STATUS_SUCCESS;
}

/* 批量 IN：epAddr 为 USB 端点地址（bit7=1），例如 0x81。
   数据先进 c->BulkInBuf（DMA），再拷进调用者 buf（可传 NULL 只取长度）。 */
NTSTATUS XhciBulkIn(PXHCI_CTRL c, UCHAR epAddr, PVOID buf, ULONG len, PULONG pcc, PULONG pgot, ULONG timeoutMs)
{
    ULONG dci = (ULONG)(epAddr & 0x0F) * 2 + 1;
    TRB t = {0}, evt;
    ULONG cc, resid, got;
    ULONGLONG trbPhys = 0;

    if (pgot) *pgot = 0;
    if (!c || !c->BulkInRing || !c->SlotId) return STATUS_DEVICE_NOT_READY;
    if (len > c->BulkInBufSize) return STATUS_BUFFER_TOO_SMALL;
    if (c->BulkInDci != (UCHAR)dci) {
        if (pcc) *pcc = 0xFFFE0000u;
        return STATUS_INVALID_PARAMETER;
    }

    EvtFifoFlushType(c, TRB_TYPE_TRANSFER_EVENT);
    RtlZeroMemory(c->BulkInBuf, len > 0 ? len : 1);

    t.Param = c->BulkInBufPhys;
    t.Status = len;
    t.Control = TRB_TYPE(TRB_TYPE_NORMAL) | TRB_IOC | TRB_DIR_IN;
    BulkInPush(c, t, &trbPhys);

    KeMemoryBarrier();
    *(volatile ULONG *)((PUCHAR)c->Doorbell + c->SlotId * 4) = dci;
    (void)*(volatile ULONG *)((PUCHAR)c->Doorbell + c->SlotId * 4);

    if (EvtWaitTransferMatch(c, trbPhys, &evt, timeoutMs ? timeoutMs : 5000) != STATUS_SUCCESS) {
        /* 超时：把挂着的 TD 收掉并把端点重置到环首，下次调用干净重来 */
        XhciRestartBulkIn(c);
        if (pcc) *pcc = 0xFFFF0000u | c->LastEvtType;
        return STATUS_IO_TIMEOUT;
    }
    cc = (evt.Status >> 24) & 0xFF;
    resid = evt.Status & 0xFFFFFF;
    if (pcc) *pcc = cc;
    got = ((cc == CC_SUCCESS || cc == CC_SHORT_PACKET) && resid <= len) ? (len - resid) : 0;
    if (got && buf) RtlCopyMemory(buf, c->BulkInBuf, got);
    if (pgot) *pgot = got;
    return (cc == CC_SUCCESS || cc == CC_SHORT_PACKET) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

/* 裸模式专用：STALL 之后 EP0 会停在 Halted，而 Default 状态的插槽不接受
   Reset Endpoint / Set TR Dequeue（会回 Context State Error），硬件于是
   不再消费 EP0 环上的任何 TRB —— 表现就是此后每次传输都"无事件超时"。
   唯一可靠的办法是把插槽整个拆了重建。设备侧看不到任何变化：
   重建时仍然是 BSR=1，不会发 SET_ADDRESS。 */
NTSTATUS XhciRebuildSlot(PXHCI_CTRL c)
{
    TRB cmd = {0}, evt;

    if (!c) return STATUS_INVALID_PARAMETER;

    if (c->SlotId) {
        cmd.Param = 0;
        cmd.Control = TRB_TYPE(TRB_TYPE_DISABLE_SLOT) | ((ULONG)c->SlotId << 24);
        CmdSend(c, &cmd);
        EvtWaitCmd(c, &evt, 300);
        if (c->Dcba && c->SlotId <= c->MaxSlots) c->Dcba[c->SlotId] = 0;
        c->SlotId = 0;
        c->PortAddressed = 0;
    }

    if (!NT_SUCCESS(XhciEnableSlot(c))) return STATUS_UNSUCCESSFUL;
    return XhciAddressDeviceEx(c, 1);
}
