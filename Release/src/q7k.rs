use std::fmt::{self, Display, Write};
use std::sync::OnceLock;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_87;
use fips204::traits::{SerDes as DsaSerDes, Verifier};
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::q7b::*;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct X9(pub u64);

impl Display for X9 {
    fn fmt(&self, py3ccx: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(py3ccx, "{:#x}", self.0)
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct X4<T: fmt::Debug>(pub T);

impl<T: fmt::Debug> Display for X4<T> {
    fn fmt(&self, py3ccx: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(py3ccx, "{:?}", self.0)
    }
}

struct Z2 {
    nqz6vx: [u8; 12],
    rgl6ki: Vec<u8>,
    ug02i4: u8,
}

pub struct Z7 {
    awhthp: Vec<u8>,
    g0u5hq: Vec<(u32, u32)>,
    a3s0b7: Vec<Z2>,
    tjopdo: [u8; 32],
    x9vwcs: Vec<u64>,
}

static Z9: OnceLock<Z7> = OnceLock::new();

fn f1(jcq1vi: &[u8], org7vd: &mut usize) -> Result<u32, ()> {
    if *org7vd + 4 > jcq1vi.len() {
        return Err(());
    }
    let mut cjpaw0 = [0u8; 4];
    cjpaw0.copy_from_slice(&jcq1vi[*org7vd..*org7vd + 4]);
    *org7vd += 4;
    Ok(u32::from_le_bytes(cjpaw0))
}

fn f2(g0mbaa: &[u8; 32], blaalq: &[u8], h4xos3: u8) -> Result<Vec<u8>, ()> {
    if blaalq.len() < 28 {
        return Err(());
    }
    let i9r0ul = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(g0mbaa));
    i9r0ul.decrypt(
        Nonce::from_slice(&blaalq[..12]),
        Payload { msg: &blaalq[12..], aad: &[h4xos3] },
    )
    .map_err(|_| ())
}

fn f3(auxnea: &[u8; 32], ytcthg: &[u8; ml_dsa_87::PK_LEN], cfajt6: &[u8; ml_dsa_87::SIG_LEN]) -> bool {
    match ml_dsa_87::PublicKey::try_from_bytes(*ytcthg) {
        Ok(b7ko4f) => b7ko4f.verify(auxnea, cfajt6, &[]),
        Err(_) => false,
    }
}

fn f4() -> [u8; 32] {
    let q4vsu0: [(&[u8], u8); 7] = [
        (QX529, 1), (QX530, 2), (QX531, 3), (QX532, 4), (QX533, 5), (QX534, 6), (QX535, 7),
    ];
    let mut ya6zfj = Sha256::new();
    for (jcq1vi, wlt0zk) in q4vsu0 {
        ya6zfj.update([wlt0zk]);
        ya6zfj.update((jcq1vi.len() as u64).to_le_bytes());
        ya6zfj.update(jcq1vi);
    }
    ya6zfj.finalize().into()
}

fn f5(o1vwra: &[u8]) -> Result<(Vec<u8>, Vec<(u32, u32)>), ()> {
    let mut org7vd = 0usize;
    let dw77ki = f1(o1vwra, &mut org7vd)? as usize;
    if dw77ki > 4096 {
        return Err(());
    }
    let mut y7hr5s = Vec::new();
    let mut hurj5y = Vec::with_capacity(dw77ki);
    for _ in 0..dw77ki {
        let gwq340 = f1(o1vwra, &mut org7vd)? as usize;
        if org7vd + gwq340 >= o1vwra.len() {
            return Err(());
        }
        let kmxpng = &o1vwra[org7vd..org7vd + gwq340];
        std::str::from_utf8(kmxpng).map_err(|_| ())?;
        org7vd += gwq340;
        if o1vwra[org7vd] != 0 {
            return Err(());
        }
        org7vd += 1;
        let sbcuti = y7hr5s.len() as u32;
        y7hr5s.extend_from_slice(kmxpng);
        hurj5y.push((sbcuti, y7hr5s.len() as u32));
        y7hr5s.push(0);
    }
    if org7vd != o1vwra.len() {
        return Err(());
    }
    Ok((y7hr5s, hurj5y))
}

fn f6() -> Result<Z7, ()> {
    let auxnea = f4();
    if !f3(&auxnea, &QM110, &QM111) {
        return Err(());
    }

    let mut b1tj0e = [0u8; 32];
    for v18yg5 in 0..32 {
        b1tj0e[v18yg5] = QK272[v18yg5] ^ QK273[v18yg5] ^ QK274[v18yg5] ^ QK275[v18yg5];
    }
    let mut bxava4: [u8; 32] = Sha256::digest(&b1tj0e).into();
    b1tj0e.zeroize();

    let mut n5ivfd = Zeroizing::new(f2(&bxava4, QX529, 1)?);
    let (y7hr5s, hurj5y) = f5(&n5ivfd)?;
    n5ivfd.zeroize();

    let mut shbrv1: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(5);
    for (v18yg5, jcq1vi) in [QX530, QX531, QX532, QX533, QX534].iter().enumerate() {
        shbrv1.push(Zeroizing::new(f2(&bxava4, jcq1vi, (v18yg5 + 2) as u8)?));
    }

    let mut f6ente = Zeroizing::new(f2(&bxava4, QX535, 7)?);
    if f6ente.len() % 8 != 0 {
        return Err(());
    }
    let mut l27yfh = Vec::new();
    for enxeu4 in f6ente.chunks_exact(8) {
        let mut cjpaw0 = [0u8; 8];
        cjpaw0.copy_from_slice(enxeu4);
        l27yfh.push(u64::from_le_bytes(cjpaw0));
    }
    f6ente.zeroize();
    bxava4.zeroize();

    let (nb1vjp, samyl1) = ml_kem_1024::KG::try_keygen_with_rng(&mut OsRng).map_err(|_| ())?;
    let w8vlsc = nb1vjp.into_bytes();
    let x1obz7 = ml_kem_1024::EncapsKey::try_from_bytes(w8vlsc).map_err(|_| ())?;
    let (yabnfx, utjqlv) = x1obz7.try_encaps_with_rng(&mut OsRng).map_err(|_| ())?;
    let z4f45c = samyl1.try_decaps(&utjqlv).map_err(|_| ())?;
    if yabnfx != z4f45c {
        return Err(());
    }
    let mut ghxmay = z4f45c.into_bytes();
    let mut q3xqjb = [0u8; 32];
    getrandom::getrandom(&mut q3xqjb).map_err(|_| ())?;
    let mut ljt5nw = Sha256::new();
    ljt5nw.update(ghxmay);
    ljt5nw.update(&q3xqjb);
    ljt5nw.update([0x5a, 0xa5]);
    let uzcyrz: [u8; 32] = ljt5nw.finalize().into();
    ghxmay.zeroize();
    q3xqjb.zeroize();

    let fpwon5 = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&uzcyrz));
    let mut ouc1dr = Vec::with_capacity(shbrv1.len());
    for (v18yg5, ojywqy) in shbrv1.iter().enumerate() {
        let mut zfmw8f = [0u8; 12];
        getrandom::getrandom(&mut zfmw8f).map_err(|_| ())?;
        let wlt0zk = 0xa0u8.wrapping_add(v18yg5 as u8);
        let i9r0ul = fpwon5
            .encrypt(Nonce::from_slice(&zfmw8f), Payload { msg: &ojywqy[..], aad: &[wlt0zk] })
            .map_err(|_| ())?;
        ouc1dr.push(Z2 { nqz6vx: zfmw8f, rgl6ki: i9r0ul, ug02i4: wlt0zk });
    }

    Ok(Z7 { awhthp: y7hr5s, g0u5hq: hurj5y, a3s0b7: ouc1dr, tjopdo: uzcyrz, x9vwcs: l27yfh })
}

pub fn f7() -> Result<(), ()> {
    if Z9.get().is_some() {
        return Ok(());
    }
    let yzkecr = f6()?;
    let _ = Z9.set(yzkecr);
    Ok(())
}

pub fn f8(xjqjdc: u16) -> &'static str {
    let hl2era = match Z9.get() {
        Some(fwoe5h) => fwoe5h,
        None => return "",
    };
    let (zhs8gq, jcq1vi) = match hl2era.g0u5hq.get(xjqjdc as usize) {
        Some(ajlfqi) => *ajlfqi,
        None => return "",
    };
    std::str::from_utf8(&hl2era.awhthp[zhs8gq as usize..jcq1vi as usize]).unwrap_or("")
}

pub fn f9(xjqjdc: u16) -> &'static [u8] {
    let hl2era = match Z9.get() {
        Some(fwoe5h) => fwoe5h,
        None => return &[],
    };
    let (zhs8gq, jcq1vi) = match hl2era.g0u5hq.get(xjqjdc as usize) {
        Some(ajlfqi) => *ajlfqi,
        None => return &[],
    };
    &hl2era.awhthp[zhs8gq as usize..jcq1vi as usize + 1]
}

pub fn f10(v18yg5: usize) -> u64 {
    Z9.get().and_then(|fwoe5h| fwoe5h.x9vwcs.get(v18yg5).copied()).unwrap_or(0)
}

fn f11(fwoe5h: &str) -> Option<usize> {
    let jcq1vi = fwoe5h.as_bytes();
    let mut v18yg5 = 0usize;
    while v18yg5 + 1 < jcq1vi.len() {
        if jcq1vi[v18yg5] == b'{' && jcq1vi[v18yg5 + 1] == b'}' {
            return Some(v18yg5);
        }
        v18yg5 += 1;
    }
    None
}

pub fn f12(xjqjdc: u16, g57nxo: &[&dyn Display]) -> String {
    let wlt0zk = f8(xjqjdc);
    let mut nq569t = String::with_capacity(wlt0zk.len() + g57nxo.len() * 8);
    let mut tsgwj3 = wlt0zk;
    let mut v18yg5 = 0usize;
    while let Some(ojywqy) = f11(tsgwj3) {
        nq569t.push_str(&tsgwj3[..ojywqy]);
        if let Some(zhs8gq) = g57nxo.get(v18yg5) {
            let _ = write!(nq569t, "{}", zhs8gq);
        }
        v18yg5 += 1;
        tsgwj3 = &tsgwj3[ojywqy + 2..];
    }
    nq569t.push_str(tsgwj3);
    nq569t
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn f13(xjqjdc: u16, g57nxo: &[&dyn Display]) {
    let gzsa8l = f12(xjqjdc, g57nxo);
    println!("{}", gzsa8l);
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn f14(xjqjdc: u16, g57nxo: &[&dyn Display]) {
    let gzsa8l = f12(xjqjdc, g57nxo);
    eprintln!("{}", gzsa8l);
}

pub fn f15(fppcxl: usize) -> Result<Zeroizing<Vec<u8>>, ()> {
    let hl2era = Z9.get().ok_or(())?;
    let jygrpe = hl2era.a3s0b7.get(fppcxl).ok_or(())?;
    let i9r0ul = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&hl2era.tjopdo));
    let ojywqy = i9r0ul
        .decrypt(Nonce::from_slice(&jygrpe.nqz6vx), Payload { msg: &jygrpe.rgl6ki, aad: &[jygrpe.ug02i4] })
        .map_err(|_| ())?;
    Ok(Zeroizing::new(ojywqy))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t1() {
        f7().unwrap();
        assert!(!f8(crate::s!(KCGWT5SA)).is_empty());
        assert_eq!(f9(crate::s!(KCGWT5SA)).last(), Some(&0));
        let a9p4xd = f8(crate::s!(KXHJJ66S));
        let fwoe5h = f12(crate::s!(KXHJJ66S), &[&"b", &true, &7u64]);
        let f8r2yk = a9p4xd
            .replacen("{}", "b", 1)
            .replacen("{}", "true", 1)
            .replacen("{}", "7", 1);
        assert_eq!(fwoe5h, f8r2yk);
        assert!(!fwoe5h.contains("{}"));
        assert!((1024..=65535).contains(&f10(0)));
        assert_eq!(f8(9999), "");
    }

    #[test]
    fn t2() {
        f7().unwrap();
        let wb7ekq = f4();
        assert!(f3(&wb7ekq, &QM110, &QM111));
        let mut cfajt6 = QM111;
        cfajt6[0] ^= 1;
        assert!(!f3(&wb7ekq, &QM110, &cfajt6));
        let mut yqkyd2 = wb7ekq;
        yqkyd2[0] ^= 1;
        assert!(!f3(&yqkyd2, &QM110, &QM111));
        assert!(f2(&[0u8; 32], QX529, 1).is_err());
        let g0mbaa = [0u8; 32];
        assert!(f2(&g0mbaa, QX529, 2).is_err());
        let mut ytcthg = QM110;
        ytcthg[0] ^= 1;
        assert!(!f3(&wb7ekq, &ytcthg, &QM111));
    }

    #[test]
    fn t3() {
        let (nb1vjp, samyl1) = ml_kem_1024::KG::try_keygen_with_rng(&mut OsRng).unwrap();
        let encf9j = nb1vjp.into_bytes();
        let x1obz7 = ml_kem_1024::EncapsKey::try_from_bytes(encf9j).unwrap();
        let (s8kb86, utjqlv) = x1obz7.try_encaps_with_rng(&mut OsRng).unwrap();
        let x5zt0w = samyl1.try_decaps(&utjqlv).unwrap();
        assert_eq!(s8kb86, x5zt0w);
    }

    #[test]
    fn t4() {
        f7().unwrap();
        for v18yg5 in 0..5usize {
            assert!(f15(v18yg5).is_ok());
        }
        assert!(f15(5).is_err());
        assert!(f15(0).unwrap().len() > 16);
    }
}
