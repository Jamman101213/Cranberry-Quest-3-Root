type T0 = for<'a> fn(&mut T1<'a>) -> Result<(), ()>;

pub const V0: usize = 0;
pub const V1: usize = 1;
pub const V2: usize = 2;
pub const V3: usize = 3;
pub const V4: usize = 4;

struct T1<'a> {
    brq2rj: &'a [u8],
    ft9lxc: &'a [u8],
    rfh9ej: usize,
    eoxjn4: Vec<u64>,
    xcr4pf: [u64; 16],
    q3thic: &'a [u64],
    nyz541: Vec<u64>,
    v9d2ht: bool,
    dkjk0u: bool,
    ctvuy6: bool,
}

impl<'a> T1<'a> {
    fn f0(&self, tnlog9: usize) -> Result<u8, ()> {
        let hco9q0 = *self.ft9lxc.get(tnlog9).ok_or(())?;
        let vjnxs1 = self.brq2rj[tnlog9 & 15];
        Ok(hco9q0 ^ vjnxs1 ^ ((tnlog9 as u8).wrapping_mul(0x1d)))
    }

    fn f1(&mut self) -> Result<u8, ()> {
        let tnlog9 = self.rfh9ej;
        let xw3nm2 = self.f0(tnlog9)?;
        self.rfh9ej += 1;
        Ok(xw3nm2)
    }

    fn f2(&mut self) -> Result<u32, ()> {
        let mut xw3nm2 = [0u8; 4];
        for tnlog9 in 0..4 {
            xw3nm2[tnlog9] = self.f1()?;
        }
        Ok(u32::from_le_bytes(xw3nm2))
    }

    fn f3(&mut self) -> Result<u64, ()> {
        let mut xw3nm2 = [0u8; 8];
        for tnlog9 in 0..8 {
            xw3nm2[tnlog9] = self.f1()?;
        }
        Ok(u64::from_le_bytes(xw3nm2))
    }

    fn f4(&mut self, t1lkuh: u64) -> Result<(), ()> {
        if self.eoxjn4.len() >= 512 {
            return Err(());
        }
        self.eoxjn4.push(t1lkuh);
        Ok(())
    }

    fn f5(&mut self) -> Result<u64, ()> {
        self.eoxjn4.pop().ok_or(())
    }

    fn f6(&mut self) -> Result<(u64, u64), ()> {
        let xw3nm2 = self.f5()?;
        let geq5kl = self.f5()?;
        Ok((geq5kl, xw3nm2))
    }
}

fn f7(lweejt: &mut T1, fp6mxt: u32) -> Result<(), ()> {
    let qxgytq = fp6mxt as usize;
    if qxgytq > lweejt.ft9lxc.len() {
        return Err(());
    }
    lweejt.rfh9ej = qxgytq;
    Ok(())
}

fn h0(lweejt: &mut T1) -> Result<(), ()> {
    let t1lkuh = lweejt.f3()?;
    lweejt.f4(t1lkuh)
}
fn h1(lweejt: &mut T1) -> Result<(), ()> {
    let _ = lweejt.f5()?;
    Ok(())
}
fn h2(lweejt: &mut T1) -> Result<(), ()> {
    let t1lkuh = *lweejt.eoxjn4.last().ok_or(())?;
    lweejt.f4(t1lkuh)
}
fn h3(lweejt: &mut T1) -> Result<(), ()> {
    let (geq5kl, xw3nm2) = lweejt.f6()?;
    lweejt.f4(xw3nm2)?;
    lweejt.f4(geq5kl)
}
fn h4(lweejt: &mut T1) -> Result<(), ()> {
    let (geq5kl, xw3nm2) = lweejt.f6()?;
    lweejt.f4(geq5kl.wrapping_add(xw3nm2))
}
fn h5(lweejt: &mut T1) -> Result<(), ()> {
    let (geq5kl, xw3nm2) = lweejt.f6()?;
    lweejt.f4(geq5kl.wrapping_sub(xw3nm2))
}
fn h6(lweejt: &mut T1) -> Result<(), ()> {
    let (geq5kl, xw3nm2) = lweejt.f6()?;
    lweejt.f4(geq5kl.wrapping_mul(xw3nm2))
}
fn h7(lweejt: &mut T1) -> Result<(), ()> {
    let (geq5kl, xw3nm2) = lweejt.f6()?;
    lweejt.f4(geq5kl ^ xw3nm2)
}
fn h8(lweejt: &mut T1) -> Result<(), ()> {
    let (geq5kl, xw3nm2) = lweejt.f6()?;
    lweejt.f4(geq5kl & xw3nm2)
}
fn h9(lweejt: &mut T1) -> Result<(), ()> {
    let (geq5kl, xw3nm2) = lweejt.f6()?;
    lweejt.f4(geq5kl | xw3nm2)
}
fn h10(lweejt: &mut T1) -> Result<(), ()> {
    let (geq5kl, xw3nm2) = lweejt.f6()?;
    lweejt.f4(geq5kl.wrapping_shl((xw3nm2 & 63) as u32))
}
fn h11(lweejt: &mut T1) -> Result<(), ()> {
    let (geq5kl, xw3nm2) = lweejt.f6()?;
    lweejt.f4(geq5kl.wrapping_shr((xw3nm2 & 63) as u32))
}
fn h12(lweejt: &mut T1) -> Result<(), ()> {
    let geq5kl = lweejt.f5()?;
    lweejt.f4(!geq5kl)
}
fn h13(lweejt: &mut T1) -> Result<(), ()> {
    let (geq5kl, xw3nm2) = lweejt.f6()?;
    lweejt.dkjk0u = geq5kl == xw3nm2;
    lweejt.v9d2ht = geq5kl < xw3nm2;
    Ok(())
}
fn h14(lweejt: &mut T1) -> Result<(), ()> {
    let fp6mxt = lweejt.f2()?;
    f7(lweejt, fp6mxt)
}
fn h15(lweejt: &mut T1) -> Result<(), ()> {
    let fp6mxt = lweejt.f2()?;
    let geq5kl = lweejt.f5()?;
    if geq5kl == 0 { f7(lweejt, fp6mxt) } else { Ok(()) }
}
fn h16(lweejt: &mut T1) -> Result<(), ()> {
    let fp6mxt = lweejt.f2()?;
    let geq5kl = lweejt.f5()?;
    if geq5kl != 0 { f7(lweejt, fp6mxt) } else { Ok(()) }
}
fn h17(lweejt: &mut T1) -> Result<(), ()> {
    let fp6mxt = lweejt.f2()?;
    if lweejt.dkjk0u { f7(lweejt, fp6mxt) } else { Ok(()) }
}
fn h18(lweejt: &mut T1) -> Result<(), ()> {
    let fp6mxt = lweejt.f2()?;
    if !lweejt.dkjk0u { f7(lweejt, fp6mxt) } else { Ok(()) }
}
fn h19(lweejt: &mut T1) -> Result<(), ()> {
    let fp6mxt = lweejt.f2()?;
    if lweejt.v9d2ht { f7(lweejt, fp6mxt) } else { Ok(()) }
}
fn h20(lweejt: &mut T1) -> Result<(), ()> {
    let fp6mxt = lweejt.f2()?;
    if !lweejt.v9d2ht { f7(lweejt, fp6mxt) } else { Ok(()) }
}
fn h21(lweejt: &mut T1) -> Result<(), ()> {
    let xqqikr = lweejt.f1()? as usize;
    if xqqikr >= 16 { return Err(()); }
    lweejt.f4(lweejt.xcr4pf[xqqikr])
}
fn h22(lweejt: &mut T1) -> Result<(), ()> {
    let xqqikr = lweejt.f1()? as usize;
    if xqqikr >= 16 { return Err(()); }
    let geq5kl = lweejt.f5()?;
    lweejt.xcr4pf[xqqikr] = geq5kl;
    Ok(())
}
fn h23(lweejt: &mut T1) -> Result<(), ()> {
    let tnlog9 = lweejt.f5()?;
    let t1lkuh = if tnlog9 < lweejt.q3thic.len() as u64 { lweejt.q3thic[tnlog9 as usize] } else { 0 };
    lweejt.f4(t1lkuh)
}
fn h24(lweejt: &mut T1) -> Result<(), ()> {
    let gxoy8o = lweejt.q3thic.len() as u64;
    lweejt.f4(gxoy8o)
}
fn h25(lweejt: &mut T1) -> Result<(), ()> {
    let geq5kl = lweejt.f5()?;
    if lweejt.nyz541.len() >= 64 { return Err(()); }
    lweejt.nyz541.push(geq5kl);
    Ok(())
}
fn h26(lweejt: &mut T1) -> Result<(), ()> {
    lweejt.ctvuy6 = true;
    Ok(())
}

const T2: [T0; 27] = [
    h2, h7, h15, h1, h11, h22, h17, h4, h20,
    h9, h25, h13, h26, h19, h6, h24, h16, h10,
    h23, h3, h12, h18, h5, h21, h14, h0, h8,
];

fn f8(fp6mxt: u8) -> Option<usize> {
    match fp6mxt {
        0x18 => Some(12),
        0x2a => Some(3),
        0x9d => Some(25),
        0x71 => Some(0),
        0xf3 => Some(19),
        0x4c => Some(7),
        0xe8 => Some(22),
        0x16 => Some(14),
        0xb5 => Some(1),
        0x63 => Some(26),
        0xd0 => Some(9),
        0x87 => Some(17),
        0x39 => Some(4),
        0xae => Some(20),
        0x52 => Some(11),
        0x0b => Some(24),
        0xca => Some(2),
        0x3d => Some(16),
        0x95 => Some(6),
        0xf1 => Some(21),
        0x28 => Some(13),
        0x67 => Some(8),
        0x7e => Some(23),
        0xc3 => Some(5),
        0x14 => Some(18),
        0xa1 => Some(15),
        0x5a => Some(10),
        _ => None,
    }
}

pub fn f9(zqbxrz: usize, uzh0bn: &[u64]) -> Result<Vec<u64>, ()> {
    let sq2i9v = crate::q7k::f15(zqbxrz)?;
    if sq2i9v.len() < 17 {
        return Err(());
    }
    let bqipga = &sq2i9v[..16];
    let svlww4 = &sq2i9v[16..];
    let mut lweejt = T1 {
        brq2rj: bqipga,
        ft9lxc: svlww4,
        rfh9ej: 0,
        eoxjn4: Vec::with_capacity(32),
        xcr4pf: [0u64; 16],
        q3thic: uzh0bn,
        nyz541: Vec::with_capacity(8),
        v9d2ht: false,
        dkjk0u: false,
        ctvuy6: false,
    };
    let mut od9mj8 = 0usize;
    while !lweejt.ctvuy6 {
        if lweejt.rfh9ej >= lweejt.ft9lxc.len() {
            return Err(());
        }
        od9mj8 += 1;
        if od9mj8 > 2_000_000 {
            return Err(());
        }
        let fp6mxt = lweejt.f1()?;
        let gl6eq1 = f8(fp6mxt).ok_or(())?;
        T2[gl6eq1](&mut lweejt)?;
    }
    Ok(lweejt.nyz541)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn ohruik(s7g7dl: &[(u64, u64)]) -> Vec<u64> {
        let mut v = Vec::new();
        for (eyp9j3, uckgwl) in s7g7dl {
            v.push(*eyp9j3);
            v.push(*uckgwl);
        }
        v
    }

    fn u100h2(v6nt34: u64) -> Vec<u64> {
        f9(V3, &[v6nt34]).unwrap()
    }

    #[test]
    fn t0() {
        crate::q7k::f7().unwrap();
        let wzp4r8 = 0x20_0000u64;
        let b4k9x2 = u100h2(wzp4r8);
        assert_eq!(b4k9x2.len(), 12);
        assert_eq!(&b4k9x2[..2], &[1, wzp4r8]);
        assert_eq!(f9(V2, &[b4k9x2[2]]).unwrap(), b4k9x2);
        for v6nt34 in [0x13_7480_0000u64, 0x20_0000, 0, 1, 0x3f12_3456_7890, 0x3eff_e000_0000] {
            let lyycch = u100h2(v6nt34);
            assert_eq!(lyycch.len(), 12);
            assert_eq!(lyycch[1], v6nt34);
            let atmgw6 = f9(V2, &[lyycch[2]]).unwrap();
            assert_eq!(atmgw6, lyycch);
        }
    }

    #[test]
    fn t1() {
        crate::q7k::f7().unwrap();
        let bporso = 0xffff_ffc0_0010_0000u64;
        let uzh0bn = ohruik(&[(1, 0), (3, 0), (4, bporso), (5, 0), (2, 0), (3, 0), (4, 0x2222), (5, 0), (6, 0)]);
        assert_eq!(f9(V0, &uzh0bn).unwrap(), vec![bporso]);
        let f67hn4 = ohruik(&[(1, 0), (3, 0), (4, 0x3333), (6, 0)]);
        assert_eq!(f9(V0, &f67hn4).unwrap(), vec![0x3333]);
        let kvdaeu = ohruik(&[(1, 0), (4, 0x4444), (5, 0), (1, 0), (4, 0x5555), (5, 0), (6, 0)]);
        assert_eq!(f9(V0, &kvdaeu).unwrap(), vec![0]);
        let ygubx3 = ohruik(&[(3, 0), (4, 0x7777), (5, 0), (6, 0)]);
        assert_eq!(f9(V0, &ygubx3).unwrap(), vec![0]);
    }

    #[test]
    fn t2() {
        crate::q7k::f7().unwrap();
        let s8ihry = 0xffff_ff84_2210_0000u64;
        let a3bpe9 = 0xffff_ff82_0400_0b80u64;
        let uzh0bn = ohruik(&[(1, 0), (3, s8ihry), (4, s8ihry), (5, a3bpe9), (6, 0), (7, 0)]);
        assert_eq!(f9(V1, &uzh0bn).unwrap(), vec![1, s8ihry, s8ihry, a3bpe9]);
        let f67hn4 = ohruik(&[(1, 0), (3, s8ihry), (4, s8ihry + 1), (5, a3bpe9), (6, 0), (7, 0)]);
        assert_eq!(f9(V1, &f67hn4).unwrap(), vec![0, 0, 0, 0]);
        let kvdaeu = ohruik(&[(1, 0), (3, s8ihry), (4, s8ihry), (5, a3bpe9), (7, 0)]);
        assert_eq!(f9(V1, &kvdaeu).unwrap(), vec![1, s8ihry, s8ihry, a3bpe9]);
        let ygubx3 = ohruik(&[(2, 0), (3, s8ihry), (4, s8ihry), (5, a3bpe9), (7, 0)]);
        assert_eq!(f9(V1, &ygubx3).unwrap(), vec![0, 0, 0, 0]);
    }

    #[test]
    fn t3() {
        crate::q7k::f7().unwrap();
        let f98w2q = 0xffff_ff80_0400_0000u64;
        let z4ow5g = 3u64;
        let a3bpe9 = f98w2q + z4ow5g * crate::q7k::f10(3);
        let dijtb3 = 0xffff_ff84_2210_0000u64;
        let lyycch = f9(V4, &[dijtb3, dijtb3, a3bpe9, z4ow5g]).unwrap();
        assert_eq!(lyycch, vec![1, f98w2q]);
        assert_eq!(f9(V4, &[dijtb3, dijtb3 + 1, a3bpe9, z4ow5g]).unwrap()[0], 0);
        assert_eq!(f9(V4, &[dijtb3, dijtb3, a3bpe9, z4ow5g + 1]).unwrap()[0], 0);
        assert_eq!(f9(V4, &[0, 0, a3bpe9, z4ow5g]).unwrap()[0], 0);
    }
}
