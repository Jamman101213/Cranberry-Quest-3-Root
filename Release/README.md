# Hardened Release Tree

This directory is a self-contained, hardened build and run tree for the one-click
Quest 3 and Quest 3S flows. It keeps the original runtime behavior, CLI
argument layout, host log contract, and payload assets, while replacing readable
source structure with randomized identifiers, encrypted strings and
configuration, a private bytecode VM, a flattened state machine, and
authenticated runtime data.

The Quest 3 (`eureka`) target stays in the top-level `Release/` tree, and the
Quest 3S (`panther`) port lives in a separate `Release/quest3s/` tree with its
own crate, payload copy, and executable. The Quest 3 executable is unchanged.

All work in this tree is additive: nothing outside `Release/` is modified by
the build or verification scripts. The upstream advisory identifier and its
marker bytes are absent from all authored files and from the compiled binaries;
the verifier checks for both using patterns assembled from numeric character
codes and byte values.

## Layout

```text
Release/
  Cargo.toml, Cargo.lock        pinned Quest 3 dependency set and release profile
  .cargo/config.toml            aarch64 linker flags for the Quest 3 release build
  build.ps1                     builds/tests both crates, strips, pins hashes, verifies
  verify.py                     dual-target ELF, disassembly, and content verifier
  README.md                     this document
  README.txt                    packaged quick-start for the zip root
  .gitignore                    ignores Cargo build output and Python cache
  src/                          Quest 3 (eureka) host-tested Rust crate
    main.rs                     module wiring and fail-closed entry point
    q7b.rs                      encrypted vault blobs, manifest keys, s! index macro
    q7k.rs                      vault open, AEAD, ML-KEM, ML-DSA, config access
    q7v.rs                      private stack VM and five bytecode programs
    q7x.rs                      flattened state machine, parsers, Linux FFI, driver
  quest3s/                      Quest 3S (panther) port, kept separate
    Cargo.toml, Cargo.lock      pinned dependency set and release profile
    .cargo/config.toml          aarch64 linker flags for the Quest 3S build
    src/                        same crate structure; q7b.rs has Quest 3S data
    payload/                    byte-identical copy of the hardened payload
    out/wq7x_run                stripped Quest 3S aarch64 release executable
  host/cranberry_oneclick.ps1   dual-device host workflow with auto-detection
  ROOT.bat                      packaged launcher with absolute PowerShell fallback
  platform-tools/               bundled Windows ADB runtime and its notice
  payload/                      cleaned Quest 3 scripts and 8 binary assets
  out/wq7x_run                  stripped Quest 3 aarch64 release executable
  out/verification-report.json  machine-readable verifier output for both targets
```

## Behavior and Safety Contract

The release preserves the original workflow contract for both supported
profiles:

- The run is runtime-only. The host script writes only under `/data`,
  `/data/local/tmp`, `/data/adb`, and tmpfs. It does not format, flash, remount,
  or write partitions or block devices.
- The host script auto-detects the headset from `ro.product.device`, kernel,
  and incremental build. Quest 3 is `eureka` on build `53145330044500520`;
  Quest 3S is `panther` on build `4183210031400610`; both profiles pin kernel
  `5.10.252-ge3ce31dc3774` and their own `StaticCtype` value. If detection is
  inconclusive or mismatched, the host asks interactively which headset to root
  (1 for Quest 3, 2 for Quest 3S). After selection it still refuses any
  codename, kernel, or build that does not match the selected profile rather
  than guessing addresses. The Quest 3 profile uses `out/wq7x_run` and
  `payload/`; the Quest 3S profile uses `quest3s/out/wq7x_run` and
  `quest3s/payload/` and appends the derived slide as the exploit's 18th
  argument.
- Both profiles require a fresh boot in enforcing mode, permit one probe and up
  to three exploit attempts per boot, refuse to run if a previous exploit
  attempt is recorded for the current boot, and use a host lock so two host
  runs cannot race. Only clean stage-1 misses (no stage-1 hit or leak, payload
  not started, SELinux still Enforcing) are retried automatically; a stage-1
  hit followed by any failure, a stage-2 or payload failure, or a third miss
  stops the run and requires a reboot.
- SELinux is expected to end `Permissive` with raw value `0`. The host verifies
  that final state from the payload bridge and never switches SELinux back to
  enforcing mode. The device safety package is left installed and untouched.
- The on-device runtime still emits the log markers required by the host
  workflow. Those marker strings live only inside encrypted vault blobs in the
  compiled executables, not as plaintext in source, standalone constants, or
  printable `.rodata` strings.
- Staged files and the installed manager APK are checked by hash.
  `filterprobe2` and the bundled `HorizonX-Magisk.apk` are pinned by SHA-256 in
  both the host script and the verifier; the host also compares remote
  `sha256sum` output for all 13 staged files. The Quest 3S payload directory is
  a byte-identical copy of the hardened payload used by Quest 3. The manager is
  rebranded as `HorizonX Magisk` with package `com.horizonx.magisk`; existing
  Magisk manager packages (official, forks, old Singularity builds, and the
  target package itself) are force-uninstalled before the bundled APK is always
  installed. `com.jamman.devicesafety` is explicitly excluded and is never
  uninstalled.
- The runtime bridges `/debug_ramdisk` into isolated zygote and app mount
  namespaces with a private bind of the live Magisk tmpfs, never a shared or
  persistent mount. App processes forked from zygote can then open Magisk's
  daemon socket, so the manager's Superuser and Modules tabs stay enabled and
  app-UID `su --mount-master` works. The temporary helper mount under
  `/system/bin` is removed after each bridge installation, leaving only the
  private per-zygote binds. The host requires `debug_ramdisk_bridge=ok`,
  `debug_ramdisk_privacy=ok`, `zygote_socket=yes`, and
  `zygote_app_su_mount_master=0` with `_rc=0` in `session.log`.
- The Superuser screen has a `REFRESH` button at the top of the app list to
  reload installed apps without restarting the manager. The manager also retries
  root-shell setup when the initial probe times out or is denied, instead of
  latching an empty list until the app is restarted.
- The helper binary `filterprobe2` is staged on device under the neutral name
  `wq7x_kprobe`; the exploit is built as `wq7x_run`. The host logs the existing
  probe process name and stage markers expected by the workflow.
- Unmodified third-party payload binaries keep their original bytes so hashes
  and APK integrity remain intact. Some of those binaries contain an unrelated
  three-letter advisory-prefix sequence inside upstream symbol names or
  compressed data. The verifier therefore checks the full advisory identifier,
  its numeric component, and its marker bytes in opaque payload files, while
  authored text files are checked strictly for the advisory prefix itself.
- `verify.py` assembles all forbidden search patterns from character codes or
  bytes, so the verifier does not put a literal identifier into the tree.

## Build

Prerequisites:

- Windows PowerShell 5.1 or PowerShell 7.
- Stable Rust with the host toolchain and the musl target
  `aarch64-unknown-linux-musl` (`rustup target add aarch64-unknown-linux-musl`).
  The build uses `rust-lld.exe` and `rust-objcopy.exe` from the active
  toolchain's `lib/rustlib/<host>/bin` directory.
- Python 3 for `verify.py`, with `capstone` and `pyelftools` installed.

From `Release/`:

```powershell
.\build.ps1
```

`build.ps1` performs these steps in order for each target:

1. Runs `cargo test --locked` for the host target with no cross-compile flags
   (17 tests in the Quest 3 crate, 17 in the Quest 3S crate).
2. Adds the cross-only linker and path-remapping flags as an encoded
   `CARGO_ENCODED_RUSTFLAGS` value, then runs
   `cargo build --locked --release --target aarch64-unknown-linux-musl`.
3. Copies `target/aarch64-unknown-linux-musl/release/wq7x_run` to the target's
   `out/wq7x_run` and removes the `.comment` section with `rust-objcopy.exe`.
4. Compares the resulting SHA-256 against the pinned hash for that target.
5. After both targets build, runs `verify.py` against both executables and
   payload trees and writes `out/verification-report.json`.

Useful variants:

```powershell
.\build.ps1 -SkipVerify          # tests and cross builds only
cargo test --locked              # Quest 3 host unit tests (17 tests)
cargo test --manifest-path quest3s\Cargo.toml --locked  # Quest 3S tests (17)
python .\verify.py               # verify both targets (62 checks)
```

Current build output:

```text
out/wq7x_run (Quest 3)
  size:    648,224 bytes
  sha256:  ed7e56f8928691ae8f89f9a7a037bc4071b51725e641394f66070bb1c59ceeec
  format:  ELF64 little-endian AArch64 ET_EXEC, static, stripped
quest3s/out/wq7x_run (Quest 3S)
  size:    648,208 bytes
  sha256:  c683693822cb29bf92e47e58ceee91f08a2b578dce29b9479cbcfe80b506fb7b
  format:  ELF64 little-endian AArch64 ET_EXEC, static, stripped
```

Each crate pins the release profile and dependency versions; each
`.cargo/config.toml` sets `rust-lld.exe` and the linker flags for the musl
target. The host test step does not inherit the encoded cross-only flags, which
keeps the MSVC host linker working.

## Test Coverage

`cargo test --locked` runs 17 host unit tests in each crate (34 total):

- `q7k::tests` exercises vault startup, config access, format-string expansion,
  manifest signature verification and tamper rejection, AEAD rejection on wrong
  keys/AAD, ML-KEM-1024 encapsulation/decapsulation round trip, and decryption
  of all five VM blobs. In the Quest 3S crate this also verifies its own fresh
  ML-DSA-87 public key and signature over the Quest 3S manifest digest.
- `q7v::tests` exercises the VM log-parser program, warning-probe parser,
  derived-address programs, cross-consistency between the two derivation
  paths, and rejection of invalid or misaligned inputs.
- `q7x::tests` exercises hex parsing, UUID validation, boot log parsing, probe
  log parsing, derived range checks, state-machine handlers, and struct layout
  assumptions.

Tests use synthetic addresses, synthetic UUIDs, and inputs produced by the VM
itself; no real boot ID, real static kernel layout, or device-specific fixture
is embedded in the source.

`verify.py` runs 62 checks and records the result in
`out/verification-report.json`:

- Shared checks (4): authored text clean across the whole tree; payload trees
  byte-identical across both targets; host script present; host script paths,
  naming, selector, and prompt anchors present.
- Per-target checks (29 for Quest 3, 29 for Quest 3S): 4 payload checks
  (required assets present, payload files free of full identifier/number/marker
  bytes, pinned SHA-256 values for `filterprobe2` and `HorizonX-Magisk.apk`);
  1 host-profile anchor check (ordered codename, build, `StaticCtype`,
  exploit-args, and slide-append settings for that profile); and 24 executable
  checks.
- Executable checks (24 per target): pinned binary SHA-256; ELF AArch64 ELF64
  little-endian executable, static with no interpreter or dynamic segment,
  RELRO and non-executable stack, no symbol table, no debug sections, no
  `.comment`, entry point inside `.text`, and expected sections; raw scans for
  zero advisory prefix, number, or full identifier bytes, zero marker bytes or
  marker hex, zero neutral marker base, zero sensitive static tokens, zero
  kernel-high constant dword pattern, and zero build-home, registry,
  repository-name, or user-name path probes; disassembly and dispatch checks
  for each target's 781 `.eh_frame` functions, instruction volume, 27-entry VM
  handler table, 9-entry state table, table dispatch evidence, VM decoder
  jump-table branch, indirect flow counts, and counter/trap instruction
  presence.

## Runtime Staging

Run from a normal PowerShell prompt:

```powershell
.\host\cranberry_oneclick.ps1 -Serial <device-serial>
```

`-Serial` defaults to `$env:ANDROID_SERIAL`, then to the single online ADB
device. With several online devices, the host auto-selects only when exactly
one reports a supported codename (`eureka` or `panther`); otherwise pass
`-Serial <serial>`. The host prefers the bundled `platform-tools\adb.exe` next
to the Release directory, then falls back to `ANDROID_HOME` /
`ANDROID_SDK_ROOT` (including the default `%LOCALAPPDATA%\Android\Sdk` location)
and then to `PATH`; no user-specific or fixed drive path is embedded.

After the initial device checks, the host auto-detects Quest 3 (`eureka`,
build `53145330044500520`) or Quest 3S (`panther`, build `4183210031400610`)
only when codename, kernel, and build all match one profile. If detection is
inconclusive or mismatched, it prompts for `1` (Quest 3) or `2` (Quest 3S);
after selection it still refuses any codename, kernel, or build that does not
match that profile. `-PayloadDir` defaults to `Release/payload` for Quest 3 or
`Release/quest3s/payload` for Quest 3S; `-ExploitPath` defaults to
`Release/out/wq7x_run` for Quest 3 or `Release/quest3s/out/wq7x_run` for
Quest 3S. The host script batches device interactions: initial checks, one
`adb push --sync` for the 12 payload assets plus the selected exploit, one
probe call with kernel-log tail, up to three exploit launch/wait/log calls (one
per attempt), one root verification call, and one multi-file pull.

No separate Android SDK or platform-tools installation is required: the
package ships `platform-tools\adb.exe` with `AdbWinApi.dll`,
`AdbWinUsbApi.dll`, the upstream `NOTICE.txt`, and `source.properties`. Only
the ADB runtime is bundled; unrelated tools such as `fastboot.exe` are not
included. `ROOT.bat` launches PowerShell from its absolute system path when
available so a stripped `PATH` does not cause a `powershell.exe` lookup
failure.

Before the probe starts, the host waits for an online ADB device and retries
transient ADB failures up to five attempts (1.5 s apart). Staging is idempotent
so a retried push or staging shell call is safe. This host-side retry applies
only before the probe: once the probe has started, a failed ADB call stops the
run rather than repeating the probe or exploit call.

Before the probe, and again before every exploit attempt, the host sends
`input keyevent 223` (sleep) and polls `dumpsys power` for
`mWakefulness=Asleep`; ADB remains online. If sleep cannot be confirmed within
the polling window, the host prints a warning and continues. The KASLR probe
runs once per boot. The exploit is launched up to three times on the same boot;
the Quest 3S profile appends the derived slide as the 18th exploit argument.
A miss is retried automatically only when the log is for the current boot,
contains `RECLAIM done` with `enforce_after=1`, ends with `EXPLOIT_RC=0`, has no
stage-1 hit/leak or stage-2/bridge/payload markers, and a follow-up device
check still shows the same boot id, SELinux Enforcing (`raw=1`), no root, and
no running `wq7x_run` or `wq7x_kprobe` process. Any stage-1 hit, stage-2 or
payload failure, unexpected device state, or third miss stops the run and
requires a reboot; the recorded exploit log then blocks another host run on
that boot.

Before staging, the host verifies the helper and manager APK hashes locally,
then verifies all staged hashes on the device before the probe. After the
exploit finishes, it checks the existing bridge, session, capability, root,
and manager markers, confirms SELinux remained permissive, and prints the
final proof. If root is already active, it prints the current proof and exits
without starting another probe or exploit.

## Hardening and Obfuscation

### 1. Build and symbol hardening

The release profile minimizes metadata and code size while enabling whole
program optimization:

```toml
[profile.release]
opt-level = 3
lto = "fat"
codegen-units = 1
panic = "abort"
strip = "symbols"
debug = false
overflow-checks = false
debug-assertions = false
incremental = false
```

`.cargo/config.toml` adds dead-section removal and identical-code folding:

```toml
[target.aarch64-unknown-linux-musl]
linker = "rust-lld.exe"
rustflags = [
    "-C", "linker-flavor=ld.lld",
    "-C", "link-arg=--gc-sections",
    "-C", "link-arg=--icf=all",
]
```

`build.ps1` also passes `--remap-path-prefix` rules so panic locations in the
executable do not contain the local user profile, Cargo home, or registry
directory layout. The resulting binary has no `.symtab`, `.debug_*`, or
`.comment` sections.

### 2. Randomized names and compile-time indirection

All internal functions, types, fields, locals, constants, modules, and tests
have been replaced with short random identifiers. Only standard-library and
dependency APIs, C ABI link names, and the host-required call surface retain
their original spelling. A representative set from the source:

```rust
// main.rs
fn main() {
    if q7k::f7().is_err() {
        std::process::exit(97);
    }
    q7x::mpfr2e();
}
```

```rust
// q7v.rs
pub const V0: usize = 0;
pub const V1: usize = 1;
pub const V2: usize = 2;
pub const V3: usize = 3;
pub const V4: usize = 4;

const T2: [T0; 27] = [
    h2, h7, h15, h1, h11, h22, h17, h4, h20,
    h9, h25, h13, h26, h19, h6, h24, h16, h10,
    h23, h3, h12, h18, h5, h21, h14, h0, h8,
];
```

String keys are resolved through the `s!` macro in `q7b.rs`, which maps random
tokens to numeric indices of entries in the encrypted vault at compile time:

```rust
#[macro_export]
macro_rules! s {
    (KMYC2FLY) => { 0u16 };
    (KVKSUBHC) => { 1u16 };
    (KCGWT5SA) => { 2u16 };
    (KZK6ZRAB) => { 3u16 };
    (KL8LB333) => { 4u16 };
    (KTD66986) => { 5u16 };
    (KHUJSBDS) => { 6u16 };
    // ...
}
```

### 3. Encrypted vault, strings, and configuration

`q7b.rs` stores seven AES-256-GCM ciphertext blobs (5,023 + 529 + 617 + 654 +
640 + 400 + 268 bytes), four 32-byte key shares, and the ML-DSA-87 public key
and signature. At startup `q7k::f6()` verifies the manifest, reconstructs the
data-encryption key, decrypts the blobs, and parses them into:

- 90 NUL-terminated UTF-8 strings (4,995 bytes) addressed by index,
- 5 encrypted VM bytecode programs,
- 30 `u64` configuration values used for ports, offsets, alignment limits,
  syscall numbers, and the state-machine mask.

The Quest 3 crate preserves the original manifest, key shares, public key, and
signature. The Quest 3S crate shares the same hardened source and vault key
shares; only the two configuration bytecode blobs `QX532` and `QX533` differ
(encrypted with the same vault key and per-blob nonces), and its manifest is
signed with a fresh ML-DSA-87 keypair and signature so `f3` remains a real
verification for the Quest 3S manifest rather than a disabled check.

```rust
fn f4() -> [u8; 32] {
    let q4vsu0: [(&[u8], u8); 7] = [
        (QX529, 1), (QX530, 2), (QX531, 3), (QX532, 4),
        (QX533, 5), (QX534, 6), (QX535, 7),
    ];
    let mut ya6zfj = Sha256::new();
    for (jcq1vi, wlt0zk) in q4vsu0 {
        ya6zfj.update([wlt0zk]);
        ya6zfj.update((jcq1vi.len() as u64).to_le_bytes());
        ya6zfj.update(jcq1vi);
    }
    ya6zfj.finalize().into()
}
```

```rust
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
    // ...
}
```

All sensitive constants, log-format templates, paths, offsets, and command
strings live inside those blobs. Code refers to them as indices, for example:

```rust
let vjhc6u = crate::q7k::f8(crate::s!(KHUJSBDS));
let ip78t8 = crate::q7k::f12(crate::s!(KAZG5JZ8), &[&d7jzx7]);
```

Buffers holding decrypted secrets use `Zeroizing` or explicit `zeroize()` calls:
the key-material accumulator, decrypted string/config buffers, ML-KEM shared
secret, and per-run salt are wiped after use. The run-time wrapper key remains
in the process vault until exit because the VM decrypts bytecode lazily.

### 4. Cryptography inventory and limits

Only established crates are used, with exact versions pinned in `Cargo.toml`:

| Purpose | Crate / version | Use |
| --- | --- | --- |
| Authenticated encryption | `aes-gcm 0.10.3` | AES-256-GCM for the 7 static blobs and per-run VM bytecode wrapping; random 96-bit nonces; per-blob AAD bytes 1..7 and `0xa0 + index` |
| Post-quantum KEM | `fips203 0.4.3` | ML-KEM-1024 key generation, encapsulation, and decapsulation in-process per run |
| Post-quantum signature | `fips204 0.4.6` | ML-DSA-87 verification of the 32-byte manifest digest at startup |
| Hashing | `sha2 0.10.9` | Manifest digest, share-derived vault key, and per-run wrapper key derivation |
| Randomness | `getrandom 0.2.17`, `rand_core 0.6.4` | `OsRng` for ML-KEM and fresh nonces/salts for per-run wrapping |
| Secret wiping | `zeroize 1.9.2` | Wipes temporary key material and decrypted buffers |

Per-run VM wrapping is defense-in-depth and randomization, not secrecy:

```rust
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
```

Both sides of ML-KEM-1024 run in the same process, and the derived key stays in
process memory. An analyst can emulate the loader or dump decrypted memory.
The embedded key shares, public key, signature, and ciphertexts are recoverable
from the binary; the scheme raises analysis cost and makes tampering fail
closed, but it is not unbreakable and relies on no secret stored outside the
binary.

### 5. Private bytecode VM

Sensitive logic is compiled into five private stack-VM programs rather than
native Rust functions: `V0` (log parser), `V1` (warning/probe parser), `V2`
(derive addresses from a live value), `V3` (derive addresses from a slide), and
`V4` (leak validation). The VM interpreter in `q7v.rs` has:

- 27 logical opcodes dispatched through a remapped handler index table `T2`,
- a 16-byte XOR key header followed by bytecode body bytes,
- per-byte decoding with a position-dependent mask,
- a 512-entry bounded data stack, 16 registers, argument/output vectors,
  comparison flags, and a 2,000,000-instruction ceiling.

```rust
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
```

Opcodes are mapped through a scattered match before indexing the handler
table:

```rust
fn f8(fp6mxt: u8) -> Option<usize> {
    match fp6mxt {
        0x18 => Some(12),
        0x2a => Some(3),
        0x9d => Some(25),
        0x71 => Some(0),
        // ...
        _ => None,
    }
}

pub fn f9(zqbxrz: usize, uzh0bn: &[u64]) -> Result<Vec<u64>, ()> {
    let sq2i9v = crate::q7k::f15(zqbxrz)?;
    // ...
    while !lweejt.ctvuy6 {
        let fp6mxt = lweejt.f1()?;
        let gl6eq1 = f8(fp6mxt).ok_or(())?;
        T2[gl6eq1](&mut lweejt)?;
    }
    Ok(lweejt.nyz541)
}
```

Callers use thin wrappers so no VM bytecode or opcode constants leak upward:

```rust
fn lrx8bf(zz03p4: u64, scthnd: u64, gi6l49: u64, edypvl: u64) -> Option<u64> {
    let uqt5oc = crate::q7v::f9(crate::q7v::V4, &[zz03p4, scthnd, gi6l49, edypvl]).ok()?;
    if uqt5oc.len() == 2 && uqt5oc[0] != 0 {
        Some(uqt5oc[1])
    } else {
        None
    }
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
```

The interpreter decrypts a program blob on entry, executes it, and wipes the
plaintext copy. The bytecode body is never present in cleartext in the binary.

### 6. Control-flow flattening, opaque predicates, and function indirection

`try_detect_root` is flattened into a nine-handler state machine in `q7x.rs`.
State tokens are XORed with a mask loaded from the encrypted config, handler
functions are reached through a static function-pointer table, and the
transition loop is bounded to 32 iterations:

```rust
type QKVTQ = fn(&QTQCG, &mut QVFUD) -> u64;

#[inline(always)]
fn fdtx5v(qoe4lu: u64) -> u64 {
    qoe4lu ^ (gtoy32(20) & 0xffff_ffff)
}

static QSITZ: [QKVTQ; 9] = [
    d19v8c, blb2ya, nkh2kv, v86uj1, wis7ib, xsffcg, i2ycnw, pfzml0, ehf0qy,
];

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
```

Opaque predicates and mixed arithmetic feed dead or rarely live stores so the
dispatcher is not a simple switch statement. The predicate is always true for
any 64-bit input, but `black_box` blocks constant folding:

```rust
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
```

Function indirection appears in both tables: the 27-entry VM handler table
(`T2`) and the 9-entry state table (`QSITZ`).

### 7. Constant, expression, and sensitive-data obfuscation

Exact kernel offsets, target addresses, and runtime strings are not present as
literal constants in the executable. Code reads config slots through a single
inlined getter and combines them with live values inside the VM:

```rust
#[inline(always)]
fn gtoy32(wzdxus: usize) -> u64 {
    crate::q7k::f10(wzdxus)
}

fn ppki3e(qyrisi: u64) -> u64 {
    (gtoy32(1) & !0xffff_ffff) | (qyrisi & 0xffff_ffff)
}
```

Boundary checks and address arithmetic use wrapping operations, masks, and
range constants rather than named descriptive helpers. Runtime buffer builders
take field offsets from config slots and construct only the values needed for
the current attempt:

```rust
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
```

Time arithmetic is routed through `i128`/`u128` helpers that convert between
monotonic ticks and config-driven nanosecond values, keeping numeric
relationships out of the call sites.

### 8. FFI and runtime hardening

Linux FFI calls are declared with scrambled Rust names bound to the real C
symbols through `#[link_name]`. This keeps ABI compatibility and binary
behavior while avoiding descriptive internal identifiers in the source:

```rust
extern "C" {
    #[link_name = "socket"]
    fn x1l0m2(e7a1: J4K1, e7a2: J4K1, e7a3: J4K1) -> J4K1;
    #[link_name = "bind"]
    fn x1b3n4(e7b1: J4K1, e7b2: *const R8P2M, e7b3: J4K2) -> J4K1;
    #[link_name = "close"]
    fn x1c5s6(e7c1: J4K1) -> J4K1;
    #[link_name = "ioctl"]
    fn x1i9t0(e7e1: J4K1, e7e2: J4K3, ...) -> J4K1;
    #[link_name = "syscall"]
    fn x2y7s8(e7i1: i64, ...) -> i64;
    // ...
}
```

Additional runtime invariants:

- Compile-time layout assertion:
  `const _: () = assert!(mem::size_of::<R8I2U>() == 120);`
- Allocation and copy loops are bounded by decrypted config sizes; volatile
  reads are used for shared scan buffers.
- Vault initialization is one-shot through `OnceLock`; failure in `main.rs`
  exits with code 97 before any runtime setup.
- VM and parser errors return `None`/`Err` or zeroed arrays, and the driver
  exits cleanly without panicking into unintended states (`panic = "abort"`).
- Static musl linking removes a dynamic loader dependency; the ELF has RELRO
  and a non-executable stack segment.

### 9. Integrity and anti-tamper measures

- **Startup manifest authenticity:** before any blob is decrypted, the
  SHA-256 manifest over all seven blobs (with length and role tags) is verified
  using ML-DSA-87 with the public key embedded in that target's `q7b.rs`
  (Quest 3 uses the original key; Quest 3S uses a fresh keypair/signature over
  its own manifest). A modified blob, reordered blob, or changed manifest fails
  and `main` exits 97.
- **Authenticated encryption:** every static blob is AES-256-GCM with a unique
  nonce and role-bound AAD; modified ciphertext fails the authentication tag.
- **Per-run wrapping:** the five VM programs are re-encrypted at startup under
  a fresh per-run key derived from ML-KEM-1024, a fresh 32-byte CSPRNG salt,
  and SHA-256, with fresh nonces and AAD. A wrong key or altered wrapped blob
  fails decryption on demand.
- **Staging integrity:** the host script pins helper and APK SHA-256 values,
  checks local hashes, pushes with `--sync`, compares remote `sha256sum` for all
  staged files, and verifies the installed manager APK hash after the run.
- **Build verification:** `build.ps1` pins the SHA-256 of both executables and
  fails if either rebuilt artifact changes; `verify.py` checks both payload
  trees (byte-identical), each target's host profile anchors, ELF structure,
  section removal, marker and path absence, raw scans, payload hashes, and
  per-target disassembly/dispatch evidence.

Limits of these measures: there is no hardware attestation, secure enclave, or
out-of-binary trust anchor. The ML-DSA public key, signature, key shares, and
ciphertexts are inside the binary, and an analyst who patches the verifier or
the branch after it can bypass the checks. The measures raise cost and make
naive patching fail closed; they do not make the executable tamper-proof.

### 10. Attempt synchronization and worker scheduling

The race driver runs one main thread pinned to CPU 0 and five workers pinned
one per CPU on CPUs 1 through 5. Each attempt assigns a fresh phase-1
generation (`c6aha8`), and each phase-2 arming assigns a fresh phase-2
generation (`b401f5`). Workers publish completion through generation-tagged
atomics: per-worker `dso5v3[cpu]` for phase 1 and `spo67j` for the phase-2
send. Each publication stores the exact generation that was served with release
ordering, and the main thread accepts a completion only when the stored
generation equals the generation it is waiting for. Bitmasks or flags left by
an earlier attempt cannot satisfy a later wait, and the timeout diagnostic mask
counts only completions that match the current generation.

Worker wait loops also re-check their generation and break when it changes, so
a worker that was descheduled during an attempt skips the stale target and
picks up the latest one instead of firing an old syscall first. The main thread
still bounds each phase-1 wait to 1 ms and each phase-2 wait to 10 ms; a phase-1
timeout closes that attempt socket before the next attempt, and a timeout never
promotes a missing worker to done.

Because the race is timing-sensitive, the main thread and all five workers
request the lowest nice value allowed by `RLIMIT_NICE` (syscall 140,
`PRIO_PROCESS`, `-20`) after pinning themselves. In a device scheduling probe
using the same call from the same shell context, getpriority reported 40
(nice -20), and under six pinned CPU hogs negative nice reduced missed
deadlines from 1548/2000 to 95/2000. This is scheduling cooperation, not a hard
real-time guarantee: `RLIMIT_NICE` can deny the request, and heavy load can
still cause a missed deadline. Generation tagging ensures such a miss is
reported as a timeout and discarded instead of being mistaken for a fresh
completion.

## Disassembly Audit and Remaining Recoverability

Both compiled binaries were disassembled with Capstone and inspected with
`pyelftools`; the verifier records the full numbers for each target in
`out/verification-report.json`. Current observations:

- **ELF (both):** ELF64 LSB AArch64 `ET_EXEC`, static, 9 program headers,
  18 section headers (17 named), `PT_GNU_RELRO` present, `PT_GNU_STACK`
  non-executable. No `.symtab`, `.dynsym`, `.debug_*`, or `.comment`.
- **Sizes and pinned hashes:** Quest 3 is 648,224 bytes
  (`ed7e56f8928691ae8f89f9a7a037bc4071b51725e641394f66070bb1c59ceeec`);
  Quest 3S is 648,208 bytes
  (`c683693822cb29bf92e47e58ceee91f08a2b578dce29b9479cbcfe80b506fb7b`).
- **Code volume:** both have 781 function ranges from `.eh_frame` and zero
  undecodable ranges. Quest 3 decodes to 120,688 instructions (482,752 decoded
  bytes; `.text` is 529,304 bytes, `0x81398`); Quest 3S decodes to 120,684
  instructions (482,736 decoded bytes; `.text` is 529,288 bytes, `0x81388`).
  Quest 3S's `.data.rel.ro`, `.got`, and `.data` sections start 0x10 bytes
  earlier than Quest 3's.
- **Control flow (both):** `bl=5249`, `blr=324`, `b=4036`, `br=54`, `ret=1127`,
  conditional branches `7151` (`cbz=2477`, `cbnz=782`, `tbz=888`, `tbnz=689`),
  `mrs=139`, `brk=78`, `adr=1510`, `adrp=1419`, `nop=1510`.
- **VM handler table (Quest 3):** 27 consecutive code pointers at `0x2bb070`;
  referenced from `0x23eca8` (`adr x9, 0x2bb070`), loaded at `0x23ecb0`
  (`ldr x8, [x9, x8, lsl #3]`), dispatched at `0x23ecb4` (`blr x8`). A
  secondary jump-table branch exists at `0x23ed30` (`br x10`).
- **VM handler table (Quest 3S):** 27 consecutive code pointers at `0x2bb060`;
  referenced from `0x23ec98` (`adr x9, 0x2bb060`), loaded at `0x23eca0`
  (`ldr x8, [x9, x8, lsl #3]`), dispatched at `0x23eca4` (`blr x8`). A
  secondary jump-table branch exists at `0x23ed20` (`br x10`).
- **State machine table (Quest 3):** 9 code pointers at `0x2bb1e0`; referenced
  from `0x22aa7c`, loaded at `0x22ab20` (`ldr x8, [x28, x8, lsl #3]`),
  dispatched at `0x22ab2c` (`blr x8`).
- **State machine table (Quest 3S):** 9 code pointers at `0x2bb1d0`; referenced
  from `0x22aa7c`, loaded at `0x22ab20` (`ldr x8, [x28, x8, lsl #3]`),
  dispatched at `0x22ab2c` (`blr x8`).
- **Raw scans (both):** zero hits for advisory prefix, numeric component, full
  identifier, marker bytes, marker hex, neutral marker base, sensitive static
  tokens, kernel-high constant dword pattern, or build/user path probes.
- **Remaining strings (both):** Rust runtime/panic metadata still includes
  `/rustc/` and `library` strings (for example unwinding and formatting
  support). Seven dependency panic paths were remapped to relative form such as
  `libs\fips203-0.4.3\src\ntt.rs` and `libs\aes-0.8.4\src\soft\fixslice64.rs`.
  Three local panic paths remain relative: `src\q7k.rs`, `src\q7v.rs`, and
  `src\q7x.rs`. These contain no user name, registry layout, repository name,
  addresses, or marker text.

What remains recoverable by a determined analyst:

- Function boundaries and sizes are recoverable from `.eh_frame`, so the call
  graph, indirect call sites, and dispatch loops can be mapped in Ghidra, IDA,
  or Binary Ninja.
- The table dispatch pattern and VM decoder are recognizable from the
  `adr`/scaled `ldr`/`blr` sequence and the `f8` remap logic. An analyst can
  reimplement the decoder or instrument the decryption path and dump the VM
  bytecode after it is decrypted.
- The encrypted vault and VM blobs can be decrypted offline once the embedded
  key shares and verification material are extracted; runtime memory dumping
  recovers strings, configuration values, and derived addresses after startup.
- The per-run ML-KEM-1024 wrapping randomizes bytes between runs and adds
  analysis steps, but it is implemented in the same process and provides no
  secrecy against an analyst with binary access or memory inspection.
- Randomized names, encrypted strings, state flattening, and opaque predicates
  raise the cost of casual static reading and string searches. They do not make
  the program unreadable, and no claim of unbreakable obfuscation is made.

No destructive or invasive anti-analysis behavior (anti-debug traps, anti-VM
checks, self-modifying code, or filesystem tampering) is added.

## Verification and Local Commit

Run the complete verification after any edit:

```powershell
.\build.ps1
python .\verify.py --report .\out\verification-report.json
```

Expected result:

```text
[Quest 3 / eureka]
  checks: 29/29 passed
[Quest 3S / panther]
  checks: 29/29 passed
Shared checks:
  shared checks: 4/4 passed
  overall checks: 62/62 passed
```

The report's top-level summary records `status: pass`, 62 total checks, 4 shared
checks, and 29/29 for each target.

`verify.py` scans all authored text files plus both payload trees and both
executables; its own search patterns are assembled at runtime so the verifier
can be included in the clean scan. Build output under `target/` (including
`quest3s/target/`) is ignored by `.gitignore`.

Local commit workflow (do not push):

```powershell
git status --short          # only Release/ should be changed
git add Release
git commit -m "Add hardened release tree and Quest 3S port"
```

## Notes and Limitations

- Each target pins its own codename and build plus the shared verified kernel.
  Auto-detection selects a profile only when all three match; otherwise the
  host prompts for Quest 3 or Quest 3S and still rejects a codename, kernel, or
  build that does not match the selected profile rather than guessing
  addresses.
- The Quest 3S port, payload copy, and host profile pass the build, 17 host unit
  tests in the Quest 3S crate, and the 29 per-target verifier checks, but have
  not yet been runtime-tested on a physical Quest 3S headset. Validate the
  Quest 3S flow on a real headset before relying on it; the existing Quest 3
  executable and payload are unchanged.
- The probe is allowed once per boot, and the exploit is attempted at most three
  times per boot. Automatic retries happen only for verified clean stage-1
  misses; reboot before retrying after any failed or interrupted run, after a
  stage-1 hit, stage-2 or payload failure, after the third miss, or after a run
  that has already recorded an attempt for that boot.
- The race is timing-sensitive and can be affected by background load on the
  headset. Letting the headset settle after boot before running `ROOT.bat` can
  improve reliability. The host puts the display to sleep and confirms it is
  asleep before the probe and before each exploit attempt while ADB stays
  online; if the device cannot be confirmed asleep, a warning is printed and
  the flow continues.
- The helper and manager APK must stay byte-identical in both payload folders;
  modifying them changes the hashes pinned in the host script and verifier.
- This tree is additive; existing repository files and behavior outside
  `Release/` are unchanged.
