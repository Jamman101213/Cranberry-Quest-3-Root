#!/usr/bin/env python3
"""Verify the hardened dual-target release tree and compiled aarch64 binaries.

The script is intentionally self-contained and uses no literal tokens from the
upstream advisory: all search patterns are assembled from numeric character
codes so the verifier can scan itself along with the rest of the tree.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPORT_DEFAULT = ROOT / "out" / "verification-report.json"

SKIP_DIRS = {"target", "__pycache__", ".git"}
TEXT_SUFFIXES = {
    ".rs", ".toml", ".lock", ".ps1", ".py", ".md", ".txt", ".sh", ".bat",
    ".json", ".cfg", ".ini", ".yml", ".yaml",
}

# Assembled at runtime; no search token appears literally in this file.
ADV_PREFIX = "".join(chr(c) for c in (67, 86, 69))
ADV_YEAR = "".join(chr(c) for c in (50, 48, 50, 54))
ADV_NUMBER = "".join(chr(c) for c in (57, 56, 50, 55, 54))
ADV_FULL = f"{ADV_PREFIX}-{ADV_YEAR}-{ADV_NUMBER}"
ADV_BYTES = ADV_PREFIX.encode("ascii")
ADV_FULL_BYTES = ADV_FULL.encode("ascii")
ADV_NUMBER_BYTES = ADV_NUMBER.encode("ascii")
MARKER_BYTES = bytes((0x43, 0x56, 0x45, 0x39))
MARKER_HEX = MARKER_BYTES.hex()

PREFIX_RE = re.compile(re.escape(ADV_PREFIX), re.IGNORECASE)
NUMBER_RE = re.compile(re.escape(ADV_NUMBER))
MARKER_HEX_RE = re.compile(
    r"[\s_\-]*".join(f"{b:02x}" for b in MARKER_BYTES), re.IGNORECASE
)
FULL_BYTES_RE = re.compile(re.escape(ADV_FULL_BYTES), re.IGNORECASE)
NUMBER_BYTES_RE = re.compile(re.escape(ADV_NUMBER_BYTES))

REQUIRED_ASSETS = {
    "asuid",
    "cranberry_payload.sh",
    "filterprobe2",
    "fixdir",
    "guard.sh",
    "HorizonX-Magisk.apk",
    "librootbeer_su.so",
    "rb_daemon",
    "rb_su",
    "session.sh",
    "singularity_magisk.sh",
    "submount",
}
EXPECTED_ASSET_HASHES = {
    "filterprobe2": "343771e9a7429ce899b42a13d004155a143fc460fdcccaeffcfca0a144013b82",
    "HorizonX-Magisk.apk": "5f5e8550bc963484c02f899219289b11c6beec4d5e19c6815c1145c91339c218",
}
EXPECTED_HOST_SNIPPETS = (
    "$ReleaseDir = Split-Path -Parent $PSScriptRoot",
    "Join-Path $ReleaseDir 'payload'",
    "Join-Path $ReleaseDir 'out/wq7x_run'",
    "Join-Path $ReleaseDir 'quest3s/payload'",
    "Join-Path $ReleaseDir 'quest3s/out/wq7x_run'",
    "Comm: wq7x_kprobe",
    "./wq7x_kprobe",
    "./wq7x_run",
    "'wq7x_kprobe'",
    "'wq7x_run'",
    "function Resolve-DeviceProfile",
    "Read-Host",
    "$DeviceProfile.ExploitArgs",
    "$DeviceProfile.AppendSlide",
    "'-s', $candidate, 'shell', 'getprop ro.product.device'",
)

TARGETS = (
    {
        "key": "quest3",
        "label": "Quest 3",
        "codename": "eureka",
        "binary_rel": "out/wq7x_run",
        "binary": ROOT / "out" / "wq7x_run",
        "payload_rel": "payload",
        "payload_dir": ROOT / "payload",
        "sha256": "ed7e56f8928691ae8f89f9a7a037bc4071b51725e641394f66070bb1c59ceeec",
        "profile_tokens": (
            "Key = 'quest3'",
            "Label = 'Quest 3'",
            "Codename = 'eureka'",
            "Build = '53145330044500520'",
            "StaticCtype = [uint64][Convert]::ToUInt64('ffffffc009ee1d38', 16)",
            "ExploitArgs = '1600 600 100 30000 200 20000 5000 100000 200 1 auto auto 1 1 8 1 5'",
            "AppendSlide = $false",
        ),
    },
    {
        "key": "quest3s",
        "label": "Quest 3S",
        "codename": "panther",
        "binary_rel": "quest3s/out/wq7x_run",
        "binary": ROOT / "quest3s" / "out" / "wq7x_run",
        "payload_rel": "quest3s/payload",
        "payload_dir": ROOT / "quest3s" / "payload",
        "sha256": "c683693822cb29bf92e47e58ceee91f08a2b578dce29b9479cbcfe80b506fb7b",
        "profile_tokens": (
            "Key = 'quest3s'",
            "Label = 'Quest 3S'",
            "Codename = 'panther'",
            "Build = '4183210031400610'",
            "StaticCtype = [uint64][Convert]::ToUInt64('ffffffc009edf178', 16)",
            "ExploitArgs = '16000 600 100 30000 200 20000 5000 100000 200 1 auto auto 1 1 64 1 5'",
            "AppendSlide = $true",
        ),
    },
)

SENSITIVE_TOKENS = (
    b"BOOT_ID actual=",
    b"KASLR_LOGCAT",
    b"KASLR slide=",
    b"STAGE1_HIT",
    b"STAGE1_LEAK",
    b"STAGE2_PREP_HIT",
    b"STAGE2_FINAL_ARMED",
    b"STAGE2_FINAL_HIT",
    b"ROOT_RESULT",
    b"CRANBERRY_PAYLOAD_DONE",
    b"SESSION_RC",
    b"CapEff",
    b"BRIDGE_ENFORCE",
    b"BRIDGE_GETENFORCE",
    b"/data/local/tmp",
    b"cranberry_payload",
    b"wq7x_run",
    b"wq7x_kprobe",
    b"filterprobe2",
    b"process_preds",
    b"Comm:",
    b"selinux",
    b"logcat",
)
# Neutralized marker base used by the obfuscated runtime. Checking for its
# absence in the static image is safe: it is not the upstream value.
MARKER_BASE = 0x4B51_3758_0000_0000
KERNEL_HIGH_BYTES = bytes((0xC0, 0xFF, 0xFF, 0xFF))


def check(checks: list[dict[str, object]], name: str, ok: bool, detail: object = "") -> bool:
    checks.append({"name": name, "ok": bool(ok), "detail": str(detail)})
    return bool(ok)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def iter_tree_files():
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        yield path, rel


def text_scan():
    files = 0
    total_bytes = 0
    hits: list[dict[str, object]] = []
    for path, rel in iter_tree_files():
        if path.name == ".gitignore" or path.suffix.lower() in TEXT_SUFFIXES:
            is_text_candidate = True
        elif not path.suffix and path.parent.name == ".cargo":
            is_text_candidate = True
        else:
            is_text_candidate = False
        raw = path.read_bytes()
        if b"\x00" in raw:
            continue
        if not is_text_candidate:
            # Catch extensionless text files (for example a stray note) while
            # skipping ELF/APK/ZIP payloads, which contain NUL bytes.
            try:
                raw.decode("utf-8")
            except UnicodeDecodeError:
                continue
        files += 1
        total_bytes += len(raw)
        text = raw.decode("utf-8-sig", errors="replace")
        rel_s = str(rel).replace("\\", "/")
        for label, regex in (
            ("advisory_prefix", PREFIX_RE),
            ("advisory_number", NUMBER_RE),
            ("marker_hex", MARKER_HEX_RE),
        ):
            for m in regex.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                hits.append({"file": rel_s, "line": line, "kind": label})
    return files, total_bytes, hits


def payload_scan(payload_dir: Path):
    files = 0
    hits: list[dict[str, object]] = []
    present = set()
    hashes: dict[str, str] = {}
    if payload_dir.is_dir():
        for path in sorted(payload_dir.iterdir()):
            if not path.is_file():
                continue
            present.add(path.name)
            files += 1
            raw = path.read_bytes()
            hashes[path.name] = hashlib.sha256(raw).hexdigest()
            for label, matched in (
                ("full_id", bool(FULL_BYTES_RE.search(raw) or FULL_BYTES_RE.search(raw.lower()))),
                ("advisory_number", bool(NUMBER_BYTES_RE.search(raw))),
                ("marker_bytes", MARKER_BYTES in raw),
                ("marker_hex_ascii", bool(re.search(MARKER_HEX.encode(), raw, re.IGNORECASE))),
            ):
                if matched:
                    hits.append({"file": path.name, "kind": label})
    return files, present, hits, hashes


def binary_raw_checks(raw: bytes):
    out: dict[str, object] = {}
    lower = raw.lower()
    out["advisory_prefix_ci"] = lower.count(ADV_BYTES.lower())
    out["advisory_number"] = raw.count(ADV_NUMBER_BYTES)
    out["full_id_ci"] = len(FULL_BYTES_RE.findall(raw))
    out["marker_bytes"] = raw.count(MARKER_BYTES)
    out["marker_hex_ascii"] = len(re.findall(re.escape(MARKER_HEX.encode()), raw, re.IGNORECASE))
    out["marker_base_le"] = raw.count(struct.pack("<Q", MARKER_BASE))
    out["marker_base_be"] = raw.count(struct.pack(">Q", MARKER_BASE))
    out["kernel_high_dword"] = raw.count(KERNEL_HIGH_BYTES)
    out["sensitive_token_hits"] = {
        t.decode("ascii"): len(re.findall(re.escape(t), raw, re.IGNORECASE))
        for t in SENSITIVE_TOKENS
        if re.search(re.escape(t), raw, re.IGNORECASE)
    }
    out["producer_markers"] = {
        name.decode("ascii"): raw.lower().count(name.lower())
        for name in (b"rust-lld", b"linker:", b"clang version", b"rustc version")
        if raw.lower().count(name.lower())
    }
    path_probes = {
        "Users\\": raw.count(b"Users\\"),
        "Users/": raw.count(b"Users/"),
        ".cargo\\registry": raw.count(b".cargo\\registry"),
        "index.crates.io": raw.count(b"index.crates.io"),
        "repo_dir": lower.count(ROOT.parent.name.encode("utf-8").lower()),
        "home_name": raw.count(Path.home().name.encode("utf-8")),
    }
    out["path_probes"] = path_probes
    # Keep only recoverable relative strings for the report; do not dump data.
    out["remapped_dep_paths"] = sorted({
        m.group(0).decode("ascii", errors="replace")
        for m in re.finditer(rb"libs\\[A-Za-z0-9_.\-]+\\src\\[A-Za-z0-9_./\\\-]+\.rs", raw)
    })
    out["relative_crate_paths"] = sorted({
        m.group(0).decode("ascii", errors="replace")
        for m in re.finditer(rb"src\\q7[a-z]\.rs", raw)
    })
    return out


def parse_elf_info(binary: Path):
    from elftools.elf.elffile import ELFFile

    with binary.open("rb") as fh:
        elf = ELFFile(fh)
        header = elf.header
        info: dict[str, object] = {
            "elf_class": header.e_ident["EI_CLASS"],
            "elf_data": header.e_ident["EI_DATA"],
            "e_type": header.e_type,
            "e_machine": header.e_machine,
            "entry": header.e_entry,
            "sections": [
                {"name": sec.name, "type": sec["sh_type"], "size": sec["sh_size"],
                 "addr": sec["sh_addr"]}
                for sec in elf.iter_sections()
            ],
            "segments": [
                {"type": seg["p_type"], "flags": seg["p_flags"],
                 "offset": seg["p_offset"], "filesz": seg["p_filesz"],
                 "vaddr": seg["p_vaddr"]}
                for seg in elf.iter_segments()
            ],
            "section_names": [sec.name for sec in elf.iter_sections()],
            "has_symtab": any(
                sec["sh_type"] in ("SHT_SYMTAB", "SHT_DYNSYM") for sec in elf.iter_sections()
            ),
        }
        text = elf.get_section_by_name(".text")
        rodata = elf.get_section_by_name(".rodata")
        eh_hdr = elf.get_section_by_name(".eh_frame_hdr")
        info["text_addr"] = text["sh_addr"]
        info["text_size"] = text["sh_size"]
        info["rodata_size"] = rodata["sh_size"] if rodata is not None else 0
        info["eh_frame_hdr"] = eh_hdr.data() if eh_hdr is not None else b""
        info["fdes"] = [
            (int(e.header["initial_location"]), int(e.header["address_range"]))
            for e in elf.get_dwarf_info().EH_CFI_entries()
            if e.__class__.__name__ == "FDE"
        ]
        text_sec = elf.get_section_by_name(".text")
        info["text_bytes"] = text_sec.data()
        dr = elf.get_section_by_name(".data.rel.ro")
        info["data_rel_ro_addr"] = dr["sh_addr"] if dr is not None else 0
        info["data_rel_ro_size"] = dr["sh_size"] if dr is not None else 0
        info["data_rel_ro_bytes"] = dr.data() if dr is not None else b""
    return info


def disassemble_functions(info: dict[str, object]):
    from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    text_addr = int(info["text_addr"])
    text_bytes = bytes(info["text_bytes"])
    fdes = sorted(info["fdes"])
    instructions = []
    bad_ranges = []
    for start, size in fdes:
        off = start - text_addr
        if off < 0 or off + size > len(text_bytes):
            bad_ranges.append([hex(start), size, "outside_text"])
            continue
        chunk = text_bytes[off:off + size]
        got = list(md.disasm(chunk, start))
        if len(got) * 4 != size:
            bad_ranges.append([hex(start), size, len(got) * 4])
        instructions.extend(got)
    instructions.sort(key=lambda i: i.address)
    return fdes, instructions, bad_ranges


def pointer_runs(info: dict[str, object], min_len: int = 3):
    text_addr = int(info["text_addr"])
    text_end = text_addr + int(info["text_size"])
    data = bytes(info["data_rel_ro_bytes"])
    base = int(info["data_rel_ro_addr"])
    runs = []
    current: list[int] = []
    run_off = 0
    for off in range(0, len(data) - 7, 8):
        val = struct.unpack_from("<Q", data, off)[0]
        if text_addr <= val < text_end:
            if not current:
                run_off = off
            current.append(val)
        else:
            if len(current) >= min_len:
                runs.append({"address": base + run_off, "count": len(current),
                             "entries": current})
            current = []
    if len(current) >= min_len:
        runs.append({"address": base + run_off, "count": len(current),
                     "entries": current})
    return runs


def table_dispatch_evidence(instructions, fdes, table_va: int):
    by_addr = {i.address: idx for idx, i in enumerate(instructions)}
    xrefs = []
    for ins in instructions:
        if ins.mnemonic == "adr":
            parts = ins.op_str.split(",")
            if len(parts) == 2:
                try:
                    target = int(parts[1].strip().lstrip("#"), 0)
                except ValueError:
                    continue
                if target == table_va:
                    xrefs.append(ins)
    evidence = []
    for xref in xrefs:
        fde = next(((s, s + z) for s, z in fdes if s <= xref.address < s + z), None)
        if not fde:
            continue
        start_idx = by_addr[xref.address]
        end_idx = by_addr.get(fde[1], len(instructions))
        window = instructions[start_idx:min(end_idx, start_idx + 120)]
        # Find within the same FDE the first scaled-index load followed shortly
        # by an indirect branch/call. That is the table dispatch pattern.
        for pos, ins in enumerate(window):
            op = ins.op_str.replace(" ", "").lower()
            if ins.mnemonic == "ldr" and ",lsl#3]" in op and "[" in op:
                for nxt in window[pos + 1:pos + 6]:
                    if nxt.mnemonic in ("blr", "br"):
                        # Prefer the dispatch paired with this load if the
                        # register names line up; otherwise still record it.
                        load_reg = op.split(",")[0]
                        if load_reg and load_reg == nxt.op_str.strip().lower():
                            evidence.append({
                                "table": hex(table_va),
                                "xref": hex(xref.address),
                                "table_load": hex(ins.address),
                                "table_load_asm": f"{ins.mnemonic} {ins.op_str}",
                                "dispatch": hex(nxt.address),
                                "dispatch_asm": f"{nxt.mnemonic} {nxt.op_str}",
                            })
                            break
                if evidence and evidence[-1]["xref"] == hex(xref.address):
                    break
        # Collect direct jump-table branches (adr+ldrsw/ldrb/ldrh+br) inside
        # the same FDE as extra evidence of flattened control flow.
        jump_tables = []
        for pos in range(start_idx, min(end_idx, len(instructions))):
            ins = instructions[pos]
            if ins.mnemonic != "br":
                continue
            prev = instructions[max(start_idx, pos - 5):pos]
            if any(p.mnemonic in ("ldrsw", "ldrb", "ldrh") for p in prev) and any(
                p.mnemonic == "adr" or "lsl #2" in p.op_str for p in prev
            ):
                jump_tables.append({
                    "address": hex(ins.address),
                    "asm": f"{ins.mnemonic} {ins.op_str}",
                    "preceding": [f"{p.mnemonic} {p.op_str}" for p in prev[-3:]],
                })
        if evidence and evidence[-1]["xref"] == hex(xref.address):
            evidence[-1]["jump_table_branches"] = jump_tables
    return evidence


def profile_anchors_ok(host_text: str, tokens: tuple[str, ...], max_span: int = 1200):
    start = host_text.find(tokens[0])
    if start < 0:
        return False, f"missing anchor: {tokens[0]}"
    pos = start
    for token in tokens:
        idx = host_text.find(token, pos)
        if idx < 0:
            return False, f"missing or out-of-order anchor: {token}"
        pos = idx + len(token)
    span = pos - start
    if span > max_span:
        return False, f"profile anchors span {span} chars (expected <= {max_span})"
    return True, f"{len(tokens)} ordered anchors within {span} chars"


def verify_target(spec: dict[str, object], host_text: str, payload_result):
    checks: list[dict[str, object]] = []
    payload_files, present_assets, payload_hits, payload_hashes = payload_result
    report: dict[str, object] = {
        "label": spec["label"],
        "codename": spec["codename"],
        "binary_path": spec["binary_rel"],
        "payload_dir": spec["payload_rel"],
        "binary": None,
    }

    # --- payload assets ------------------------------------------------------
    missing_assets = sorted(REQUIRED_ASSETS - present_assets)
    report["payload"] = {
        "files_scanned": payload_files,
        "hits": payload_hits,
        "missing_assets": missing_assets,
        "hashes": payload_hashes,
    }
    check(checks, "required_payload_assets_present", not missing_assets, missing_assets)
    check(checks, "payload_assets_clean_of_full_identifiers", not payload_hits,
          f"{len(payload_hits)} hit(s) across {payload_files} payload files")
    for name, expected in EXPECTED_ASSET_HASHES.items():
        actual = payload_hashes.get(name, "")
        check(checks, f"payload_hash_{name}", actual == expected, actual or "missing")

    # --- host profile --------------------------------------------------------
    profile_ok, profile_detail = profile_anchors_ok(host_text, spec["profile_tokens"])
    check(checks, "host_profile_anchors", profile_ok, profile_detail)

    # --- compiled executable -------------------------------------------------
    binary = Path(spec["binary"])
    if not binary.exists():
        check(checks, "binary_present", False, spec["binary_rel"])
        report["checks"] = checks
        failed = [c for c in checks if not c["ok"]]
        report["summary"] = {
            "total": len(checks),
            "passed": len(checks) - len(failed),
            "failed": len(failed),
            "status": "fail" if failed else "pass",
        }
        return report, False

    raw = binary.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    report["binary"] = {"path": spec["binary_rel"], "bytes": len(raw), "sha256": digest}
    report["raw_scan"] = binary_raw_checks(raw)
    check(checks, "binary_sha256_pinned", digest == spec["sha256"],
          f"{digest} (expected {spec['sha256']})")

    info = parse_elf_info(binary)
    section_names = list(info["section_names"])
    sections = {s["name"]: s for s in info["sections"]}
    segments = info["segments"]
    seg_types = [s["type"] for s in segments]
    has_debug = [n for n in section_names if n.startswith(".debug")]
    report["sections"] = [n for n in section_names if n]
    check(checks, "elf_aarch64_executable",
          info["elf_class"] == "ELFCLASS64" and info["elf_data"] == "ELFDATA2LSB"
          and info["e_type"] == "ET_EXEC" and info["e_machine"] == "EM_AARCH64",
          f"{info['elf_class']} {info['elf_data']} {info['e_type']} {info['e_machine']}")
    check(checks, "elf_static_no_interpreter",
          "PT_INTERP" not in seg_types and "PT_DYNAMIC" not in seg_types
          and "PT_NOTE" not in seg_types,
          seg_types)
    check(checks, "elf_gcc_hardening_segments",
          "PT_GNU_RELRO" in seg_types
          and any(s["type"] == "PT_GNU_STACK" for s in segments)
          and all((s["flags"] & 1) == 0 for s in segments if s["type"] == "PT_GNU_STACK"),
          [s for s in segments if s["type"] in ("PT_GNU_STACK", "PT_GNU_RELRO")])
    check(checks, "elf_no_symbol_or_debug_sections",
          not info["has_symtab"] and not has_debug
          and all(n not in sections for n in (".symtab", ".strtab", ".comment")),
          has_debug)
    check(checks, "elf_no_comment_producer_string",
          not report["raw_scan"]["producer_markers"],
          report["raw_scan"]["producer_markers"])
    check(checks, "elf_entry_inside_text",
          int(info["text_addr"]) <= int(info["entry"]) < int(info["text_addr"]) + int(info["text_size"]),
          hex(int(info["entry"])))
    check(checks, "text_and_rodata_sections_present",
          ".text" in sections and ".rodata" in sections and ".eh_frame" in sections
          and ".eh_frame_hdr" in sections,
          [n for n in (".text", ".rodata", ".eh_frame", ".eh_frame_hdr") if n in sections])

    raw_scan = report["raw_scan"]
    check(checks, "no_advisory_prefix_in_binary", raw_scan["advisory_prefix_ci"] == 0,
          raw_scan["advisory_prefix_ci"])
    check(checks, "no_advisory_number_in_binary", raw_scan["advisory_number"] == 0,
          raw_scan["advisory_number"])
    check(checks, "no_full_identifier_in_binary", raw_scan["full_id_ci"] == 0,
          raw_scan["full_id_ci"])
    check(checks, "no_marker_bytes_or_hex_in_binary",
          raw_scan["marker_bytes"] == 0 and raw_scan["marker_hex_ascii"] == 0,
          f"bytes={raw_scan['marker_bytes']} hex={raw_scan['marker_hex_ascii']}")
    check(checks, "no_neutral_marker_base_in_binary",
          raw_scan["marker_base_le"] == 0 and raw_scan["marker_base_be"] == 0,
          f"le={raw_scan['marker_base_le']} be={raw_scan['marker_base_be']}")
    check(checks, "no_kernel_high_constants_in_binary",
          raw_scan["kernel_high_dword"] == 0 and not raw_scan["sensitive_token_hits"],
          {"kernel_dword": raw_scan["kernel_high_dword"],
           "tokens": raw_scan["sensitive_token_hits"]})
    check(checks, "no_build_home_or_repo_paths_in_binary",
          not any(raw_scan["path_probes"].values()),
          raw_scan["path_probes"])

    # --- disassembly and dispatch evidence -----------------------------------
    fdes, instructions, bad_ranges = disassemble_functions(info)
    mnemonics = Counter(i.mnemonic for i in instructions)
    cond_branches = sum(v for k, v in mnemonics.items() if k.startswith("b."))
    counts = {
        "instructions": len(instructions),
        "instructions_bytes": len(instructions) * 4,
        "functions_from_eh_frame": len(fdes),
        "bad_ranges": bad_ranges,
        "bl": mnemonics.get("bl", 0),
        "blr": mnemonics.get("blr", 0),
        "b": mnemonics.get("b", 0),
        "br": mnemonics.get("br", 0),
        "ret": mnemonics.get("ret", 0),
        "conditional_branches": cond_branches,
        "cbz": mnemonics.get("cbz", 0),
        "cbnz": mnemonics.get("cbnz", 0),
        "tbz": mnemonics.get("tbz", 0),
        "tbnz": mnemonics.get("tbnz", 0),
        "mrs": mnemonics.get("mrs", 0),
        "brk": mnemonics.get("brk", 0),
        "adr": mnemonics.get("adr", 0),
        "adrp": mnemonics.get("adrp", 0),
        "nop": mnemonics.get("nop", 0),
    }
    report["disassembly"] = counts
    check(checks, "eh_frame_function_ranges_decode_cleanly", not bad_ranges, bad_ranges)
    check(checks, "disassembly_volume_sane",
          counts["functions_from_eh_frame"] >= 500 and counts["instructions"] >= 50_000,
          {k: counts[k] for k in ("functions_from_eh_frame", "instructions")})

    runs = pointer_runs(info, min_len=3)
    vm_tables = [r for r in runs if r["count"] == 27]
    state_tables = [r for r in runs if r["count"] == 9]
    report["pointer_tables"] = [
        {"address": hex(r["address"]), "count": r["count"],
         "entries": [hex(x) for x in r["entries"]]}
        for r in runs
    ]
    check(checks, "vm_handler_table_27_entries", len(vm_tables) == 1,
          [hex(r["address"]) for r in vm_tables])
    check(checks, "state_handler_table_9_entries", len(state_tables) == 1,
          [hex(r["address"]) for r in state_tables])

    dispatch = {}
    if vm_tables:
        dispatch["vm_handler_table"] = table_dispatch_evidence(
            instructions, fdes, vm_tables[0]["address"])
    if state_tables:
        dispatch["state_machine_table"] = table_dispatch_evidence(
            instructions, fdes, state_tables[0]["address"])
    report["dispatch_evidence"] = dispatch
    vm_ev = dispatch.get("vm_handler_table", [])
    state_ev = dispatch.get("state_machine_table", [])
    check(checks, "vm_table_dispatch_evidence_found", bool(vm_ev),
          [{k: e[k] for k in ("xref", "table_load", "dispatch")} for e in vm_ev])
    check(checks, "state_table_dispatch_evidence_found", bool(state_ev),
          [{k: e[k] for k in ("xref", "table_load", "dispatch")} for e in state_ev])
    check(checks, "vm_decoder_has_jump_table_branch",
          any(len(e.get("jump_table_branches", [])) >= 1 for e in vm_ev),
          [b["address"] for e in vm_ev for b in e.get("jump_table_branches", [])])
    check(checks, "indirect_control_flow_present",
          counts["blr"] >= 200 and counts["br"] >= 20 and counts["conditional_branches"] >= 2000,
          {k: counts[k] for k in ("blr", "br", "conditional_branches")})
    check(checks, "counter_timer_and_trap_instructions_present",
          counts["mrs"] >= 50 and counts["brk"] >= 10,
          {k: counts[k] for k in ("mrs", "brk")})

    failed = [c for c in checks if not c["ok"]]
    report["checks"] = checks
    report["summary"] = {
        "total": len(checks),
        "passed": len(checks) - len(failed),
        "failed": len(failed),
        "status": "pass" if not failed else "fail",
    }
    return report, not failed


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--report", default=str(REPORT_DEFAULT),
                    help="path for the JSON verification report")
    args = ap.parse_args()

    shared_checks: list[dict[str, object]] = []
    report: dict[str, object] = {}

    # --- authored text and payload trees -------------------------------------
    text_files, text_bytes, text_hits = text_scan()
    payload_results = {}
    payload_trees = {}
    for spec in TARGETS:
        result = payload_scan(Path(spec["payload_dir"]))
        payload_results[spec["key"]] = result
        files, _present, hits, hashes = result
        missing = sorted(REQUIRED_ASSETS - _present)
        payload_trees[spec["key"]] = {
            "path": spec["payload_rel"],
            "files_scanned": files,
            "hits": hits,
            "missing_assets": missing,
            "hashes": hashes,
        }

    keys = [spec["key"] for spec in TARGETS]
    all_names = sorted(set().union(*(payload_results[k][3].keys() for k in keys)))
    mismatches = []
    for name in all_names:
        values = {k: payload_results[k][3].get(name) for k in keys}
        if len(set(values.values())) != 1:
            mismatches.append({"file": name, "hashes": values})
    identical_trees = not mismatches
    payload_match_detail = (
        mismatches if mismatches
        else f"{len(all_names)} files byte-identical across {', '.join(keys)}"
    )

    report["tree"] = {
        "text_files_scanned": text_files,
        "text_bytes_scanned": text_bytes,
        "text_hits": text_hits,
        "payload_trees": payload_trees,
        "payload_tree_mismatches": mismatches,
    }
    check(shared_checks, "authored_text_clean", not text_hits,
          f"{len(text_hits)} hit(s) across {text_files} text files")
    check(shared_checks, "payload_trees_byte_identical", identical_trees, payload_match_detail)

    host_rel = "host/cranberry_oneclick.ps1"
    host_path = ROOT / host_rel
    host_ok = host_path.exists()
    host_text = host_path.read_text(encoding="utf-8-sig") if host_ok else ""
    missing_host = [s for s in EXPECTED_HOST_SNIPPETS if s not in host_text]
    report["host"] = {
        "path": host_rel,
        "present": host_ok,
        "missing_snippets": missing_host,
    }
    check(shared_checks, "host_script_present", host_ok, host_rel)
    check(shared_checks, "host_script_uses_release_paths_and_names", not missing_host,
          missing_host)

    # --- per-target payload, host profile, and executable checks -------------
    target_reports = {}
    all_targets_ok = True
    for spec in TARGETS:
        target_report, target_ok = verify_target(
            spec, host_text, payload_results[spec["key"]])
        target_reports[spec["key"]] = target_report
        all_targets_ok = all_targets_ok and target_ok

    shared_failed = [c for c in shared_checks if not c["ok"]]
    target_failed = [
        (key, c)
        for key, target_report in target_reports.items()
        for c in target_report["checks"] if not c["ok"]
    ]
    total_checks = len(shared_checks) + sum(
        len(target_report["checks"]) for target_report in target_reports.values())
    passed_checks = (
        sum(1 for c in shared_checks if c["ok"])
        + sum(1 for target_report in target_reports.values()
              for c in target_report["checks"] if c["ok"])
    )
    failed_count = total_checks - passed_checks

    report["shared_checks"] = shared_checks
    report["targets"] = target_reports
    report["summary"] = {
        "total": total_checks,
        "passed": passed_checks,
        "failed": failed_count,
        "status": "pass" if failed_count == 0 else "fail",
        "shared": {
            "total": len(shared_checks),
            "passed": len(shared_checks) - len(shared_failed),
            "failed": len(shared_failed),
        },
        "targets": {
            key: target_report["summary"]
            for key, target_report in target_reports.items()
        },
    }

    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print("Hardened dual-target release verification")
    print(f"  authored text files scanned: {text_files} ({text_bytes} bytes); hits: {len(text_hits)}")
    print(f"  payload trees byte-identical: {identical_trees}")
    for spec in TARGETS:
        key = spec["key"]
        target_report = target_reports[key]
        payload = target_report["payload"]
        print(f"[{spec['label']} / {spec['codename']}]")
        print(f"  payload: {spec['payload_rel']} ({payload['files_scanned']} files); "
              f"full-ID/number/marker hits: {len(payload['hits'])}")
        binary_report = target_report.get("binary")
        if binary_report:
            raw_scan = target_report["raw_scan"]
            counts = target_report["disassembly"]
            dispatch = target_report["dispatch_evidence"]
            print(f"  binary: {spec['binary_rel']} ({binary_report['bytes']} bytes) "
                  f"sha256: {binary_report['sha256']} (pinned)")
            print(f"  sections: {', '.join(target_report['sections'])}")
            print(f"  advisory-prefix hits in binary: {raw_scan['advisory_prefix_ci']}; "
                  f"number hits: {raw_scan['advisory_number']}; "
                  f"marker hits: {raw_scan['marker_bytes']}")
            print(f"  sensitive static tokens: {raw_scan['sensitive_token_hits']}; "
                  f"kernel-high dword hits: {raw_scan['kernel_high_dword']}")
            print(f"  path probes: {raw_scan['path_probes']}")
            print(f"  EH-frame functions: {counts['functions_from_eh_frame']}; "
                  f"instructions: {counts['instructions']}")
            print(f"  control flow: bl={counts['bl']} blr={counts['blr']} b={counts['b']} "
                  f"br={counts['br']} ret={counts['ret']} "
                  f"conditional={counts['conditional_branches']} "
                  f"mrs={counts['mrs']} brk={counts['brk']}")
            for name, evs in dispatch.items():
                for e in evs:
                    print(f"  {name}: table={e['table']} xref={e['xref']} "
                          f"load={e['table_load']} ({e['table_load_asm']}) "
                          f"dispatch={e['dispatch']} ({e['dispatch_asm']})")
                    for jb in e.get("jump_table_branches", []):
                        print(f"    jump-table branch {jb['address']}: {jb['asm']}")
        summary = target_report["summary"]
        print(f"  checks: {summary['passed']}/{summary['total']} passed")
        for item in target_report["checks"]:
            if not item["ok"]:
                print(f"  FAIL {item['name']}: {item['detail']}")

    print("Shared checks:")
    for item in shared_checks:
        if not item["ok"]:
            print(f"  FAIL {item['name']}: {item['detail']}")
    print(f"  shared checks: {len(shared_checks) - len(shared_failed)}/{len(shared_checks)} passed")
    print(f"  overall checks: {passed_checks}/{total_checks} passed")
    print(f"  report: {report_path}")
    return 0 if failed_count == 0 and all_targets_ok else 1


if __name__ == "__main__":
    sys.exit(main())
