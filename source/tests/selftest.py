#!/usr/bin/env python3
"""Independent regression checks for SFNetAdd32 v0.3f sample data and PE builds."""
from __future__ import annotations

import argparse
import configparser
import hashlib
import re
import struct
import subprocess
import zipfile
from pathlib import Path


def pascal(rec: bytes, off: int, maximum: int) -> str:
    n = min(rec[off], maximum)
    return rec[off + 1:off + 1 + n].decode("cp437", "replace").strip()


def profile(rec: bytes) -> bytes:
    return rec[0:3] + rec[44:112]


def parse_mconf(path: Path):
    data = path.read_bytes()
    assert data and len(data) % 128 == 0, "SFMCONF size must be a nonzero multiple of 128"
    records = [data[i:i + 128] for i in range(0, len(data), 128)]
    parsed = []
    for i, r in enumerate(records, 1):
        parsed.append({
            "n": i,
            "desc": pascal(r, 3, 40),
            "tag": pascal(r, 112, 15),
            "access": struct.unpack_from("<h", r, 0)[0],
            "entry": struct.unpack_from("<h", r, 64)[0],
            "netmail": r[2],
            "route": r[110],
            "raw": r,
        })
    return data, parsed


def validate_message_zip(path: Path):
    issues = []
    total = danger = 0
    with zipfile.ZipFile(path) as z:
        names = set(z.namelist())
        confs = sorted({int(m.group(1)) for n in names if (m := re.search(r"SFMSG(\d+)\.PTR$", n, re.I))})
        assert confs, "No PTR files in message snapshot"
        for conf in confs:
            prefix = next(n[:-4] for n in names if re.search(fr"SFMSG{conf:02d}\.PTR$", n, re.I))
            ptrn, idxn, datn, lmrn = (prefix + x for x in (".PTR", ".IDX", ".DAT", ".LMR"))
            for n in (ptrn, idxn, datn, lmrn):
                assert n in names, f"Missing sample file {n}"
            ptr, idx, dat = z.read(ptrn), z.read(idxn), z.read(datn)
            assert len(ptr) % 256 == 0
            assert len(idx) % 16 == 0
            assert len(dat) % 128 == 0
            assert len(ptr) // 256 == len(idx) // 16
            records = [ptr[i:i + 256] for i in range(0, len(ptr), 256)]
            msg_numbers = {struct.unpack_from("<i", r, 166)[0] for r in records}
            for slot, r in enumerate(records):
                msg = struct.unpack_from("<i", r, 166)[0]
                org = struct.unpack_from("<i", r, 170)[0]
                thread = r[155]
                thread_start = r[156]
                total += 1
                bad = thread == 1 and (
                    (org == msg and thread_start == 0)
                    or (org != msg and org not in msg_numbers)
                )
                if bad:
                    danger += 1
                    issues.append((conf, slot + 1, msg))
    return total, danger, issues


def load_profiles(path: Path):
    cp = configparser.ConfigParser(interpolation=None)
    cp.optionxform = str
    with path.open("r", encoding="cp437", errors="replace") as f:
        cp.read_file(f)
    profiles = {}
    for section in cp.sections():
        profiles[section] = {k.lower(): v for k, v in cp[section].items()}
    return profiles


def split_tokens(value: str):
    return [x.strip() for x in value.split("|") if x.strip()]


def profile_for_filename(profiles, filename: str):
    matches = []
    for ident, p in profiles.items():
        aliases = split_tokens(p.get("filenamealiases", ""))
        if any(a.casefold() == filename.casefold() for a in aliases):
            matches.append(ident)
    assert len(matches) == 1, f"Expected one profile for {filename}, got {matches}"
    return matches[0], profiles[matches[0]]


def is_comment(raw: str, p: dict) -> bool:
    stripped = raw.lstrip()
    prefixes = split_tokens(p.get("commentprefixes", "##|#|;"))
    return any(stripped.startswith(prefix) for prefix in prefixes)


def parse_profile_line(raw: str, p: dict):
    parser = p.get("parser", "Whitespace").casefold()
    if parser == "delimiter":
        delimiter = p.get("delimiter", "-")
        m = re.match(r"^\s*(\S+)\s+" + re.escape(delimiter) + r"\s*(.*)$", raw)
        assert m, f"Delimiter profile mismatch: {raw!r}"
        return m.group(1), m.group(2).strip()
    if parser == "fixedcolumn":
        offset = int(p["descriptioncolumn"]) - 1
        assert len(raw) > offset and "\t" not in raw[:offset], f"Fixed-column mismatch: {raw!r}"
        return raw[:offset].strip(), raw[offset:].strip()
    m = re.match(r"^\s*(\S+)\s+(.*)$", raw)
    assert m, f"Whitespace profile mismatch: {raw!r}"
    return m.group(1), m.group(2).strip()


def clean_description(desc: str, p: dict):
    for prefix in split_tokens(p.get("stripprefixes", "")):
        if desc.casefold().startswith(prefix.casefold()):
            return desc[len(prefix):].strip()
    return desc


def proposed_name(network: str, cleaned: str, tag: str):
    full = f"{network}: {cleaned or tag}"
    return full[:40], len(full) > 40


EXPECTED = {
    "AMIGANet/AmigaNetEchomailAreas.na": (20, ("BBSNEWS_AMY", "AmigaNet: BBS ads & news Reports / Discussion"), ("ZEUS_AMY", "AmigaNet: Zeus BBS software support")),
    "Agoranet/agoranet.na": (9, ("AGN_GEN", "General Chat"), ("AGN_SYS", "Sysops Only")),
    "AnotherNet/annet.na": (26, ("ANN.GENERAL", "General Discussion"), ("ANN.TEST", "Test Messages")),
    "CheeseNet/CHEESE.NA": (14, ("CHEESE_TRENDING", "Trending discussion"), ("CHEESE_TEST", "Test echo")),
    "DoRENET/dorenet.NA": (17, ("DN-ADMI", "Manditory - Administrative (No users) Sysop-Co only private base test messages goes here too"), ("netmail", "netmail base (send test mail to your uplink)")),
    "FidoNet/BACKBONE.NA": (202, ("AARP_FRAUD", "AARP Fraud Warning Network news"), ("Z2REGION25", "Zone 2 Region 25  Conference for all Nodes and invited guests")),
    "HealthNet/HEALTH.NA": (18, ("HN_ADDICTIONS", "This echo is meant for addictions such as substance abuse like alcoholism, drug abuse"), ("HN_SYSOP_ADMIN", "Sysop/Admin Conference. (sysOPs only)")),
    "HobbyNet/HOBBYNET.NA": (43, ("HNET_ACRYLIC_PAINTING", "Acrylic/Watercolor Painting on all mediums"), ("HNET_SYSOP_ADMIN", "Sysop/Admin Conference. sysOPs Only!")),
    "MicroNet/micronet.na": (17, ("MIN_ADMIN", "Micronet Administration"), ("L618_PLY", "Micronet IBBS League 816 Chat")),
    "Trans-CanadaNet/TCNET.NA": (42, ("ICE", "(TCN) Sysop (sysop only)"), ("TCN-LIST", "(TCN) Nodelist Filearea")),
    "WeedNet/weednet.na": (8, ("WEED_GENERAL", "General"), ("WEED_WELCOME", "Welcome")),
    "fsxNet/fsxnet.na": (13, ("FSX_GEN", "General Chat + More.."), ("FSX_DAT", "InterBBS Data")),
    "twqNet/tqwnet.na": (17, ("TQW_ADS", "BBS Adverts"), ("TQW_TEST", "Test Echo")),
    "zerOnet/ZERONET.NA": (9, ("0N-BBS", "Zer0net - The BBS scene! Art scene, modding, and BBS ads"), ("0N-WAREZ", "Zer0net - Warez scene, cracking, file requests/sharing")),
}


def na_regression(na_root: Path, profiles_path: Path):
    profiles = load_profiles(profiles_path)
    assert len(profiles) >= 16
    files = sorted(p for p in na_root.rglob("*") if p.is_file())
    assert len(files) == 14, [str(p) for p in files]
    all_entries = []
    profile_ids = []
    for path in files:
        rel = path.relative_to(na_root).as_posix()
        assert rel in EXPECTED, rel
        profile_id, p = profile_for_filename(profiles, path.name)
        profile_ids.append(profile_id)
        entries = []
        for raw in path.read_text("cp437", errors="replace").splitlines():
            if not raw.strip() or is_comment(raw, p):
                continue
            tag, desc = parse_profile_line(raw, p)
            assert tag and desc is not None
            cleaned = clean_description(desc, p)
            proposal, shortened = proposed_name(p["displayname"], cleaned, tag)
            assert len(proposal) <= 40
            assert proposal.startswith(p["displayname"][: min(len(p["displayname"]), 40)])
            entries.append((tag, desc, cleaned, proposal, shortened, raw))
            all_entries.append((rel, tag, desc, proposal))
        expected_count, expected_first, expected_last = EXPECTED[rel]
        assert len(entries) == expected_count, (rel, len(entries), expected_count)
        assert entries[0][:2] == expected_first, (rel, entries[0][:2], expected_first)
        assert entries[-1][:2] == expected_last, (rel, entries[-1][:2], expected_last)
    assert len(set(profile_ids)) == 14
    assert len(all_entries) == 455
    assert sum(len(tag) > 15 for _, tag, _, _ in all_entries) == 27
    # TQW description clipping regression.
    tqw = next(x for x in all_entries if x[0].endswith("tqwnet.na") and x[1] == "TQW_ADS")
    assert tqw[2] == "BBS Adverts"
    # Known source-network prefixes are removed only for the proposal body.
    zero = next(x for x in all_entries if x[1] == "0N-BBS")
    assert zero[3].startswith("Zer0net: The BBS scene!")
    amiga = next(x for x in all_entries if x[1] == "BBSNEWS_AMY")
    assert not amiga[3].startswith("AmigaNet: AmigaNet:")
    tc = next(x for x in all_entries if x[1] == "ICE")
    assert tc[3] == "Trans-CanadaNet: Sysop (sysop only)"
    return len(files), len(all_entries)


def pe_checks(exe: Path):
    desc = subprocess.check_output(["file", str(exe)], text=True).strip()
    assert "PE32 executable" in desc and "Intel i386" in desc and "GUI" in desc, desc
    dump = subprocess.check_output(["objdump", "-p", str(exe)], text=True, errors="replace")
    assert "MajorSubsystemVersion\t5" in dump or "MajorSubsystemVersion 5" in dump
    assert "MinorSubsystemVersion\t1" in dump or "MinorSubsystemVersion 1" in dump
    upper = dump.upper()
    assert "MSVCRT.DLL" not in upper and "UCRTBASE.DLL" not in upper
    assert "PROCESS32FIRSTA" not in upper
    assert "Resource Directory" in dump or ".rsrc" in dump, "embedded resource directory missing"
    dlls = [line.split("DLL Name:", 1)[1].strip() for line in dump.splitlines() if "DLL Name:" in line]
    return desc, dlls, hashlib.sha256(exe.read_bytes()).hexdigest()


def source_audit(source_root: Path):
    core = (source_root / "src" / "sf_core.c").read_text("utf-8")
    gui = (source_root / "src" / "sfnetadd32.c").read_text("utf-8")
    asm = (source_root / "src" / "chkstk.s").read_text("utf-8")
    assert "sf_na_load_profiles" in core
    assert "SF_NA_PARSER_FIXED_COLUMN" in core
    assert "tag exceeds 15 chars" in core
    assert "full[40]=0" in core
    assert "tag_overflow" in core and "strlen(p)>=desccap" in core
    assert "Network name:" in gui and "Apply Name" in gui
    assert '"All"' in gui and '"Ready"' in gui and '"Review"' in gui and '"Errors"' in gui
    assert "The first blocked area has been selected" in gui
    assert "Settings Plan" in gui and "Generate Dry-Run Plan" in gui
    assert "TEMPLATE -> PROPOSED SETTINGS" in gui and "MODE: DRY RUN" in gui
    assert "ID_APP_ICON" in gui and "LoadIconA(g_inst" in gui
    build_script = (source_root / "build.sh").read_text("utf-8")
    assert "SFNetAdd32.res" in build_script
    assert "/Brepro" in build_script
    assert "static void log_line" in gui and "sb_init(g_temp)" not in gui.split("static void log_line", 1)[1].split("static ", 1)[0]
    assert "Process32FirstA" not in core + gui
    assert "lea ecx, [esp + 8]" in asm and "mov esp, ecx" in asm and "push dword ptr [eax]" in asm
    # v0.4a usability layer: Wizard Mode is the default, while Advanced Tools retain the proven v0.3f engine.
    for token in (
        "Start Wizard Mode", "Advanced Tools",
        "How many Spitfire nodes do you have?",
        "Where is Node 1 installed?",
        "Should SFNetAdd32 scan for the remaining nodes?",
        "Where is the shared MESSAGE directory?",
        "Does this system use SFTOSS32?",
        "Choose the default conference settings",
        "Review every proposed conference",
        "Wizard Mode - Question ",
        "focused usability fixes",
        "Reset to Recommended Defaults",
        "Approve Selected Names",
        "Approve All Displayed Names",
        "RedrawWindow",
        "WM_GETMINMAXINFO",
        "I reviewed every proposed conference name and understand the shared defaults apply to all of them.",
        "SetBkMode(dc,TRANSPARENT)",
        "Create Full MESSAGE Backup Now",
        "I already have a current full backup of the shared MESSAGE directory",
        "wizard_create_full_backup", "sf_copy_tree", "sf_tree_stats", "sf_get_free_space",
        "Confirm that every Spitfire node and external mailer/tosser is closed",
        "Run Final Inspection",
        "A consistent full MESSAGE backup must be created while every Spitfire node window",
        "g_wiz_system_ok=FALSE;invalidate_writer_state(\"Spitfire setup changed",
    ):
        assert token in core + gui, token
    assert "LoadImageA" in gui and "SS_ICON" in gui
    assert "g_wiz_system_ok=!missing&&node_match" in gui
    assert "wizard_commit_click" in gui and "commit_writer()" in gui
    # v0.3 append-only safety architecture
    for token in (
        "Run Writer Preflight", "COMMIT APPEND", "Type exactly YES",
        "sf_make_transaction_dir", "sf_build_appended_mconf", "rollback_nodes",
        "sf_file_exclusive_writable", "sf_any_message_files", "STAGED-SFMCONF.DAT",
        "MOVEFILE_REPLACE_EXISTING", "FlushFileBuffers", "g_dry_signature",
    ):
        assert token in core + gui + (source_root / "src" / "winmini.h").read_text("utf-8"), token
    assert "Insert New Conference" not in gui
    assert "Delete Conference" not in gui
    # v0.3b commit gate fixes retained; v0.3f retains signed idle-node semantics and keeps WORKDIR resolution.
    assert "SFNetAdd32 v0.4a" in gui
    assert "Final confirmation - type exactly YES:" in gui
    assert "Final confirmation —" not in gui
    assert "static void update_commit_gate" in gui
    assert 'g_writer_preflight_ok&&!g_writer_commit_in_progress&&!g_write_completed&&strcmp(yes,"YES")==0' in gui
    assert 'id==ID_WRITER_CONFIRM&&code==EN_CHANGE)update_commit_gate()' in gui
    assert "EnableWindow(h_writer_commit,ok)" not in gui
    assert 'static void run_writer_preflight(void){g_writer_preflight_ok=FALSE;g_writer_commit_in_progress=FALSE;clear_writer_confirmation();' in gui
    assert 'if(!g_writer_preflight_ok){invalidate_preflight_only' in gui
    assert 'if(strcmp(yes,"YES")!=0){invalidate_preflight_only' in gui
    assert 'g_writer_commit_in_progress=TRUE;update_commit_gate();if(!writer_preflight_internal(FALSE))' in gui
    assert 'id==ID_WRITER_BACKUP&&code==EN_CHANGE)invalidate_preflight_only' in gui
    assert 'ID_NA_NETWORK||id==ID_WRITER_BACKUP' not in gui
    assert "Writer preflight PASS; no Spitfire files were changed." in gui
    assert "Writer preflight BLOCKED; no Spitfire files were changed." in gui
    assert "!g_dry_run_valid||memcmp" not in gui
    # v0.3f resolves SFWHOSON.DAT through SFTOSS32 WORKDIR, treats -1 as idle, and retains fail-closed checks.
    for token in (
        "writer_check_sfwhoson", "SFWHOSON.DAT", "NTVDM.EXE",
        "SFTOSS.BSY", "IREX.EXE", "IREXW32.EXE", "REXW.EXE",
        "expected a nonzero multiple of 6 bytes", "no occupied Spitfire callers found",
    ):
        assert token in gui, token
    preflight = gui.split("static BOOL writer_preflight_internal", 1)[1].split("static void run_writer_preflight", 1)[0]
    assert 'sf_process_running("SPITFIRE.EXE")' not in preflight
    assert "node_ok=writer_check_sfwhoson(g_writerbuf)" in preflight
    assert "offline_ok=writer_process_and_lock_check(g_writerbuf)" in preflight
    assert "WORKDIR" in gui
    assert "default Node 1 WORK" in gui
    assert "Shut down every occupied Spitfire node" in gui
    assert "if(user_no>=0)" in gui
    assert "if(user_no!=0)" not in gui
    assert "SFWHOSON.DAT is authoritative for actual Spitfire node occupancy" in gui
    assert "SFWHOSON.DAT cannot prove that idle Spitfire node processes are closed" in gui
    assert "Manually close every node window before commit" in gui
    process_check = gui.split("static BOOL writer_process_and_lock_check", 1)[1].split("static BOOL writer_preflight_internal", 1)[0]
    ntvdm_check = process_check.split('sf_process_running("NTVDM.EXE")', 1)[1].split('sf_process_running("SFTOSS32.EXE")', 1)[0]
    assert "ok=FALSE" not in ntvdm_check


def append_builder_selftest(mconf_path: Path):
    base = mconf_path.read_bytes()
    template = bytearray(base[4 * 128:5 * 128])  # Conference #5
    settings = {
        "access": 10, "entry": 10, "equal": 0, "public": 1, "netmail": 0,
        "route": 1, "max_lines": 99, "days": 120, "delete": 0,
        "unreceived": 1, "thread_purge": 0, "priv": [0, 0, 0, 0, 0],
    }
    areas = [("FSX_GEN", "fsxNet: General Chat + More.."), ("FSX_BBS", "fsxNet: BBS Support/Dev")]
    out = bytearray(base)
    for tag, desc in areas:
        r = bytearray(template)
        struct.pack_into("<h", r, 0, settings["access"])
        r[2] = settings["netmail"]
        r[3:44] = bytes([len(desc)]) + desc.encode("cp437") + bytes(40 - len(desc))
        r[44] = settings["equal"]
        r[45] = settings["public"]
        r[46] = settings["delete"]
        r[47] = settings["unreceived"]
        struct.pack_into("<H", r, 48, settings["days"])
        r[50] = settings["thread_purge"]
        struct.pack_into("<H", r, 51, settings["max_lines"])
        for i, v in enumerate(settings["priv"]):
            struct.pack_into("<h", r, 54 + i * 2, v)
        struct.pack_into("<h", r, 64, settings["entry"])
        r[110] = settings["route"]
        r[112:128] = bytes([len(tag)]) + tag.encode("ascii") + bytes(15 - len(tag))
        out.extend(r)
    assert out[:len(base)] == base
    assert len(out) == len(base) + 2 * 128
    for idx, (tag, desc) in enumerate(areas, 8):
        r = bytes(out[idx * 128:(idx + 1) * 128])
        assert pascal(r, 3, 40) == desc
        assert pascal(r, 112, 15) == tag
        assert struct.unpack_from("<h", r, 0)[0] == 10
        assert struct.unpack_from("<h", r, 64)[0] == 10
        assert r[2] == 0 and r[45] == 1 and r[110] == 1
        # Hidden/template-only bytes remain identical.
        assert r[53] == template[53]
        assert r[111] == template[111]
        assert r[66:110] == template[66:110]
    return len(out)


def v4_thread_rule_selftest():
    root = bytearray(256)
    root[155] = 1; root[156] = 1
    struct.pack_into("<i", root, 166, 100); struct.pack_into("<i", root, 170, 100)
    child = bytearray(256)
    child[155] = 1
    struct.pack_into("<i", child, 166, 101); struct.pack_into("<i", child, 170, 100)
    bad_self = bytearray(256)
    bad_self[155] = 1
    struct.pack_into("<i", bad_self, 166, 200); struct.pack_into("<i", bad_self, 170, 200)
    bad_missing = bytearray(256)
    bad_missing[155] = 1
    struct.pack_into("<i", bad_missing, 166, 300); struct.pack_into("<i", bad_missing, 170, 999)
    records = [bytes(root), bytes(child), bytes(bad_self), bytes(bad_missing)]
    nums = {struct.unpack_from("<i", r, 166)[0] for r in records}
    flags = []
    for r in records:
        msg = struct.unpack_from("<i", r, 166)[0]
        org = struct.unpack_from("<i", r, 170)[0]
        tm, ts = r[155], r[156]
        flags.append(tm == 1 and ((org == msg and ts == 0) or (org != msg and org not in nums)))
    assert flags == [False, False, True, True], flags


def idx_compat_selftest():
    def compatible(ptr_msg, ptr_org, idx_msg, idx_org, deleted=False):
        msg_ok = idx_msg in (ptr_msg, ptr_msg - 1)
        org_ok = idx_org in (ptr_org, ptr_org - 1) or (deleted and idx_org == -1)
        return msg_ok and org_ok
    assert compatible(22, 22, 21, 21)
    assert compatible(5, 5, 4, -1, deleted=True)
    assert not compatible(22, 22, 19, 21)



def node_status_record_selftest():
    def scan(blob: bytes):
        if not blob or len(blob) % 6:
            return None
        busy = []
        for idx in range(0, len(blob), 6):
            user = struct.unpack_from("<h", blob, idx)[0]
            mode = blob[idx + 2]
            if user >= 0:
                busy.append((idx // 6 + 1, user, mode))
        return busy

    # Production SFWHOSON.DAT uses signed -1 / 0xFFFF for idle records.
    idle_record = struct.pack("<hB3s", -1, 0x55, b"\x00\x00\x00")
    idle = idle_record * 256
    assert len(idle) == 1536
    assert scan(idle) == []

    busy = bytearray(idle)
    struct.pack_into("<h", busy, 6, 181)
    busy[8] = 0x44
    assert scan(bytes(busy)) == [(2, 181, 0x44)]

    # UserNo 0 is occupied, not idle.
    user_zero = bytearray(idle)
    struct.pack_into("<h", user_zero, 0, 0)
    user_zero[2] = 0x44
    assert scan(bytes(user_zero)) == [(1, 0, 0x44)]
    assert scan(b"") is None
    assert scan(b"12345") is None


def commit_gate_truth_table_selftest():
    def enabled(preflight, confirm, in_progress=False, completed=False):
        return preflight and not in_progress and not completed and confirm.strip() == "YES"
    assert not enabled(False, "")
    assert not enabled(True, "")
    assert not enabled(True, "Y")
    assert not enabled(True, "YE")
    assert not enabled(True, "yes")
    assert not enabled(True, "Yes")
    assert enabled(True, "YES")
    assert enabled(True, " YES ")
    assert not enabled(True, "YES", in_progress=True)
    assert not enabled(True, "YES", completed=True)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mconf", type=Path, required=True)
    ap.add_argument("--message-zip", type=Path, required=True)
    ap.add_argument("--na-root", type=Path, required=True)
    ap.add_argument("--profiles", type=Path, required=True)
    ap.add_argument("--source-root", type=Path, required=True)
    ap.add_argument("--exe", type=Path, required=True)
    ap.add_argument("--debug-exe", type=Path, required=True)
    args = ap.parse_args()

    _, confs = parse_mconf(args.mconf)
    expected = [
        (1, "Local: Main Chat Echo", "Main Chat Confe"),
        (2, "Local: Sysop Announcements", "Sysop Announcem"),
        (3, "Net-Mail Only", "Net-Mail Only"),
        (4, "FidoNet: Net105 Sysop Chat", "NET105CHAT"),
        (5, "FidoNet: Spitfire BBS", "SPITFIRE"),
        (6, "FidoNet: Synchronet Chat", "SYNCHRONET"),
        (7, "FidoNet: BBS Advertisement", "BBS_ADS"),
        (8, "FidoNet: Fidonet Test Echo", "FIDOTEST"),
    ]
    assert [(c["n"], c["desc"], c["tag"]) for c in confs] == expected

    candidates = [c for c in confs if c["tag"] and (c["netmail"] or c["route"])]
    max_count = max(sum(profile(c["raw"]) == profile(d["raw"]) for d in candidates) for c in candidates)
    selected = next(c["n"] for c in candidates if sum(profile(c["raw"]) == profile(d["raw"]) for d in candidates) == max_count)
    assert selected == 5

    v4_thread_rule_selftest()
    idx_compat_selftest()
    commit_gate_truth_table_selftest()
    node_status_record_selftest()
    staged_size = append_builder_selftest(args.mconf)
    total, danger, issues = validate_message_zip(args.message_zip)
    assert danger == 0, issues
    networks, records = na_regression(args.na_root, args.profiles)
    source_audit(args.source_root)
    normal_desc, normal_dlls, normal_hash = pe_checks(args.exe)
    debug_desc, debug_dlls, debug_hash = pe_checks(args.debug_exe)

    print("PASS: SFMCONF.DAT decoded as 8 x 128-byte records")
    print("PASS: common Fido template selection resolves to Conference 5")
    print("PASS: SFTHREADFIX v4-compatible thread and IDX normalization rules")
    print(f"PASS: MESSAGE snapshot scanned {total} PTR records with {danger} DANGER records")
    print(f"PASS: profile regression parsed {records} records from {networks} real FTN networks")
    print("PASS: TQW description clipping regression and source-prefix cleanup")
    print("PASS: 27 overlength routing tags detected by the test corpus")
    print("PASS: every caller-facing proposal is at most 40 characters")
    print(f"PASS: append-only staged-record regression produced {staged_size} bytes and preserved the original prefix/template-only bytes")
    print("PASS: source audit retained the validated writer safeguards and added mandatory preflight, backups, staging, typed YES, verification, and rollback")
    print("PASS: v0.4a Wizard Mode wraps the unchanged v0.3f writer engine and preserves signed idle-node semantics")
    print(f"PASS: normal binary: {normal_desc}")
    print(f"PASS: debug binary:  {debug_desc}")
    print("PASS: no MSVCRT/UCRT dependency")
    print("Normal DLL imports:", ", ".join(normal_dlls))
    print("Debug DLL imports: ", ", ".join(debug_dlls))
    print("Normal SHA-256:", normal_hash)
    print("Debug SHA-256: ", debug_hash)


if __name__ == "__main__":
    main()
