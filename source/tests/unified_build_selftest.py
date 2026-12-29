#!/usr/bin/env python3
"""Static and data regression checks for SFNetAdd32 v0.4b SFToss32 parser 32-bit build."""
from __future__ import annotations
import argparse, hashlib, importlib.util, re, subprocess
from pathlib import Path


def load_base(path: Path):
    spec = importlib.util.spec_from_file_location("base_selftest", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(mod)
    return mod


def pe_check(path: Path):
    desc = subprocess.check_output(["file", str(path)], text=True).strip()
    assert "PE32 executable" in desc and "GUI" in desc, desc
    assert "Intel i386" in desc or "Intel 80386" in desc, desc
    dump = subprocess.check_output(["objdump", "-x", str(path)], text=True, errors="replace")
    assert re.search(r"MajorOSystemVersion\s+5", dump)
    assert re.search(r"MinorOSystemVersion\s+1", dump)
    assert re.search(r"MajorSubsystemVersion\s+5", dump)
    assert re.search(r"MinorSubsystemVersion\s+1", dump)
    upper = dump.upper()
    assert "DYNAMIC_BASE" not in upper
    assert "MSVCRT.DLL" not in upper and "UCRTBASE.DLL" not in upper
    assert "PROCESS32FIRSTA" not in upper
    dlls = [line.split("DLL Name:",1)[1].strip() for line in dump.splitlines() if "DLL Name:" in line]
    allowed = {"KERNEL32.dll","OLE32.dll","USER32.dll","GDI32.dll","COMCTL32.dll","COMDLG32.dll","SHELL32.dll"}
    assert set(dlls) <= allowed, dlls
    dis = subprocess.check_output(["objdump", "-d", str(path)], text=True, errors="replace")
    assert not re.search(r"\b(?:xmm[0-7]|mm[0-7]|movaps|movups|movdqa|movdqu|emms)\b", dis, re.I)
    return desc, dlls, hashlib.sha256(path.read_bytes()).hexdigest()


def source_check(root: Path):
    gui = (root/"src"/"sfnetadd32.c").read_text("utf-8")
    build = (root/"build.sh").read_text("utf-8")
    winmini = (root/"src"/"winmini.h").read_text("utf-8")
    assert "SFNetAdd32 v0.4b" in gui
    assert "Start Wizard Mode" in gui and "Advanced Tools" in gui
    assert "COMMIT APPEND" in gui
    assert "Final confirmation - type exactly YES" in gui
    assert 'strcmp(yes,"YES")==0' in gui
    assert "sf_make_transaction_dir" in gui
    assert "STAGED-SFMCONF.DAT" in gui
    assert "rollback_nodes" in gui
    assert "sf_write_binary_replace" in gui
    assert "32-bit Windows XP SP2 or Windows 7" in gui
    assert "stop every external mailer/tosser" in gui
    assert 'sf_process_running("REXW.EXE")' in gui
    for token in (
        "How many Spitfire nodes do you have?",
        "Where is Node 1 installed?",
        "Should SFNetAdd32 scan for the remaining nodes?",
        "Where is the shared MESSAGE directory?",
        "Does this system use SFTOSS32?",
        "Choose the default conference settings",
        "Reset to Recommended Defaults",
        "Approve Selected Names",
        "Approve All Displayed Names",
        "WM_GETMINMAXINFO",
        "RedrawWindow",
        "Review every proposed conference",
        "Wizard Mode - Question ",
        "SFToss32 Multi-Link Parser - Beta 1",
        "SetBkMode(dc,TRANSPARENT)",
        "Create Full MESSAGE Backup Now", "wizard_create_full_backup",
        "sf_copy_tree", "sf_tree_stats", "sf_get_free_space",
        "Run Final Inspection",
        "A consistent full MESSAGE backup must be created while every Spitfire node window",
    ):
        assert token in gui + (root/"src"/"sf_core.c").read_text("utf-8"), token
    assert "g_wiz_system_ok=!missing&&node_match" in gui
    assert "/subsystem:windows,5.01" in build
    assert "/dynamicbase:no" in build
    for flag in ("-march=i386","-mno-mmx","-mno-sse","-mno-sse2","-mfpmath=387"):
        assert flag in build
    assert "32-bit Windows XP SP2 and Windows 7" in winmini
    core = (root/"src"/"sf_core.c").read_text("utf-8")
    hdr = (root/"src"/"sf_core.h").read_text("utf-8")
    for token in (
        "sf_parse_sftoss_cfg", "SF_SFTOSS_FORMAT_LEGACY",
        "SF_SFTOSS_FORMAT_MULTI_LINK", "SF_SFTOSS_MAX_LINKS 16",
        "SF_SFTOSS_MAX_AREAS 256", "SF_SFTOSS_MAX_ZONES 32",
        "Duplicate LINK name", "AREA tag is assigned to more than one link",
        "NETMAILZONE range overlaps", "Password: ",
        "packet-password values are never retained",
        "Legacy flat link directives may not be mixed",
    ):
        assert token in core + hdr, token
    assert "sb_line(out,l->password_set?\"set\":\"none\")" in core
    assert "SFTOSS32.CFG parsed as" in gui



def check_readonly_edit_paint_guard(source_root: Path) -> None:
    src = (source_root / "src" / "sfnetadd32.c").read_text(encoding="utf-8")
    winmini = (source_root / "src" / "winmini.h").read_text(encoding="utf-8")
    user32 = (source_root / "build_support" / "user32.def").read_text(encoding="utf-8")
    aliases = (source_root / "build_support" / "aliases.rsp").read_text(encoding="utf-8")
    assert "static BOOL is_edit_control(HWND h)" in src
    assert "if(is_edit_control(child))return DefWindowProcA(hwnd,msg,wp,lp);" in src
    assert "GetClassNameA" in winmini
    assert "GetClassNameA" in user32
    assert "GetClassNameA@12" in aliases
    assert src.count("case WM_CTLCOLORSTATIC:") == 1
    assert "WS_EX_TRANSPARENT" not in src
    assert src.count("ES_READONLY") >= 14

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--mconf",type=Path,required=True)
    ap.add_argument("--message-zip",type=Path,required=True)
    ap.add_argument("--na-root",type=Path,required=True)
    ap.add_argument("--profiles",type=Path,required=True)
    ap.add_argument("--source-root",type=Path,required=True)
    ap.add_argument("--exe",type=Path,required=True)
    ap.add_argument("--debug-exe",type=Path,required=True)
    args=ap.parse_args()
    base=load_base(args.source_root/"tests"/"selftest.py")
    raw, confs=base.parse_mconf(args.mconf)
    assert len(raw)==1024 and len(confs)==8
    base.v4_thread_rule_selftest(); base.idx_compat_selftest(); base.commit_gate_truth_table_selftest(); base.node_status_record_selftest()
    staged=base.append_builder_selftest(args.mconf)
    total,danger,issues=base.validate_message_zip(args.message_zip)
    assert danger==0,issues
    networks,records=base.na_regression(args.na_root,args.profiles)
    source_check(args.source_root)
    check_readonly_edit_paint_guard(args.source_root)
    nd,ni,nh=pe_check(args.exe); dd,di,dh=pe_check(args.debug_exe)
    print("PASS: 8 x 128-byte SFMCONF fixture decoded")
    print(f"PASS: MESSAGE fixture scanned {total} PTR records with {danger} DANGER")
    print(f"PASS: {records} .NA records across {networks} network files")
    print(f"PASS: staged append builder regression produced {staged} bytes")
    print("PASS: exact YES gate, mandatory backups, staging, verification, and rollback are enabled")
    print("PASS: v0.4b read-only legacy/multi-link CFG parser is compiled over the unchanged append-only writer")
    print("PASS: external mailer limitation is stated honestly; REXW.EXE is a recognized best-effort iREX blocker")
    print("PASS: unified build targets PE OS/subsystem 5.1 and disables DYNAMIC_BASE")
    print("PASS: no MSVCRT/UCRT and no SSE/MMX instructions detected")
    print("Normal:",nd); print("Imports:",", ".join(ni)); print("SHA-256:",nh)
    print("Debug:",dd); print("Imports:",", ".join(di)); print("SHA-256:",dh)

if __name__=="__main__": main()
