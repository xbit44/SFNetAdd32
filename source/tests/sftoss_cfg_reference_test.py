#!/usr/bin/env python3
"""Reference grammar and fixture regression for the SFToss32 v1.07 parser.

This tests the documented grammar and fixture expectations. The production C parser
is also compiled with -Wall -Wextra -Werror and audited by unified_build_selftest.py.
Actual Win32 runtime validation is performed on the user's XP/Windows 7 systems.
"""
from __future__ import annotations

import argparse
import re
from dataclasses import dataclass, field
from pathlib import Path

GLOBAL = {"INBOUND", "CONFDIR", "WORKDIR", "MSGDIR", "SYSTEM", "KEEPPROCESSED", "PROCESSEDDIR"}
LINK = {"ADDRESS", "HUB", "OUTDIR", "PKTPW", "NETMAILZONE", "AREA"}
ADDR_RE = re.compile(r"^(\d+):(\d+)/(\d+)(?:\.(\d+))?$")

@dataclass
class Link:
    name: str
    address: tuple[int, int, int, int] | None = None
    hub: tuple[int, int, int, int] | None = None
    outdir: str | None = None
    password: bool = False
    zones: list[tuple[int, int]] = field(default_factory=list)
    areas: list[str] = field(default_factory=list)

@dataclass
class Result:
    mode: str = "NONE"
    globals: dict[str, str] = field(default_factory=dict)
    links: list[Link] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def addr(value: str):
    m = ADDR_RE.fullmatch(value)
    if not m:
        return None
    vals = [int(x or 0) for x in m.groups()]
    if not 1 <= vals[0] <= 65535 or any(not 0 <= x <= 65535 for x in vals[1:]):
        return None
    return tuple(vals)


def zone(value: str):
    m = re.fullmatch(r"(\d+)(?:-(\d+))?", value)
    if not m:
        return None
    a, b = int(m.group(1)), int(m.group(2) or m.group(1))
    if not 1 <= a <= b <= 65535:
        return None
    return a, b


def parse(path: Path) -> Result:
    r = Result()
    current: Link | None = None
    named = False
    legacy = False
    all_zones: list[tuple[int, int]] = []
    all_areas: dict[str, str] = {}
    legacy_link: Link | None = None
    for lineno, raw in enumerate(path.read_text("latin-1").splitlines(), 1):
        line = raw.strip(" \t\r\n")
        if not line or line.startswith(";"):
            continue
        if line.startswith("["):
            if not line.endswith("]"):
                r.errors.append(f"{lineno}: malformed section")
                current = None
                continue
            inside = line[1:-1].strip()
            parts = inside.split(None, 1)
            if len(parts) != 2 or parts[0].upper() != "LINK":
                r.errors.append(f"{lineno}: unknown section")
                current = None
                continue
            name = parts[1].strip().upper()
            if not name or len(name) > 31:
                r.errors.append(f"{lineno}: invalid link name")
                current = None
                continue
            if legacy:
                r.errors.append(f"{lineno}: mixed legacy/multi")
            if any(x.name.casefold() == name.casefold() for x in r.links):
                r.errors.append(f"{lineno}: duplicate link")
                current = None
                continue
            if len(r.links) >= 16:
                r.errors.append(f"{lineno}: too many links")
                current = None
                continue
            named = True
            r.mode = "MULTI"
            current = Link(name)
            r.links.append(current)
            continue
        parts = line.split(None, 1)
        key = parts[0].upper()
        value = parts[1].strip() if len(parts) == 2 else ""
        if key in GLOBAL:
            if named or current:
                r.errors.append(f"{lineno}: global after link")
            else:
                r.globals[key] = value
            continue
        if key not in LINK:
            r.warnings.append(f"{lineno}: unknown {key}")
            continue
        if current is None:
            if named:
                r.errors.append(f"{lineno}: link directive outside block")
                continue
            if key in {"AREA", "NETMAILZONE"}:
                r.errors.append(f"{lineno}: {key} invalid in legacy")
                continue
            legacy = True
            r.mode = "LEGACY"
            if legacy_link is None:
                legacy_link = Link("DEFAULT")
                r.links = [legacy_link]
            current = legacy_link
        if key == "ADDRESS":
            current.address = addr(value)
            if current.address is None:
                r.errors.append(f"{lineno}: invalid address")
        elif key == "HUB":
            current.hub = addr(value)
            if current.hub is None:
                r.errors.append(f"{lineno}: invalid hub")
        elif key == "OUTDIR":
            current.outdir = value
            if not value or len(value) > 255:
                r.errors.append(f"{lineno}: invalid outdir")
        elif key == "PKTPW":
            if not value or len(value) > 8:
                r.errors.append(f"{lineno}: invalid pktpw")
            else:
                current.password = True
        elif key == "NETMAILZONE":
            z = zone(value)
            if z is None:
                r.errors.append(f"{lineno}: invalid zone")
            elif any(not (z[1] < a or z[0] > b) for a, b in all_zones):
                r.errors.append(f"{lineno}: overlapping zone")
            elif len(current.zones) >= 32:
                r.errors.append(f"{lineno}: too many zones")
            else:
                current.zones.append(z)
                all_zones.append(z)
        elif key == "AREA":
            tag = value.upper()
            if not 1 <= len(tag) <= 15 or any(ord(c) <= 32 or c == ":" or ord(c) == 127 for c in tag):
                r.errors.append(f"{lineno}: invalid area")
            elif tag in all_areas:
                r.errors.append(f"{lineno}: duplicate area")
            elif len(current.areas) >= 256:
                r.errors.append(f"{lineno}: too many areas")
            else:
                current.areas.append(tag)
                all_areas[tag] = current.name
        if legacy:
            current = None
    if named and legacy:
        r.errors.append("mixed legacy/multi")
    if not named and not legacy:
        r.errors.append("no link")
    if not r.globals.get("CONFDIR"):
        r.errors.append("missing CONFDIR")
    if not r.globals.get("MSGDIR"):
        r.errors.append("missing MSGDIR")
    for link in r.links:
        if link.address is None:
            r.errors.append(f"{link.name}: missing ADDRESS")
        if link.hub is None:
            r.errors.append(f"{link.name}: missing HUB")
        if not link.outdir:
            r.errors.append(f"{link.name}: missing OUTDIR")
        if r.mode == "MULTI" and not link.zones:
            r.errors.append(f"{link.name}: missing NETMAILZONE")
    for i, a in enumerate(r.links):
        for b in r.links[i + 1:]:
            if a.address is not None and a.address == b.address:
                r.errors.append("duplicate address")
            if a.hub is not None and a.hub == b.hub:
                r.errors.append("duplicate hub")
            if a.outdir and b.outdir and a.outdir.casefold() == b.outdir.casefold():
                r.errors.append("duplicate outdir")
    return r


def generated_limit_tests(tmp: Path):
    globals_ = "CONFDIR C:\\SF\nMSGDIR C:\\SF\\MESSAGE\n"
    links = []
    for i in range(17):
        links.append(f"[LINK L{i}]\nADDRESS {i+1}:1/1\nHUB {i+1}:1/2\nOUTDIR C:\\O{i}\nNETMAILZONE {i+1}\n")
    p = tmp / "too_many_links.cfg"
    p.write_text(globals_ + "".join(links), encoding="latin-1")
    assert parse(p).errors
    zones = "\n".join(f"NETMAILZONE {100+i}" for i in range(33))
    p = tmp / "too_many_zones.cfg"
    p.write_text(globals_ + f"[LINK L]\nADDRESS 1:1/1\nHUB 1:1/2\nOUTDIR C:\\O\n{zones}\n", encoding="latin-1")
    assert any("too many zones" in e for e in parse(p).errors)
    areas = "\n".join(f"AREA A{i:03d}" for i in range(257))
    p = tmp / "too_many_areas.cfg"
    p.write_text(globals_ + f"[LINK L]\nADDRESS 1:1/1\nHUB 1:1/2\nOUTDIR C:\\O\nNETMAILZONE 1\n{areas}\n", encoding="latin-1")
    assert any("too many areas" in e for e in parse(p).errors)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("fixture_dir", type=Path)
    ap.add_argument("--tmp", type=Path, required=True)
    args = ap.parse_args()
    f = args.fixture_dir
    valid = {
        "MULTILINK_VALID.CFG": ("MULTI", 2, [6, 10]),
        "LEGACY_VALID.CFG": ("LEGACY", 1, [0]),
        "MULTILINK_LOWERCASE.CFG": ("MULTI", 2, [1, 1]),
        "UNKNOWN_WARNING.CFG": ("MULTI", 1, [1]),
    }
    for name, (mode, count, areas) in valid.items():
        r = parse(f / name)
        assert not r.errors, (name, r.errors)
        assert r.mode == mode and len(r.links) == count
        assert [len(x.areas) for x in r.links] == areas
        if name == "UNKNOWN_WARNING.CFG":
            assert r.warnings
    invalid = sorted(f.glob("INVALID_*.CFG"))
    assert invalid
    for path in invalid:
        r = parse(path)
        assert r.errors, f"{path.name} unexpectedly passed"
    prod = parse(f / "MULTILINK_VALID.CFG")
    assert prod.links[0].password is True and prod.links[1].password is False
    assert prod.links[0].areas == ["NET105CHAT", "SPITFIRE", "SYNCHRONET", "BBS_ADS", "FIDOTEST", "ESSNASA"]
    assert prod.links[1].areas[-1] == "0N-TEST"
    args.tmp.mkdir(parents=True, exist_ok=True)
    generated_limit_tests(args.tmp)
    print(f"PASS: {len(valid)} valid CFG fixtures")
    print(f"PASS: {len(invalid)} invalid CFG fixtures")
    print("PASS: legacy DEFAULT and multi-link modes")
    print("PASS: password state is SET/NONE only")
    print("PASS: link/zone/AREA limits and conflict rules")

if __name__ == "__main__":
    main()
