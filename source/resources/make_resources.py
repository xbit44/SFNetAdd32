#!/usr/bin/env python3
"""Build SFNetAdd32.ico and a Microsoft .res file without an external RC compiler."""
from __future__ import annotations
import io, struct, sys
from pathlib import Path
from PIL import Image

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "SFNetAdd32-icon-source.png"
ICO = ROOT / "SFNetAdd32.ico"
RES = ROOT / "SFNetAdd32.res"
SIZES = [(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)]
ICON_GROUP_ID = 101
LANG_EN_US = 0x0409


def make_ico() -> None:
    im = Image.open(SRC).convert("RGBA")
    w, h = im.size
    side = min(w, h)
    left = (w - side) // 2
    top = (h - side) // 2
    im = im.crop((left, top, left + side, top + side))
    # Pillow writes a valid multi-image Windows ICO. LANCZOS gives the dog
    # enough detail to remain readable while the source retains its pixel look.
    im.save(ICO, format="ICO", sizes=SIZES, bitmap_format="bmp")


def parse_ico(path: Path):
    data = path.read_bytes()
    reserved, typ, count = struct.unpack_from("<HHH", data, 0)
    if reserved != 0 or typ != 1 or count < 1:
        raise ValueError("not a Windows icon file")
    entries = []
    off = 6
    for i in range(count):
        width, height, colors, reserved2, planes, bpp, size, image_off = struct.unpack_from("<BBBBHHII", data, off)
        blob = data[image_off:image_off+size]
        entries.append((width, height, colors, reserved2, planes, bpp, blob))
        off += 16
    return entries


def ord_id(value: int) -> bytes:
    return struct.pack("<HH", 0xFFFF, value)


def align4(b: bytearray) -> None:
    while len(b) & 3:
        b.append(0)


def res_entry(rtype: int, name: int, payload: bytes, lang: int = LANG_EN_US, flags: int = 0x0030) -> bytes:
    # Microsoft .RES record: DataSize, HeaderSize, TYPE, NAME, padding,
    # DataVersion, MemoryFlags, LanguageId, Version, Characteristics, payload.
    variable = bytearray()
    variable += ord_id(rtype)
    variable += ord_id(name)
    align4(variable)
    fixed_tail = struct.pack("<IHHII", 0, flags, lang, 0, 0)
    header_size = 8 + len(variable) + len(fixed_tail)
    out = bytearray(struct.pack("<II", len(payload), header_size))
    out += variable
    out += fixed_tail
    out += payload
    align4(out)
    return bytes(out)


def make_res() -> None:
    entries = parse_ico(ICO)
    out = bytearray()
    # Required null resource header.
    out += struct.pack("<II", 0, 32)
    out += ord_id(0) + ord_id(0)
    out += struct.pack("<IHHII", 0, 0, 0, 0, 0)
    # Individual RT_ICON resources.
    for idx, ent in enumerate(entries, 1):
        out += res_entry(3, idx, ent[6])
    # RT_GROUP_ICON directory references the RT_ICON IDs above.
    group = bytearray(struct.pack("<HHH", 0, 1, len(entries)))
    for idx, ent in enumerate(entries, 1):
        width, height, colors, reserved2, planes, bpp, blob = ent
        group += struct.pack("<BBBBHHIH", width, height, colors, reserved2, planes, bpp, len(blob), idx)
    out += res_entry(14, ICON_GROUP_ID, bytes(group))
    RES.write_bytes(out)


def main() -> int:
    if not SRC.exists():
        print(f"missing {SRC}", file=sys.stderr)
        return 1
    make_ico()
    make_res()
    print(f"Built {ICO.name} and {RES.name}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
