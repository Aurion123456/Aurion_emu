"""Build assets/payload.zst directly from a decrypted client EXE."""
from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

import zstandard as zstd

TRAP = b"\x0f\x0b\xcc\xcc"
MAX_TRAPS = 16


def main() -> int:
    cpp_root = Path(__file__).resolve().parent.parent
    if len(sys.argv) < 2:
        print(f"usage: {sys.argv[0]} <decrypted.exe|payload.bin> [out.zst] [--level 19]", file=sys.stderr)
        return 1

    src = Path(sys.argv[1]).resolve()
    dst = Path(sys.argv[2]).resolve() if len(sys.argv) >= 3 and not sys.argv[2].startswith("--") else (cpp_root / "assets" / "payload.zst")
    level = 19
    if "--level" in sys.argv:
        idx = sys.argv.index("--level")
        level = int(sys.argv[idx + 1])

    b = src.read_bytes()
    is_pe = len(b) >= 0x40 and b[:2] == b"MZ"
    if is_pe:
        e = struct.unpack_from("<I", b, 0x3C)[0]
        nsec = struct.unpack_from("<H", b, e + 6)[0]
        opt = struct.unpack_from("<H", b, e + 20)[0]
        table = e + 24 + opt

        sections: dict[str, tuple[int, int, int, int]] = {}
        for i in range(nsec):
            o = table + i * 40
            name = b[o:o + 8].rstrip(b"\0").decode(errors="replace")
            vsize, va, raw_size, raw = struct.unpack_from("<IIII", b, o + 8)
            sections[name] = (va, vsize, raw, raw_size)

        text = sections[".text"]
        pdata = sections[".pdata"]
        text_map = text[3]
        text_vsize = text[1]
        max_unwind_sz = sections[""][1] if "" in sections and sections[""][1] > 0x10000 else pdata[1]
        count = min(pdata[1], max_unwind_sz) // 12
        pdata_size = count * 12

        raw_payload = bytearray()
        raw_payload += b[text[2]:text[2] + text_map]
        raw_payload += struct.pack("<Q", count)
        pdata_buf = bytearray(b[pdata[2]:pdata[2] + pdata_size])
        unwind_dst_rva = sections[""][0] if "" in sections and sections[""][1] > 0x10000 else pdata[0]
        if count >= 2 and pdata_size >= 12:
            dummy_ui_rva = unwind_dst_rva + pdata_size - 4
            relocated = 0
            for idx in range(count - 1):
                off = idx * 12 + 8
                ui_rva = struct.unpack_from("<I", pdata_buf, off)[0]
                if ui_rva >= pdata[0] or ui_rva >= unwind_dst_rva + pdata_size:
                    struct.pack_into("<I", pdata_buf, off, dummy_ui_rva)
                    relocated += 1
            if relocated > 0:
                struct.pack_into("<III", pdata_buf, pdata_size - 12, 0xFFFFFFF0, 0xFFFFFFF4, 0x00000001)
                print(f"  relocated {relocated} out-of-image UNWIND_INFO RVAs -> 0x{dummy_ui_rva:X}")
        raw_payload += pdata_buf

        traps = raw_payload[:text_vsize].count(TRAP)
        if traps > MAX_TRAPS:
            raise SystemExit(f"trap encoding detected: {traps} signatures")

        expected = text_map + 8 + pdata_size
        if len(raw_payload) != expected:
            raise SystemExit(f"payload size {len(raw_payload)} != {expected}")
    else:
        if len(b) < 1024:
            raise SystemExit(f"raw .bin payload too small: {len(b)} bytes")
        raw_payload = bytearray(b)
        text_map = 0
        text_vsize = 0
        count = 0
        traps = raw_payload.count(TRAP)
        if traps > MAX_TRAPS:
            raise SystemExit(f"trap encoding detected: {traps} signatures")

    sha256 = hashlib.sha256(raw_payload).hexdigest()
    cctx = zstd.ZstdCompressor(level=level, threads=-1)
    compressed = cctx.compress(bytes(raw_payload))

    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(compressed)

    ratio = len(compressed) * 100.0 / len(raw_payload)
    print(f"make_payload: {dst}")
    print(f"  raw={len(raw_payload)} zst={len(compressed)} ({ratio:.2f}%)")
    print(f"  sha256={sha256}")
    if is_pe:
        print(f"  TEXT_MAP=0x{text_map:X} TEXT_VSIZE=0x{text_vsize:X} TEXT_PAD=0x{text_map - text_vsize:X} UNWIND_COUNT=0x{count:X}")
    else:
        print(f"  mode=raw_bin traps={traps}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
