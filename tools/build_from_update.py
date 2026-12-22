"""Build include/profile.hpp from update/hyperion.hpp (Credoxy 3.6.1 dump).

The shipped gen_profile_cpp.py only understands the old 4-TLS / `rules` /
`challenge_constants` schema. The /update dump is a different schema (3 TLS,
`kServices`, no challenge array) so that tool crashes. This one parses the
3.6.1 dump directly, fills IMAGE_TIMESTAMP / TEXT_HEAD / TEXT_VSIZE from the
live (packed) exe on disk, reuses the proven IMPORTS/RULES/CHALLENGE already
in src/profile.cpp (identical build), and emits the C++ header.

Usage: python tools/build_from_update.py <update/hyperion.hpp> <live exe>
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gen_profile_cpp import emit_cpp, parse_pe

CPP_ROOT = Path(__file__).resolve().parent.parent


def u32_consts(text: str) -> dict[str, int]:
    return {k: int(v, 0) for k, v in
            re.findall(r"inline constexpr std::uint32_t (\w+)\s*=\s*(0x[0-9A-Fa-f]+|\d+);", text)}


def str_consts(text: str) -> dict[str, str]:
    return dict(re.findall(r'inline constexpr std::string_view (\w+)\s*=\s*"([^"]*)";', text))


def bool_consts(text: str) -> dict[str, str]:
    return dict(re.findall(r"inline constexpr bool (\w+)\s*=\s*(true|false);", text))


def array_bytes(text: str, name: str, count: int) -> list[str]:
    m = re.search(r"std::array<unsigned char,\s*(\d+)>\s+" + name + r"\s*\{([^}]*)\};", text, re.S)
    if not m:
        raise RuntimeError(f"missing array {name}")
    vals = [f"0x{int(v, 16):02X}" for v in re.findall(r"0x[0-9A-Fa-f]+", m.group(2))]
    if len(vals) != count:
        raise RuntimeError(f"{name}: got {len(vals)} bytes, expected {count}")
    return vals


def tls_rvas(text: str) -> list[str]:
    m = re.search(r"std::array<std::uint32_t,\s*\d+>\s+tls_rvas\s*\{([^}]*)\};", text, re.S)
    if not m:
        raise RuntimeError("missing tls_rvas")
    vals = [f"0x{int(v, 16):08X}" for v in re.findall(r"0x[0-9A-Fa-f]+", m.group(1))]
    while len(vals) < 4:
        vals.append("0x00000000")
    return vals[:4]


def imports_hpp(text: str) -> list[tuple[str, str, str]]:
    m = re.search(r"std::array<Import,\s*\d+>\s+imports\s*\{\{(.*?)\}\};", text, re.S)
    rows = re.findall(r'\{"([^"]+)","([^"]+)",(0x[0-9A-Fa-f]+)\}', m.group(1))
    return [(mod, sym, f"0x{int(r, 16):08X}") for mod, sym, r in rows]


def services_hpp(text: str) -> list[tuple[int, int, int, int, int]]:
    m = re.search(r"kServices\[\]\s*=\s*\{(.*?)\};", text, re.S)
    return [(int(f), int(s, 16), int(r), int(x), int(k))
            for f, s, r, x, k in
            re.findall(r"\{(-?\d+),(0x[0-9A-Fa-f]+),(\d+),(\d+),(\d+)\}", m.group(1))]


def imports_cpp(text: str) -> list[tuple[str, str, str]]:
    m = re.search(r"const Import IMPORTS\[IMPORT_COUNT\]\s*=\s*\{(.*?)\};", text, re.S)
    rows = re.findall(r'\{\s*"([^"]+)",\s*"([^"]+)",\s*(0x[0-9A-Fa-f]+)\s*\}', m.group(1))
    return [(mod, sym, f"0x{int(r, 16):08X}") for mod, sym, r in rows]


def rules_cpp(text: str):
    m = re.search(r"const Rule RULES\[RULE_COUNT\]\s*=\s*\{(.*?)\};", text, re.S)
    out = []
    for f, ret, rcx, req, svc, ok in re.findall(
            r"\{\s*(-?\d+),\s*(0x[0-9A-Fa-f]+),\s*(\d+),\s*(true|false),\s*Service::(\w+),\s*(0x[0-9A-Fa-f]+)\s*\}",
            m.group(1)):
        out.append((f, f"0x{int(ret, 16):08X}", rcx, req, svc, f"0x{int(ok, 16):08X}"))
    return out


def challenge_cpp(text: str, count: int = 128) -> list[str]:
    m = re.search(r"const uint8_t CHALLENGE\[128\]\s*=\s*\{(.*?)\};", text, re.S)
    vals = [f"0x{int(v, 16):02X}" for v in re.findall(r"0x[0-9A-Fa-f]+", m.group(1))]
    if len(vals) != count:
        raise RuntimeError(f"CHALLENGE: got {len(vals)}, expected {count}")
    return vals


def hx(v: int) -> str:
    return f"0x{v:08X}"


def main() -> int:
    if len(sys.argv) < 3:
        print("usage: build_from_update.py <hyperion.hpp> <live exe>", file=sys.stderr)
        return 1
    hpp_path = Path(sys.argv[1]).resolve()
    live_path = Path(sys.argv[2]).resolve()
    hpp = hpp_path.read_text(encoding="utf-8")
    cpp_path = CPP_ROOT / "src" / "profile.cpp"
    cpp = cpp_path.read_text(encoding="utf-8")

    S, B, U = str_consts(hpp), bool_consts(hpp), u32_consts(hpp)
    imports = imports_cpp(cpp)
    rules = rules_cpp(cpp)
    challenge = challenge_cpp(cpp)

    svc = services_hpp(hpp)
    if len(svc) != len(rules):
        raise RuntimeError(f"kServices={len(svc)} != RULES={len(rules)}")
    for i, ((fault, site, rcx, rax, kind), (rf, rret, rrcx, rreq, rsvc, rok)) in enumerate(zip(svc, rules)):
        if site != int(rret, 16) or fault != int(rf):
            raise RuntimeError(f"kServices[{i}] {fault:#x}@{site:#x} != RULES {rf}@{rret}")

    pe = parse_pe(live_path)
    t_va, t_vsize, t_raw, t_rsize = pe["sections"][".text"]
    text_head = [f"0x{b:02X}" for b in pe["bytes"][t_raw:t_raw + 32]]
    timestamp = pe["timestamp"]

    text_map = U["text_bytes"]
    u32 = [
        ("DECRYPTED_IMAGE_SIZE", hx(U["decrypted_image_size"])),
        ("IMAGE_SIZE", hx(U["image_size"])),
        ("ORIGINAL_ENTRY", hx(U["original_entry"])),
        ("IMAGE_TIMESTAMP", hx(timestamp)),
        ("TEXT_RVA", hx(U["text_rva"])),
        ("TEXT_MAP", hx(text_map)),
        ("PAYLOAD_TEXT", hx(U["payload_text"])),
        ("PROFILE_PAD_BYTES", hx(U["pad_bytes"])),
        ("UNWIND_RVA", hx(U["unwind_rva"])),
        ("UNWIND_COUNT", hx(U["unwind_count"])),
        ("LUA_RVA", hx(U["lua_rva"])),
        ("PNG_RVA", hx(U["png_rva"])),
        ("IDENTITY_RVA", hx(U["identity_rva"])),
        ("TRAY_SPAWN", hx(U["tray_spawn"])),
        ("TRAY_CLOSE", hx(U["tray_close"])),
        ("TRAY_CLOSE_TARGET", hx(U["tray_close_target"])),
        ("MUX_RVA", hx(U["mux_rva"])),
        ("PROXY_RVA", hx(U["proxy_rva"])),
        ("HYPERION_TIMESTAMP", hx(U["hyperion_timestamp"])),
        ("HYPERION_IMAGE_SIZE", hx(U["hyperion_image_size"])),
        ("RAW_TASKSCHEDULER", hx(U["rawTaskscheduler"])),
        ("HEARTBEAT_NAME", hx(U["heartbeatName"])),
        ("JOB_START", hx(U["jobStart"])),
        ("HEARTBEAT_NAME_OFFSET", hx(U["heartbeatNameOffset"])),
        ("K_YARA", hx(U["kYara"])),
        ("K_YARA_IN", hx(U["kYaraIn"])),
        ("K_YARA_FREE", hx(U["kYaraFree"])),
        ("K_PKT", hx(U["kPkt"])),
        ("K_ID_JSON", hx(U["kIdJson"])),
        ("MAIN_CALL_RVA", hx(U["MAIN_CALL_RVA"])),
        ("MAIN_RESUME_RVA", hx(U["MAIN_RESUME_RVA"])),
        ("MAIN_INIT_RVA", hx(U["MAIN_INIT_RVA"])),
        ("CODECVT_JNE_RVA", hx(U["CODECVT_JNE_RVA"])),
        ("KILL1_RVA", hx(U["KILL1_RVA"])),
        ("KILL2_RVA", hx(U["KILL2_RVA"])),
        ("RESTORED_ENTRY", hx(U["restored_entry"])),
        ("PROFILE_RESTORED_ENTRY", hx(U["restored_entry"])),
        ("WATERMARK_ENTRY", hx(U["restored_entry"])),
        ("TEXT_VSIZE", hx(t_vsize)),
        ("TEXT_PAD", "TEXT_MAP - TEXT_VSIZE"),
        ("UNWIND_SIZE", "UNWIND_COUNT * 12"),
        ("PAYLOAD_SIZE", "TEXT_MAP + 8 + UNWIND_SIZE"),
    ]

    data = {
        "str_consts": [
            ("CLIENT_VERSION", S["client_version"]),
            ("CLIENT_BUILD", S["client_build"]),
            ("SOURCE_SHA256", S["source_sha256"]),
            ("TRAP_PAYLOAD_SHA256", S["source_sha256"]),
            ("PAYLOAD_RESTORE_SHA256", S["payload_sha256"]),
            ("PAYLOAD_ARCHIVE", S["payload_archive"]),
        ],
        "bool_consts": [
            ("PROTECTED_SERVICES_VERIFIED", B["protected_services_verified"]),
            ("SERVICE_SUCCESS_VALUES_VERIFIED", B["service_success_values_verified"]),
            ("TLS_CALLBACK_ORDER_VERIFIED", B["tls_callback_order_verified"]),
            ("CHALLENGE_CONSTANTS_VERIFIED", B["challenge_constants_verified"]),
            ("ORIGINAL_HOST_HEADERS_VERIFIED", B["original_host_headers_verified"]),
            ("RUNTIME_VERIFIED", B["runtime_verified"]),
        ],
        "u32_consts": u32,
        "u64_consts": [("PAYLOAD_COUNT", "UNWIND_COUNT")],
        "tls_rvas": tls_rvas(hpp),
        "text_head": text_head,
        "png_expected": array_bytes(hpp, "png_expected", 7),
        "png_replacement": array_bytes(hpp, "png_replacement", 7),
        "lua_expected": array_bytes(hpp, "lua_expected", 10),
        "tray_spawn_exp": array_bytes(hpp, "tray_spawn_expected", 6),
        "tray_close_exp": array_bytes(hpp, "tray_close_expected", 6),
        "tray_close_rep": array_bytes(hpp, "tray_close_replacement", 6),
        "challenge": challenge,
        "imports": imports,
        "rules": rules,
    }

    tmp_cpp = CPP_ROOT / "build" / "_profile_preview.cpp"
    tmp_cpp.parent.mkdir(exist_ok=True)
    emit_cpp(data, CPP_ROOT / "include" / "profile.hpp", tmp_cpp, CPP_ROOT / "res" / "version.rc")

    print(f"hpp: {S['client_build']}  imports={len(imports)} rules={len(rules)}")
    print(f"live: IMAGE_SIZE={hx(U['image_size'])} ENTRY={hx(U['original_entry'])} "
          f"TS={hx(timestamp)} TEXT_VSIZE={hx(t_vsize)}")
    print(f"live .text head: {' '.join(f'{b:02X}' for b in pe['bytes'][t_raw:t_raw+8])} ...")
    print(f"restored_entry={hx(U['restored_entry'])} decrypted_image_size={hx(U['decrypted_image_size'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
