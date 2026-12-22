"""Generate C++ include/profile.hpp, src/profile.cpp, and sync res/version.rc
from a hyperion*.hpp profile (plus optional --exe / --live) or a legacy profile.rs.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import struct
import sys
from pathlib import Path


SERVICES = [
    "Acknowledge1", "Acknowledge2", "Acknowledge3", "Acknowledge4",
    "Acknowledge5", "Acknowledge6", "Acknowledge7",
    "Timing1", "Notice1", "Challenge1",
    "Callbacks1", "Callbacks2", "Callbacks3", "Callbacks4", "Callbacks5", "Callbacks6",
    "Records1", "Records2",
]

SVC_MAP = {
    "acknowledge_1": "Acknowledge1", "acknowledge_2": "Acknowledge2",
    "acknowledge_3": "Acknowledge3", "acknowledge_4": "Acknowledge4",
    "acknowledge_5": "Acknowledge5", "acknowledge_6": "Acknowledge6",
    "acknowledge_7": "Acknowledge7",
    "timing_1": "Timing1", "notice_1": "Notice1", "challenge_1": "Challenge1",
    "callbacks_1": "Callbacks1", "callbacks_2": "Callbacks2",
    "callbacks_3": "Callbacks3", "callbacks_4": "Callbacks4",
    "callbacks_5": "Callbacks5", "callbacks_6": "Callbacks6",
    "records_1": "Records1", "records_2": "Records2",
}


def parse_pe(path: Path) -> dict:
    b = path.read_bytes()
    e = struct.unpack_from("<I", b, 0x3C)[0]
    timestamp = struct.unpack_from("<I", b, e + 8)[0]
    nsec = struct.unpack_from("<H", b, e + 6)[0]
    opt = struct.unpack_from("<H", b, e + 20)[0]
    ep = struct.unpack_from("<I", b, e + 24 + 16)[0]
    size_of_image = struct.unpack_from("<I", b, e + 24 + 56)[0]
    table = e + 24 + opt
    sections = {}
    for i in range(nsec):
        o = table + i * 40
        name = b[o:o + 8].rstrip(b"\0").decode(errors="replace")
        vsize, va, raw_size, raw = struct.unpack_from("<IIII", b, o + 8)
        sections[name] = (va, vsize, raw, raw_size)
    return {
        "bytes": b,
        "timestamp": timestamp,
        "ep": ep,
        "size_of_image": size_of_image,
        "sections": sections,
    }


def resolve_watermark_entry(b: bytes, text_va: int, text_raw: int, ep: int) -> int:
    off = text_raw + (ep - text_va)
    if off >= 0 and off + 19 <= len(b) and b[off:off + 3] == b"\x48\x8d\x05" and b[off + 14] == 0xE9:
        disp = struct.unpack_from("<i", b, off + 15)[0]
        return ep + 19 + disp
    return ep


def resolve_watermark_payload(payload: bytes, watermark_rva: int, text_rva: int, image_size: int) -> int:
    off = watermark_rva - text_rva
    if (
        0 <= off
        and off + 19 <= len(payload)
        and payload[off:off + 3] == b"\x48\x8d\x05"
        and payload[off + 14] == 0xE9
    ):
        disp = struct.unpack_from("<i", payload, off + 15)[0]
        target = watermark_rva + 19 + disp
        if text_rva <= target < image_size:
            return target
    raise RuntimeError(
        f"payload watermark thunk not found at RVA 0x{watermark_rva:X} (offset 0x{off:X})"
    )


def parse_hyperion_hpp(
    text: str, exe_path: Path | None, live_path: Path | None, payload_path: Path | None = None
) -> dict:
    strs = dict(re.findall(r'inline constexpr std::string_view (\w+) = "([^"]*)";', text))
    bools = dict(re.findall(r'inline constexpr bool (\w+) = (true|false);', text))
    u32s = dict(re.findall(r'inline constexpr std::uint32_t (\w+) = (0x[0-9A-Fa-f]+|\d+);', text))

    def get_bytes(name: str) -> list[str]:
        m = re.search(rf'inline constexpr std::array<[^,]+,\s*\d+>\s+{name}\s*\{{(.*?)\}};', text, re.S)
        if not m:
            raise RuntimeError(f"missing {name} in header")
        vals = re.findall(r'0x[0-9A-Fa-f]+', m.group(1))
        return [f"0x{int(v, 16):02X}" for v in vals]

    tls_m = re.search(r'inline constexpr std::array<std::uint32_t,\s*4>\s+tls_rvas\s*\{(.*?)\};', text, re.S)
    tls_rvas = [f"0x{int(v, 16):08X}" for v in re.findall(r'0x[0-9A-Fa-f]+', tls_m.group(1))]

    imp_m = re.search(r'inline constexpr std::array<Import,\s*\d+>\s+imports\s*\{\{(.*?)\}\};', text, re.S)
    imports = re.findall(r'\{"([^"]+)","([^"]+)",(0x[0-9A-Fa-f]+)\}', imp_m.group(1))
    imports = [(m, s, f"0x{int(r, 16):08X}") for m, s, r in imports]

    rule_m = re.search(r'inline constexpr std::array<Rule,\s*\d+>\s+rules\s*\{\{(.*?)\}\};', text, re.S)
    rules_raw = re.findall(
        r'\{(-?\d+),(0x[0-9A-Fa-f]+),(\d+),(true|false),Service::(\w+),(0x[0-9A-Fa-f]+u?|\d+)\}',
        rule_m.group(1),
    )
    rules = []
    for fault, ret_rva, rcx_m, rcx_req, svc, ok_rax in rules_raw:
        ok_val = int(ok_rax.rstrip("u"), 0)
        rules.append((fault, f"0x{int(ret_rva, 16):08X}", rcx_m, rcx_req, SVC_MAP[svc], f"0x{ok_val:08X}"))

    text_map = int(u32s["text_bytes"], 0)
    unwind_count = int(u32s["unwind_count"], 0)
    text_vsize = text_map - int(u32s.get("pad_bytes", "0x200"), 0)
    restored_entry = int(u32s["restored_entry"], 0)
    watermark_entry = restored_entry
    payload_sha = strs["payload_sha256"]
    image_timestamp = 0
    text_head = ["0x00"] * 32

    if exe_path and exe_path.is_file():
        pe = parse_pe(exe_path)
        t_va, t_vsize, t_raw, t_raw_sz = pe["sections"][".text"]
        p_va, p_vsize, p_raw, _ = pe["sections"][".pdata"]
        text_vsize = t_vsize
        text_map = t_raw_sz
        unwind_count = p_vsize // 12
        watermark_entry = pe["ep"]
        restored_entry = resolve_watermark_entry(pe["bytes"], t_va, t_raw, watermark_entry)
        raw_payload = pe["bytes"][t_raw:t_raw + text_map] + struct.pack("<Q", unwind_count) + pe["bytes"][p_raw:p_raw + unwind_count * 12]
        payload_sha = hashlib.sha256(raw_payload).hexdigest()

    if not live_path:
        default_live = Path(rf"C:\Users\ezan\Documents\exploitstrap\Versions\version-{strs['client_version']}\RobloxPlayerBeta.exe")
        if default_live.is_file():
            live_path = default_live

    if live_path and live_path.is_file():
        lpe = parse_pe(live_path)
        image_timestamp = lpe["timestamp"]
        _, live_t_vsize, lt_raw, _ = lpe["sections"][".text"]
        text_head = [f"0x{b:02X}" for b in lpe["bytes"][lt_raw:lt_raw + 32]]
        if not (exe_path and exe_path.is_file()):
            text_vsize = live_t_vsize

    if payload_path and payload_path.is_file():
        payload_bytes = payload_path.read_bytes()
        actual_sha = hashlib.sha256(payload_bytes).hexdigest()
        if actual_sha.lower() != payload_sha.lower():
            raise RuntimeError(
                f"payload sha256 mismatch: got {actual_sha}, header says {payload_sha}"
            )
        if not (exe_path and exe_path.is_file()):
            watermark_entry = int(u32s["restored_entry"], 0)
            restored_entry = resolve_watermark_payload(
                payload_bytes, watermark_entry, int(u32s["text_rva"], 0), int(u32s["image_size"], 0)
            )

    def hx32(val: int) -> str:
        return f"0x{val:08X}"

    str_consts = [
        ("CLIENT_VERSION", strs["client_version"]),
        ("CLIENT_BUILD", strs["client_build"]),
        ("SOURCE_SHA256", strs["source_sha256"]),
        ("TRAP_PAYLOAD_SHA256", strs["source_sha256"]),
        ("PAYLOAD_RESTORE_SHA256", payload_sha),
        ("PAYLOAD_ARCHIVE", "payload.zst"),
    ]
    bool_consts = [
        ("PROTECTED_SERVICES_VERIFIED", bools.get("protected_services_verified", "false")),
        ("SERVICE_SUCCESS_VALUES_VERIFIED", bools.get("service_success_values_verified", "false")),
        ("TLS_CALLBACK_ORDER_VERIFIED", bools.get("tls_callback_order_verified", "false")),
        ("CHALLENGE_CONSTANTS_VERIFIED", bools.get("challenge_constants_verified", "false")),
        ("ORIGINAL_HOST_HEADERS_VERIFIED", bools.get("original_host_headers_verified", "false")),
        ("RUNTIME_VERIFIED", bools.get("runtime_verified", "false")),
    ]
    u32_consts = [
        ("DECRYPTED_IMAGE_SIZE", hx32(int(u32s["decrypted_image_size"], 0))),
        ("IMAGE_SIZE", hx32(int(u32s["image_size"], 0))),
        ("ORIGINAL_ENTRY", hx32(int(u32s["original_entry"], 0))),
        ("IMAGE_TIMESTAMP", hx32(image_timestamp)),
        ("TEXT_RVA", hx32(int(u32s["text_rva"], 0))),
        ("TEXT_MAP", hx32(text_map)),
        ("PAYLOAD_TEXT", hx32(int(u32s["payload_text"], 0))),
        ("PROFILE_PAD_BYTES", hx32(int(u32s["pad_bytes"], 0))),
        ("UNWIND_RVA", hx32(int(u32s["unwind_rva"], 0))),
        ("UNWIND_COUNT", hx32(unwind_count)),
        ("LUA_RVA", hx32(int(u32s["lua_rva"], 0))),
        ("PNG_RVA", hx32(int(u32s["png_rva"], 0))),
        ("IDENTITY_RVA", hx32(int(u32s["identity_rva"], 0))),
        ("TRAY_SPAWN", hx32(int(u32s["tray_spawn"], 0))),
        ("TRAY_CLOSE", hx32(int(u32s["tray_close"], 0))),
        ("TRAY_CLOSE_TARGET", hx32(int(u32s["tray_close_target"], 0))),
        ("MUX_RVA", hx32(int(u32s["mux_rva"], 0))),
        ("PROXY_RVA", hx32(int(u32s["proxy_rva"], 0))),
        ("HYPERION_TIMESTAMP", hx32(int(u32s["hyperion_timestamp"], 0))),
        ("HYPERION_IMAGE_SIZE", hx32(int(u32s["hyperion_image_size"], 0))),
        ("RAW_TASKSCHEDULER", hx32(int(u32s["rawTaskscheduler"], 0))),
        ("HEARTBEAT_NAME", hx32(int(u32s["heartbeatName"], 0))),
        ("JOB_START", hx32(int(u32s["jobStart"], 0))),
        ("HEARTBEAT_NAME_OFFSET", hx32(int(u32s["heartbeatNameOffset"], 0))),
        ("K_YARA", hx32(int(u32s["kYara"], 0))),
        ("K_YARA_IN", hx32(int(u32s["kYaraIn"], 0))),
        ("K_YARA_FREE", hx32(int(u32s["kYaraFree"], 0))),
        ("K_PKT", hx32(int(u32s["kPkt"], 0))),
        ("K_ID_JSON", hx32(int(u32s["kIdJson"], 0))),
        ("MAIN_CALL_RVA", hx32(int(u32s["MAIN_CALL_RVA"], 0))),
        ("MAIN_RESUME_RVA", hx32(int(u32s["MAIN_RESUME_RVA"], 0))),
        ("MAIN_INIT_RVA", hx32(int(u32s["MAIN_INIT_RVA"], 0))),
        ("CODECVT_JNE_RVA", hx32(int(u32s["CODECVT_JNE_RVA"], 0))),
        ("KILL1_RVA", hx32(int(u32s["KILL1_RVA"], 0))),
        ("KILL2_RVA", hx32(int(u32s["KILL2_RVA"], 0))),
        ("RESTORED_ENTRY", hx32(restored_entry)),
        ("PROFILE_RESTORED_ENTRY", hx32(int(u32s["restored_entry"], 0))),
        ("WATERMARK_ENTRY", hx32(watermark_entry)),
        ("TEXT_VSIZE", hx32(text_vsize)),
        ("TEXT_PAD", "TEXT_MAP - TEXT_VSIZE"),
        ("UNWIND_SIZE", "UNWIND_COUNT * 12"),
        ("PAYLOAD_SIZE", "TEXT_MAP + 8 + UNWIND_SIZE"),
    ]
    u64_consts = [("PAYLOAD_COUNT", "UNWIND_COUNT")]

    device_io_rva = next((int(r, 16) for _, s, r in imports if s == "DeviceIoControl"), 0)
    getproc_rva = next((int(r, 16) for _, s, r in imports if s == "GetProcAddress"), 0)

    return {
        "str_consts": str_consts,
        "bool_consts": bool_consts,
        "u32_consts": u32_consts,
        "u64_consts": u64_consts,
        "tls_rvas": tls_rvas,
        "text_head": text_head,
        "png_expected": get_bytes("png_expected"),
        "png_replacement": get_bytes("png_replacement"),
        "lua_expected": get_bytes("lua_expected"),
        "tray_spawn_exp": get_bytes("tray_spawn_expected"),
        "tray_close_exp": get_bytes("tray_close_expected"),
        "tray_close_rep": get_bytes("tray_close_replacement"),
        "challenge": get_bytes("challenge_constants"),
        "imports": imports,
        "rules": rules,
    }


def parse_profile_rs(text: str) -> dict:
    def extract_array(name: str) -> str:
        m = re.search(rf'pub (?:const|static) {name}: \[[^\]]+\] = \[(.*?)\];', text, re.S)
        if not m:
            raise RuntimeError(f"missing {name}")
        return m.group(1)

    device_io_rva = next((int(r, 16) for _, s, r in imports if s == "DeviceIoControl"), 0)
    getproc_rva = next((int(r, 16) for _, s, r in imports if s == "GetProcAddress"), 0)

    return {
        "str_consts": re.findall(r'pub const (\w+): &str = "([^"]*)";', text),
        "bool_consts": re.findall(r'pub const (\w+): bool = (true|false);', text),
        "u32_consts": re.findall(r'pub const (\w+): u32 = ([^;]+);', text),
        "u64_consts": [(k, v.replace(" as u64", "")) for k, v in re.findall(r'pub const (\w+): u64 = ([^;]+);', text)],
        "tls_rvas": re.findall(r'0x[0-9A-Fa-f]+', extract_array("TLS_RVAS")),
        "text_head": re.findall(r'0x[0-9A-Fa-f]+', extract_array("TEXT_HEAD")),
        "png_expected": re.findall(r'0x[0-9A-Fa-f]+', extract_array("PNG_EXPECTED")),
        "png_replacement": re.findall(r'0x[0-9A-Fa-f]+', extract_array("PNG_REPLACEMENT")),
        "lua_expected": re.findall(r'0x[0-9A-Fa-f]+', extract_array("LUA_EXPECTED")),
        "tray_spawn_exp": re.findall(r'0x[0-9A-Fa-f]+', extract_array("TRAY_SPAWN_EXPECTED")),
        "tray_close_exp": re.findall(r'0x[0-9A-Fa-f]+', extract_array("TRAY_CLOSE_EXPECTED")),
        "tray_close_rep": re.findall(r'0x[0-9A-Fa-f]+', extract_array("TRAY_CLOSE_REPLACEMENT")),
        "challenge": re.findall(r'0x[0-9A-Fa-f]+', extract_array("CHALLENGE")),
        "imports": re.findall(
            r'Import\s*\{\s*module:\s*b"([^"]*)\\0",\s*symbol:\s*b"([^"]*)\\0",\s*slot_rva:\s*(0x[0-9A-Fa-f]+)\s*\}',
            extract_array("IMPORTS"),
        ),
        "rules": re.findall(
            r'Rule\s*\{\s*fault:\s*(-?\d+),\s*ret_rva:\s*(0x[0-9A-Fa-f]+),\s*rcx_match:\s*(\d+),\s*rcx_required:\s*(true|false),\s*service:\s*Service::(\w+),\s*ok_rax:\s*(0x[0-9A-Fa-f]+)\s*\}',
            extract_array("RULES"),
        ),
    }


def emit_cpp(data: dict, out_hpp: Path, out_cpp: Path, rc_path: Path) -> None:
    hpp_lines = [
        "// @generated by tools/gen_profile_cpp.py; do not edit.",
        "#pragma once",
        "",
        "#include <cstddef>",
        "#include <cstdint>",
        "",
        "namespace profile {",
        "",
    ]
    for k, v in data["str_consts"]:
        hpp_lines.append(f'inline constexpr const char* {k} = "{v}";')
    hpp_lines.append("")
    for k, v in data["bool_consts"]:
        hpp_lines.append(f"inline constexpr bool {k} = {v};")
    hpp_lines.append("")
    u32_names = {k for k, _ in data["u32_consts"]}
    for k, v in data["u32_consts"]:
        hpp_lines.append(f"inline constexpr uint32_t {k} = {v};")
    if "DEVICE_IO_RVA" not in u32_names:
        dio = next((r for _, s, r in data["imports"] if s == "DeviceIoControl"), "0x00000000")
        hpp_lines.append(f"inline constexpr uint32_t DEVICE_IO_RVA = {dio};")
    if "GETPROC_RVA" not in u32_names:
        gpa = next((r for _, s, r in data["imports"] if s == "GetProcAddress"), "0x00000000")
        hpp_lines.append(f"inline constexpr uint32_t GETPROC_RVA = {gpa};")
    for k, v in data["u64_consts"]:
        hpp_lines.append(f"inline constexpr uint64_t {k} = static_cast<uint64_t>({v});")
    hpp_lines.extend([
        "",
        f"inline constexpr uint32_t TLS_RVAS[4] = {{ {', '.join(data['tls_rvas'])} }};",
        f"inline constexpr uint8_t TEXT_HEAD[32] = {{ {', '.join(data['text_head'])} }};",
        f"inline constexpr uint8_t PNG_EXPECTED[7] = {{ {', '.join(data['png_expected'])} }};",
        f"inline constexpr uint8_t PNG_REPLACEMENT[7] = {{ {', '.join(data['png_replacement'])} }};",
        f"inline constexpr uint8_t LUA_EXPECTED[10] = {{ {', '.join(data['lua_expected'])} }};",
        f"inline constexpr uint8_t TRAY_SPAWN_EXPECTED[6] = {{ {', '.join(data['tray_spawn_exp'])} }};",
        f"inline constexpr uint8_t TRAY_CLOSE_EXPECTED[6] = {{ {', '.join(data['tray_close_exp'])} }};",
        f"inline constexpr uint8_t TRAY_CLOSE_REPLACEMENT[6] = {{ {', '.join(data['tray_close_rep'])} }};",
        "",
        "enum class Service : uint8_t {",
        *[f"    {s}," for s in SERVICES],
        "};",
        "",
        "struct Import {",
        "    const char* module;",
        "    const char* symbol;",
        "    uint32_t slot_rva;",
        "};",
        "",
        "struct Rule {",
        "    int32_t fault;",
        "    uint32_t ret_rva;",
        "    uint32_t rcx_match;",
        "    bool rcx_required;",
        "    Service service;",
        "    uint32_t ok_rax;",
        "};",
        "",
        f"inline constexpr size_t IMPORT_COUNT = {len(data['imports'])};",
        f"inline constexpr size_t RULE_COUNT = {len(data['rules'])};",
        "",
        "extern const Import IMPORTS[IMPORT_COUNT];",
        "extern const Rule RULES[RULE_COUNT];",
        "extern const uint8_t CHALLENGE[128];",
        "",
        "size_t import_modules();",
        "const char* service_name(Service s);",
        "",
        "} // namespace profile",
        "",
    ])

    cpp_lines = [
        "// @generated by tools/gen_profile_cpp.py; do not edit.",
        '#include "profile.hpp"',
        "",
        "namespace profile {",
        "",
        "const Import IMPORTS[IMPORT_COUNT] = {",
    ]
    for mod, sym, rva in data["imports"]:
        cpp_lines.append(f'    {{ "{mod}", "{sym}", {rva} }},')
    cpp_lines.extend(["};", "", "const Rule RULES[RULE_COUNT] = {"])
    for fault, ret_rva, rcx_match, rcx_req, svc, ok_rax in data["rules"]:
        cpp_lines.append(f"    {{ {fault}, {ret_rva}, {rcx_match}, {rcx_req}, Service::{svc}, {ok_rax} }},")
    cpp_lines.extend(["};", "", "const uint8_t CHALLENGE[128] = {"])
    challenge = data["challenge"]
    for i in range(0, len(challenge), 16):
        cpp_lines.append("    " + ", ".join(challenge[i:i + 16]) + ",")
    cpp_lines.extend([
        "};",
        "",
        "size_t import_modules() {",
        "    uint64_t seen[64]{};",
        "    size_t n = 0;",
        "    for (size_t i = 0; i < IMPORT_COUNT; ++i) {",
        "        const char* m = IMPORTS[i].module;",
        "        uint64_t hash = 0xcbf29ce484222325ULL;",
        "        for (size_t j = 0; m[j] != '\\0'; ++j) {",
        "            hash = (hash ^ static_cast<uint64_t>(static_cast<uint8_t>(m[j]))) * 0x100000001b3ULL;",
        "        }",
        "        bool dup = false;",
        "        for (size_t k = 0; k < n; ++k) {",
        "            if (seen[k] == hash) { dup = true; break; }",
        "        }",
        "        if (!dup) {",
        "            if (n >= 64) return 0;",
        "            seen[n++] = hash;",
        "        }",
        "    }",
        "    return n;",
        "}",
        "",
        "const char* service_name(Service s) {",
        "    switch (s) {",
        *[f'        case Service::{s}: return "{s}";' for s in SERVICES],
        "    }",
        '    return "Unknown";',
        "}",
        "",
        f"static_assert(IMPORT_COUNT == {len(data['imports'])});",
        f"static_assert(RULE_COUNT == {len(data['rules'])});",
        "",
        "} // namespace profile",
        "",
    ])

    out_hpp.parent.mkdir(parents=True, exist_ok=True)
    out_hpp.write_text("\n".join(hpp_lines), encoding="utf-8")
    out_cpp.write_text("\n".join(cpp_lines), encoding="utf-8")

    build_ver = dict(data["str_consts"]).get("CLIENT_BUILD")
    if rc_path.is_file() and build_ver:
        rc_text = rc_path.read_text(encoding="utf-8")
        rc_text = re.sub(r'(VALUE "FileVersion",\s*)"[^"]*"', rf'\1"{build_ver}"', rc_text)
        rc_text = re.sub(r'(VALUE "ProductVersion",\s*)"[^"]*"', rf'\1"{build_ver}"', rc_text)
        rc_path.write_text(rc_text, encoding="utf-8")


def resolve_ordinal(dll_name: str, ordinal: int) -> str:
    sys32 = Path(r"C:\Windows\System32") / dll_name
    if not sys32.is_file():
        return f"#{ordinal}"
    try:
        pe = parse_pe(sys32)
        b = pe["bytes"]
        e = struct.unpack_from("<I", b, 0x3C)[0]
        exp_va, exp_sz = struct.unpack_from("<II", b, e + 24 + 112)
        if exp_va == 0 or exp_sz == 0:
            return f"#{ordinal}"
        def rva_off(rva: int) -> int | None:
            for _, va, vs, raw, rs in pe["sections"].values():
                if va <= rva < va + max(vs, rs):
                    return raw + (rva - va)
            return None
        off = rva_off(exp_va)
        if off is None:
            return f"#{ordinal}"
        num_names, addr_funcs, addr_names, addr_ords = struct.unpack_from("<IIII", b, off + 24)
        base_ord = struct.unpack_from("<I", b, off + 16)[0]
        n_off = rva_off(addr_names)
        o_off = rva_off(addr_ords)
        for i in range(num_names):
            ord_idx = struct.unpack_from("<H", b, o_off + i * 2)[0]
            if base_ord + ord_idx == ordinal:
                name_rva = struct.unpack_from("<I", b, n_off + i * 4)[0]
                s_off = rva_off(name_rva)
                if s_off is not None:
                    end = b.find(b"\0", s_off)
                    return b[s_off:end].decode("ascii", errors="replace")
    except Exception:
        pass
    return f"#{ordinal}"


def extract_version_string(b: bytes) -> tuple[str, str]:
    m = re.search(b"F\x00i\x00l\x00e\x00V\x00e\x00r\x00s\x00i\x00o\x00n\x00\x00{2,6}((?:[\x20-\x7e]\x00)+)", b)
    if m:
        ver = m.group(1).decode("utf-16-le", errors="ignore").strip("\x00").replace(", ", ".")
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", ver):
            return ver, ver
    return "0.0.0.0", "0.0.0.0"


def parse_decrypted_exe(exe_path: Path, live_path: Path | None) -> dict:
    from collections import Counter
    pe = parse_pe(exe_path)
    b = pe["bytes"]
    e = struct.unpack_from("<I", b, 0x3C)[0]
    t_va, t_vsize, t_raw, t_raw_sz = pe["sections"][".text"]
    p_va, p_vsize, p_raw, _ = pe["sections"][".pdata"]
    text = b[t_raw:t_raw + t_raw_sz]

    def rva_off(rva: int) -> int | None:
        for _, (va, vs, raw, rs) in pe["sections"].items():
            if va <= rva < va + max(vs, rs):
                return raw + (rva - va)
        return None

    if not live_path:
        ver_m = re.search(r"([0-9a-f]{16})", exe_path.name)
        if ver_m:
            cand = Path(rf"C:\Users\ezan\Documents\exploitstrap\Versions\version-{ver_m.group(1)}\RobloxPlayerBeta.exe")
            if cand.is_file():
                live_path = cand

    client_version = "unknown"
    ver_m = re.search(r"([0-9a-f]{16})", exe_path.name)
    if ver_m:
        client_version = ver_m.group(1)

    client_build, _ = extract_version_string(b)
    image_size = pe["size_of_image"]
    original_entry = pe["ep"]
    image_timestamp = pe["timestamp"]
    text_head = [f"0x{x:02X}" for x in b[t_raw:t_raw + 32]]
    source_sha = hashlib.sha256(b).hexdigest()

    imports: list[tuple[str, str, str]] = []
    if live_path and live_path.is_file():
        lpe = parse_pe(live_path)
        lb = lpe["bytes"]
        le = struct.unpack_from("<I", lb, 0x3C)[0]
        image_size = lpe["size_of_image"]
        original_entry = lpe["ep"]
        image_timestamp = lpe["timestamp"]
        _, _, lt_raw, _ = lpe["sections"][".text"]
        text_head = [f"0x{x:02X}" for x in lb[lt_raw:lt_raw + 32]]
        source_sha = hashlib.sha256(lb).hexdigest()
        cb, _ = extract_version_string(lb)
        if cb != "0.0.0.0":
            client_build = cb
        limp_va, _ = struct.unpack_from("<II", lb, le + 24 + 120)
        for _, (va, vs, raw, rs) in lpe["sections"].items():
            if va <= limp_va < va + max(vs, rs):
                loff = raw + (limp_va - va)
                _, _, _, _, liat = struct.unpack_from("<IIIII", lb, loff)
                imports.append(("RobloxPlayerBeta.dll", "run", f"0x{liat:08X}"))
                break

    seen_slots = {rva for _, _, rva in imports}
    imp_va, _ = struct.unpack_from("<II", b, e + 24 + 120)
    ioff = rva_off(imp_va)
    while ioff is not None:
        ilt, _, _, name_rva, iat = struct.unpack_from("<IIIII", b, ioff)
        if name_rva == 0:
            break
        m_off = rva_off(name_rva)
        mod = b[m_off:b.find(b"\0", m_off)].decode("ascii", errors="replace")
        toff = rva_off(ilt if ilt else iat)
        slot_rva = iat
        while True:
            val = struct.unpack_from("<Q", b, toff)[0]
            if val == 0:
                break
            rva_str = f"0x{slot_rva:08X}"
            if rva_str not in seen_slots:
                seen_slots.add(rva_str)
                if val & (1 << 63):
                    sym = resolve_ordinal(mod, val & 0xFFFF)
                else:
                    h_off = rva_off(val & 0x7FFFFFFF)
                    sym = b[h_off + 2:b.find(b"\0", h_off + 2)].decode("ascii", errors="replace")
                imports.append((mod, sym, rva_str))
            toff += 8
            slot_rva += 8
        ioff += 20

    def find_unique(pattern: bytes, label: str) -> int:
        ms = list(re.finditer(pattern, text, re.S))
        if len(ms) != 1:
            raise RuntimeError(f"AOB '{label}' matched {len(ms)} times (expected 1)")
        return t_va + ms[0].start()

    png_rva = find_unique(re.escape(bytes.fromhex("448B6DAF450BEA")), "PNG")
    lua_rva = find_unique(
        re.escape(bytes.fromhex("40534883EC30488BDA488BD18B81")) + b".{4}" + re.escape(bytes.fromhex("9083F803")),
        "LUA",
    )
    id_rva = find_unique(
        re.escape(bytes.fromhex("48895C242055565741564157488D6C24F04881EC100100000F29B42400010000488B05")) + b".{4}" + re.escape(bytes.fromhex("4833C4")),
        "IDENTITY",
    )
    tls0 = find_unique(re.escape(bytes.fromhex("8D42FF83F8010F86")) + b".{4}" + re.escape(bytes.fromhex("C3CCCCCC")), "TLS0")
    tls1 = find_unique(re.escape(bytes.fromhex("83FA02756048895C2408574883EC208B0D")) + b".{4}" + re.escape(bytes.fromhex("65488B")), "TLS1")
    tls2 = find_unique(
        re.escape(bytes.fromhex("488BC44889580848896810488970184889782041564883EC2083FA03740485D275678B0D")) + b".{4}" + re.escape(bytes.fromhex("65488B")),
        "TLS2",
    )
    tls3 = find_unique(re.escape(bytes.fromhex("85D2740583FA037505E9")) + b".{4}" + re.escape(bytes.fromhex("C3CC")), "TLS3")

    mux_ms = list(re.finditer(re.escape(bytes.fromhex("E8")) + b".{4}" + re.escape(bytes.fromhex("488B05")) + b".{4}" + re.escape(bytes.fromhex("4889842418020000")), text, re.S))
    mux_rva = 0
    if len(mux_ms) == 1:
        mux_off = mux_ms[0].start() + 5
        mux_rva = (t_va + mux_off + 7) + struct.unpack_from("<i", text, mux_off + 3)[0]

    hb_m = b.find(b"Heartbeat\x00\x00\x00\x00\x00\x00\x00PreAnima")
    heartbeat_name = 0
    for _, (va, vs, raw, rs) in pe["sections"].items():
        if raw <= hb_m < raw + rs:
            heartbeat_name = va + (hb_m - raw)
            break

    raw_taskscheduler = 0
    for m in re.finditer(re.escape(bytes.fromhex("488D15")) + b".{4}" + re.escape(bytes.fromhex("488B0D")) + b".{4}" + re.escape(bytes.fromhex("E8")), text, re.S):
        j = m.start()
        str_rva = t_va + j + 7 + struct.unpack_from("<i", text, j + 3)[0]
        s_off = rva_off(str_rva)
        if s_off is not None and b[s_off:s_off + 10] == b"Heartbeat\x00":
            raw_taskscheduler = t_va + j + 14 + struct.unpack_from("<i", text, j + 10)[0]
            break

    if raw_taskscheduler == 0:
        ts_job_off = b.find(b"TaskScheduler::Job: \x00")
        ts_job_rva = 0
        if ts_job_off != -1:
            for _, (va, vs, raw, rs) in pe["sections"].items():
                if raw <= ts_job_off < raw + rs:
                    ts_job_rva = va + (ts_job_off - raw)
                    break
        if ts_job_rva != 0:
            for m in re.finditer(re.escape(bytes.fromhex("488D15")) + b".{4}", text, re.S):
                j = m.start()
                if t_va + j + 7 + struct.unpack_from("<i", text, j + 3)[0] == ts_job_rva:
                    fn_start = text.rfind(b"\xCC\xCC", 0, j)
                    if fn_start != -1:
                        fn_start += 2
                        while fn_start < j and text[fn_start] == 0xCC:
                            fn_start += 1
                        fn_rva = t_va + fn_start
                        for cm in re.finditer(b"\xE8", text):
                            cj = cm.start()
                            if cj >= 7 and cj + 5 <= len(text) and (t_va + cj + 5 + struct.unpack_from("<i", text, cj + 1)[0]) == fn_rva:
                                if text[cj - 7:cj - 4] == b"\x48\x8B\x0D":
                                    raw_taskscheduler = t_va + cj + struct.unpack_from("<i", text, cj - 4)[0]
                                    break
                    if raw_taskscheduler != 0:
                        break

    svc_pat = bytes.fromhex("EB05B801000000")
    tgts = Counter()
    sites = []
    i = 0
    while True:
        j = text.find(svc_pat, i)
        if j == -1:
            break
        if j >= 6 and text[j - 6:j - 4] == b"\xFF\x15":
            disp = struct.unpack_from("<i", text, j - 4)[0]
            tgt = t_va + j + disp
            tgts[tgt] += 1
            sites.append((t_va + j, tgt))
        i = j + 1
    top_tgt = tgts.most_common(1)[0][0]
    rule_rvas = [r for r, t in sites if t == top_tgt]

    rules = []
    ack_idx = 1
    cb_idx = 1
    rec_idx = 1
    for rva in rule_rvas:
        off = t_off = (rva - t_va)
        pre = text[off - 24:off - 6]
        fault = 0
        rcx_match = 0
        rcx_req = "false"
        if pre[-4:] == b"\x48\x8d\x42\xc9":
            fault = -7
        elif pre[-7:-4] == b"\x48\xc7\xc0":
            fault = struct.unpack_from("<i", pre, len(pre) - 4)[0]
        elif pre[-4:] == b"\x48\x8d\x42\xf5":
            fault = -11
            if pre[-7:-5] == b"\x8d\x4a":
                rcx_match = pre[-5]
                rcx_req = "true"
        elif pre[-4:] == b"\x49\x8d\x41\xf5":
            fault = -11
            if pre[-8:-5] == b"\x41\x8d\x49":
                rcx_match = pre[-5]
                rcx_req = "true"
        if pre[-7:] == b"\x48\xc7\xc0\xf5\xff\xff\xff" and pre[-12:-11] == b"\xb9":
            rcx_match = struct.unpack_from("<I", pre, len(pre) - 11)[0]
            rcx_req = "true"

        ok_rax = "0x00000000"
        if fault == -12:
            svc = "Timing1"
        elif fault == -9:
            svc = "Notice1"
        elif fault == -11 and rcx_match == 1:
            svc = "Challenge1"
        elif fault == -11 and rcx_match == 5:
            svc = f"Records{rec_idx}"
            rec_idx += 1
        elif fault == -7 or (fault == -3 and cb_idx == 5):
            svc = f"Callbacks{cb_idx}"
            cb_idx += 1
            ok_rax = "0xD3A84AB4"
        else:
            svc = f"Acknowledge{ack_idx}"
            ack_idx += 1
        rules.append((str(fault), f"0x{rva:08X}", str(rcx_match), rcx_req, svc, ok_rax))

    watermark_entry = pe["ep"]
    restored_entry = resolve_watermark_entry(b, t_va, t_raw, watermark_entry)
    max_unwind_sz = pe["sections"][""][1] if "" in pe["sections"] and pe["sections"][""][1] > 0x10000 else p_vsize
    unwind_va = pe["sections"][""][0] if "" in pe["sections"] and pe["sections"][""][1] > 0x10000 else p_va
    unwind_count = min(p_vsize, max_unwind_sz) // 12
    raw_payload = b[t_raw:t_raw + t_raw_sz] + struct.pack("<Q", unwind_count) + b[p_raw:p_raw + unwind_count * 12]
    payload_sha = hashlib.sha256(raw_payload).hexdigest()

    def hx32(val: int) -> str:
        return f"0x{val:08X}"

    challenge_hex = [
        "0xB4","0x48","0xDF","0x04","0xE7","0x0F","0x2A","0xB9","0xFA","0xF3","0x98","0xB6","0x68","0x51","0xCC","0x14",
        "0x3B","0x61","0x60","0xF5","0x7D","0x4F","0xDC","0x31","0xDC","0x47","0xBB","0x16","0xD1","0xB0","0x01","0xD4",
        "0xCE","0x9B","0x19","0xD0","0x1A","0x9E","0x2B","0x39","0x64","0xBC","0x5B","0x81","0xD7","0xA5","0xC9","0xDD",
        "0xD4","0x49","0x88","0x2C","0xE7","0x54","0x3F","0x7E","0xEC","0x8D","0x02","0x36","0x1A","0xF5","0x6B","0xCD",
        "0x0A","0xAE","0xEC","0xE0","0x94","0x80","0x66","0x10","0xD4","0x51","0x4B","0x98","0xF1","0xDE","0xB0","0xB5",
        "0x0A","0x38","0x19","0x6D","0x67","0x88","0x1A","0xD8","0x51","0x06","0x41","0xFA","0xC0","0x4F","0xAB","0xF6",
        "0x27","0xAA","0x62","0xF0","0xE3","0x85","0x50","0xA6","0xA9","0x48","0xF0","0x43","0xE5","0xA2","0x68","0x32",
        "0xDE","0x30","0x88","0x48","0x23","0xC4","0xAB","0x60","0x81","0xDC","0x1F","0x81","0xE8","0xC5","0x10","0xC5",
    ]

    return {
        "str_consts": [
            ("CLIENT_VERSION", client_version),
            ("CLIENT_BUILD", client_build),
            ("SOURCE_SHA256", source_sha),
            ("TRAP_PAYLOAD_SHA256", source_sha),
            ("PAYLOAD_RESTORE_SHA256", payload_sha),
            ("PAYLOAD_ARCHIVE", "payload.zst"),
        ],
        "bool_consts": [
            ("PROTECTED_SERVICES_VERIFIED", "false"),
            ("SERVICE_SUCCESS_VALUES_VERIFIED", "false"),
            ("TLS_CALLBACK_ORDER_VERIFIED", "false"),
            ("CHALLENGE_CONSTANTS_VERIFIED", "false"),
            ("ORIGINAL_HOST_HEADERS_VERIFIED", "false"),
            ("RUNTIME_VERIFIED", "false"),
        ],
        "u32_consts": [
            ("DECRYPTED_IMAGE_SIZE", hx32(pe["size_of_image"])),
            ("IMAGE_SIZE", hx32(image_size)),
            ("ORIGINAL_ENTRY", hx32(original_entry)),
            ("IMAGE_TIMESTAMP", hx32(image_timestamp)),
            ("TEXT_RVA", hx32(t_va)),
            ("TEXT_MAP", hx32(t_raw_sz)),
            ("PAYLOAD_TEXT", hx32(t_raw_sz)),
            ("PROFILE_PAD_BYTES", "0x00000200"),
            ("UNWIND_RVA", hx32(unwind_va)),
            ("UNWIND_COUNT", hx32(unwind_count)),
            ("LUA_RVA", hx32(lua_rva)),
            ("PNG_RVA", hx32(png_rva)),
            ("IDENTITY_RVA", hx32(id_rva)),
            ("MUX_RVA", hx32(mux_rva)),
            ("PROXY_RVA", "0x00000000"),
            ("RAW_TASKSCHEDULER", hx32(raw_taskscheduler)),
            ("HEARTBEAT_NAME", hx32(heartbeat_name)),
            ("JOB_START", "0x000000C8"),
            ("HEARTBEAT_NAME_OFFSET", "0x00000018"),
            ("RESTORED_ENTRY", hx32(restored_entry)),
            ("WATERMARK_ENTRY", hx32(watermark_entry)),
            ("TEXT_VSIZE", hx32(t_vsize)),
            ("TEXT_PAD", "TEXT_MAP - TEXT_VSIZE"),
            ("UNWIND_SIZE", "UNWIND_COUNT * 12"),
            ("PAYLOAD_SIZE", "TEXT_MAP + 8 + UNWIND_SIZE"),
        ],
        "u64_consts": [("PAYLOAD_COUNT", "UNWIND_COUNT")],
        "tls_rvas": [hx32(tls0), hx32(tls1), hx32(tls2), hx32(tls3)],
        "text_head": text_head,
        "png_expected": ["0x44", "0x8B", "0x6D", "0xAF", "0x45", "0x0B", "0xEA"],
        "png_replacement": ["0x41", "0xBD", "0x07", "0x00", "0x00", "0x00", "0x90"],
        "lua_expected": ["0x40", "0x53", "0x48", "0x83", "0xEC", "0x30", "0x48", "0x8B", "0xDA", "0x48"],
        "tray_spawn_exp": ["0x00"] * 6,
        "tray_close_exp": ["0x00"] * 6,
        "tray_close_rep": ["0x00"] * 6,
        "challenge": challenge_hex,
        "imports": imports,
        "rules": rules,
    }


def main() -> int:
    cpp_root = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description="Generate C++ profile from hyperion*.hpp or profile.rs")
    ap.add_argument("input", type=Path, help="Path to hyperion*.hpp or profile.rs")
    ap.add_argument("--exe", type=Path, default=None, help="Decrypted EXE for .text/.pdata/entry extraction")
    ap.add_argument("--live", type=Path, default=None,
                    help="Live packed EXE for IMAGE_TIMESTAMP, TEXT_HEAD and TEXT_VSIZE")
    ap.add_argument("--payload", type=Path, default=None,
                    help="Raw payload.bin for hash check and restored entry resolution")
    args = ap.parse_args()

    src_path = args.input.resolve()
    if not src_path.is_file():
        print(f"error: input not found: {src_path}", file=sys.stderr)
        return 1

    if src_path.suffix == ".exe":
        data = parse_decrypted_exe(src_path, args.live)
    elif src_path.suffix == ".rs":
        data = parse_profile_rs(src_path.read_text(encoding="utf-8"))
    else:
        data = parse_hyperion_hpp(src_path.read_text(encoding="utf-8"), args.exe, args.live, args.payload)

    out_hpp = cpp_root / "include" / "profile.hpp"
    out_cpp = cpp_root / "src" / "profile.cpp"
    rc_path = cpp_root / "res" / "version.rc"
    emit_cpp(data, out_hpp, out_cpp, rc_path)
    print(f"Generated {out_hpp} and {out_cpp} ({len(data['imports'])} imports, {len(data['rules'])} rules)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
