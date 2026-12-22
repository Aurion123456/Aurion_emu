
import collections
import os
import struct
import sys
import capstone

X86_GRP_JUMP = capstone.CS_GRP_JUMP
X86_GRP_CALL = capstone.CS_GRP_CALL
X86_GRP_RET = capstone.CS_GRP_RET


def parse_pe64(data: bytes):
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    mach, num_sec, ts, _, _, opt_sz, _ = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
    ep = struct.unpack_from("<I", data, e_lfanew + 24 + 16)[0]
    img_base = struct.unpack_from("<Q", data, e_lfanew + 24 + 24)[0]
    sec_off = e_lfanew + 24 + opt_sz
    secs = []
    for i in range(num_sec):
        off = sec_off + i * 40
        name = data[off:off + 8].rstrip(b"\x00").decode("latin1", "replace")
        vsz, va, rsz, ra, _, _, _, _, ch = struct.unpack_from("<IIIIIIHHI", data, off + 8)
        secs.append((name, va, vsz, ra, rsz, ch))
    return ep, img_base, ts, secs


def find_seeds(data: bytes, img_base: int, secs, byf_va: int, byf_end: int, ep: int):
    seeds = set()
    if byf_va <= ep < byf_end:
        seeds.add(ep)

    for pos in range(byf_va, byf_end - 5):
        if data[pos] == 0xE8:
            rel = struct.unpack_from("<i", data, pos + 1)[0]
            tgt = pos + 5 + rel
            if byf_va <= tgt < byf_end:
                seeds.add(tgt)

    for nm, va, vsz, ra, _, _ in secs:
        if nm in (".rdata", ".fptable", ".data"):
            for off in range(0, max(0, vsz - 8), 8):
                ptr = struct.unpack_from("<Q", data, ra + off)[0]
                if img_base + byf_va <= ptr < img_base + byf_end:
                    seeds.add(ptr - img_base)

    return sorted(seeds)


def trace_cfg(data: bytearray, img_base: int, secs, byf_va: int, byf_size: int, ep: int):
    byf_end = byf_va + byf_size
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    seeds = find_seeds(data, img_base, secs, byf_va, byf_end, ep)
    visited = bytearray(byf_size)
    work = collections.deque(seeds)
    seen_starts = set(seeds)

    syscalls = []
    veh_cmp_hits = []
    block_count = 0
    insn_count = 0

    while work:
        cur = work.popleft()
        if cur < byf_va or cur >= byf_end:
            continue
        if visited[cur - byf_va] != 0:
            continue

        block_count += 1
        visited[cur - byf_va] = 2

        pc = cur
        while byf_va <= pc < byf_end:
            if pc != cur and visited[pc - byf_va] != 0:
                break

            chunk = bytes(data[pc:min(pc + 15, byf_end)])
            insns = list(md.disasm(chunk, pc, count=1))
            if not insns:
                break
            ins = insns[0]
            if ins.mnemonic in ("out", "in", "outsd", "insd", "hlt", "icebp", "int1"):
                break

            for k in range(ins.size):
                if pc + k < byf_end:
                    visited[pc + k - byf_va] = max(visited[pc + k - byf_va], 1)
            insn_count += 1

            if ins.mnemonic == "lea" and len(ins.operands) == 2 and ins.operands[1].type == capstone.x86.X86_OP_MEM:
                mem = ins.operands[1].mem
                if mem.base == capstone.x86.X86_REG_RIP:
                    tgt = pc + ins.size + mem.disp
                    if byf_va <= tgt < byf_end and tgt not in seen_starts:
                        seen_starts.add(tgt)
                        work.append(tgt)

            if ins.mnemonic == "syscall":
                syscalls.append(ins.address)
            elif ins.mnemonic in ("cmp", "sub") and "0xc0000005" in ins.op_str:
                veh_cmp_hits.append(ins.address)

            is_jmp = ins.group(X86_GRP_JUMP)
            is_call = ins.group(X86_GRP_CALL)
            is_ret = ins.group(X86_GRP_RET) or ins.mnemonic in ("iretq", "sysret")

            if is_call and ins.operands and ins.operands[0].type == capstone.x86.X86_OP_IMM:
                tgt = ins.operands[0].imm
                if byf_va <= tgt < byf_end and tgt not in seen_starts:
                    seen_starts.add(tgt)
                    work.append(tgt)
                pc += ins.size
                continue

            if is_jmp:
                if ins.operands and ins.operands[0].type == capstone.x86.X86_OP_IMM:
                    tgt = ins.operands[0].imm
                    if byf_va <= tgt < byf_end and tgt not in seen_starts:
                        seen_starts.add(tgt)
                        work.append(tgt)
                if ins.mnemonic == "jmp":
                    break
                pc += ins.size
                continue

            if is_ret:
                break

            pc += ins.size

    return visited, block_count, insn_count, syscalls, veh_cmp_hits


def main():
    in_path = sys.argv[1] if len(sys.argv) > 1 else r"tools\rblx_dumper\out\dump_out\RobloxPlayerBeta.dll.dump.exe"
    out_path = sys.argv[2] if len(sys.argv) > 2 else r"tools\rblx_dumper\out\dump_out\RobloxPlayerBeta.dll.cfg_clean.exe"
    rep_path = os.path.splitext(out_path)[0] + "_trace.txt"

    with open(in_path, "rb") as f:
        data = bytearray(f.read())

    ep, img_base, ts, secs = parse_pe64(data)
    byf = next((s for s in secs if s[0] == ".byfron"), None)
    if not byf:
        print("[!] .byfron section not found")
        sys.exit(1)

    _, byf_va, byf_vsz, byf_ra, _, _ = byf
    print(f"[*] Tracing .byfron CFG: VA={byf_va:#x}, VSize={byf_vsz:#x}, EP={ep:#x}")

    visited, blocks, insns, syscalls, veh_cmps = trace_cfg(data, img_base, secs, byf_va, byf_vsz, ep)
    reachable_bytes = sum(1 for b in visited if b != 0)
    junk_bytes = len(visited) - reachable_bytes

    for i, b in enumerate(visited):
        if b == 0:
            data[byf_ra + i] = 0xCC

    with open(out_path, "wb") as f:
        f.write(data)

    with open(rep_path, "w") as f:
        f.write(f"Byfron Recursive-Descent CFG Trace Report\n")
        f.write(f"Input: {in_path} (TS={ts:#x})\n")
        f.write(f"Blocks: {blocks} | Instructions: {insns}\n")
        f.write(f"Reachable bytes: {reachable_bytes:#x} / {byf_vsz:#x} ({100.0 * reachable_bytes / byf_vsz:.2f}%)\n")
        f.write(f"Cleaned junk bytes: {junk_bytes:#x}\n\n")
        f.write(f"=== Reachable cmp/sub 0xC0000005 ({len(veh_cmps)}) ===\n")
        for a in veh_cmps[:64]:
            f.write(f"  {a:#x}\n")
        f.write(f"\n=== Reachable syscalls ({len(syscalls)}) ===\n")
        for a in syscalls[:128]:
            f.write(f"  {a:#x}\n")

    print(f"[+] Blocks={blocks}, Insns={insns}, Reachable={100.0 * reachable_bytes / byf_vsz:.2f}%")
    print(f"[+] Reachable cmp/sub 0xC0000005: {len(veh_cmps)} | Reachable syscalls: {len(syscalls)}")
    print(f"[+] Cleaned DLL: {out_path}")
    print(f"[+] Trace report: {rep_path}")


if __name__ == "__main__":
    main()
