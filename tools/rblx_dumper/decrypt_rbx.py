
import collections
import concurrent.futures
import math
import os
import struct
import sys
import time
import pefile
from unicorn import *
from unicorn.x86_const import *

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DUMP_DIR = os.path.join(BASE_DIR, 'out', 'dump_out')

DEFAULT_HYPERION = os.path.join(DUMP_DIR, 'RobloxPlayerBeta.dll.dump.exe')
DEFAULT_CLIENT = os.path.join(DUMP_DIR, 'RobloxPlayerBeta.exe.dump.exe')
DEFAULT_OUT = os.path.join(DUMP_DIR, 'RobloxPlayerBeta.exe.decrypted.exe')
NTDLL_PATH = r'C:\Windows\System32\ntdll.dll'

Size3 = 0x8000
Secret = 0x20321100000
PageTable = 0x2b180000000
Heap = 0x3000000000
Stack = 0x0000001000000000
Teb = 0x0000002000000000
Peb = 0x0000002000010000
Ldr = 0x0000002000011000
Ntdll = 0x7ff8fe2d0000
KuserShared = 0x7ffe0000


def calc_entropy(page_bytes: bytes) -> float:
    counts = collections.Counter(page_bytes)
    n = len(page_bytes)
    if n == 0:
        return 0.0
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def analyze_binaries(client_path: str, hyperion_path: str):
    pe_c = pefile.PE(client_path, fast_load=True)
    text_sec = next(s for s in pe_c.sections if s.Name.rstrip(b'\x00') == b'.text')

    pe_h = pefile.PE(hyperion_path, fast_load=False)
    with open(hyperion_path, 'rb') as f:
        h_bytes = f.read()

    data_sec = next(s for s in pe_h.sections if s.Name.rstrip(b'\x00') == b'.data')
    byf_sec = next(s for s in pe_h.sections if s.Name.rstrip(b'\x00') == b'.byfron')
    byf_idx = pe_h.sections.index(byf_sec)
    tail_va = pe_h.sections[byf_idx + 1].VirtualAddress if byf_idx + 1 < len(pe_h.sections) else (byf_sec.VirtualAddress + byf_sec.Misc_VirtualSize)

    byf_va = byf_sec.VirtualAddress
    byf_end = byf_va + byf_sec.Misc_VirtualSize

    ret1 = h_bytes.find(b'\xc3', byf_va, byf_end)

    heap_iat_rva = None
    if hasattr(pe_h, 'DIRECTORY_ENTRY_IMPORT'):
        for entry in pe_h.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                if imp.name == b'HeapAlloc':
                    heap_iat_rva = imp.address - pe_h.OPTIONAL_HEADER.ImageBase
                    break
            if heap_iat_rva is not None:
                break

    heap_calls = []
    if heap_iat_rva is not None:
        for pos in range(byf_va, byf_end - 6):
            if h_bytes[pos] == 0xFF and h_bytes[pos + 1] == 0x15:
                if pos + 6 + struct.unpack_from('<i', h_bytes, pos + 2)[0] == heap_iat_rva:
                    heap_calls.append(pos)

    kued_cands = []
    pos = byf_va
    while True:
        i = h_bytes.find(b'\x48\x29\xc4\x48\x8d\xac\x24\x80\x00\x00\x00', pos, byf_end)
        if i == -1:
            break
        if i >= 10 and h_bytes[i - 10] == 0xB8 and h_bytes[i - 5] == 0xE8:
            fn = i - 10
            while fn > byf_va:
                if fn >= byf_va + 2 and h_bytes[fn - 2] == 0x41 and 0x50 <= h_bytes[fn - 1] <= 0x57:
                    fn -= 2
                elif 0x50 <= h_bytes[fn - 1] <= 0x57:
                    fn -= 1
                else:
                    break
            kued_cands.append(fn)
        pos = i + 1

    psc_cands = []
    pos = byf_va
    while True:
        i = h_bytes.find(b'\x41\xf6\xc3\x01\x0f\x84', pos, byf_end)
        if i == -1:
            break
        if b'\x65\x48\x8b' in h_bytes[i:i + 0x60]:
            psc_cands.append(i)
        pos = i + 1

    return {
        'client_path': client_path,
        'hyperion_path': hyperion_path,
        'exe_base': pe_c.OPTIONAL_HEADER.ImageBase,
        'exe_size': pe_c.OPTIONAL_HEADER.SizeOfImage,
        'text_rva': text_sec.VirtualAddress,
        'text_size': text_sec.Misc_VirtualSize,
        'text_end': (text_sec.VirtualAddress + text_sec.Misc_VirtualSize + 0xFFF) & ~0xFFF,
        'dll_base': pe_h.OPTIONAL_HEADER.ImageBase,
        'dll_size': pe_h.OPTIONAL_HEADER.SizeOfImage,
        'data_va': data_sec.VirtualAddress,
        'data_end': (data_sec.VirtualAddress + data_sec.Misc_VirtualSize + 0xFFF) & ~0xFFF,
        'tail_va': tail_va,
        'ret1': ret1,
        'heap_calls': heap_calls,
        'kued_cands': kued_cands,
        'psc_cands': psc_cands,
    }


def make_uc_env(cfg, hyperion_bytes: bytes, client_bytes: bytes):
    dll = cfg['dll_base']
    exe = cfg['exe_base']
    text_rva = cfg['text_rva']
    text_size = cfg['text_size']

    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    dll_sz = (len(hyperion_bytes) + 0xFFF) & ~0xFFF
    uc.mem_map(dll, dll_sz)
    uc.mem_write(dll, hyperion_bytes)

    exe_map_sz = (cfg['text_end'] + 0xFFFFF) & ~0xFFFFF
    uc.mem_map(exe, exe_map_sz)
    uc.mem_write(exe, client_bytes[:0x1000])
    uc.mem_write(exe + text_rva, client_bytes[text_rva:text_rva + text_size])

    uc.mem_map(Secret, exe_map_sz)
    uc.mem_write(Secret + text_rva, client_bytes[text_rva:text_rva + text_size])

    uc.mem_map(Stack, 0x100000)
    uc.mem_map(Teb, 0x20000)
    uc.mem_write(Teb + 0x08, struct.pack('<Q', Stack + 0x100000))
    uc.mem_write(Teb + 0x10, struct.pack('<Q', Stack))
    uc.mem_write(Teb + 0x30, struct.pack('<Q', Teb))
    uc.mem_write(Teb + 0x60, struct.pack('<Q', Peb))
    uc.mem_write(Peb + 0x10, struct.pack('<Q', exe))
    uc.mem_write(Peb + 0x18, struct.pack('<Q', Ldr))

    ntdll_pe = pefile.PE(NTDLL_PATH, fast_load=False)
    ntdll_img = ntdll_pe.get_memory_mapped_image(ImageBase=Ntdll)
    ntdll_sz = (len(ntdll_img) + 0xFFF) & ~0xFFF
    uc.mem_map(Ntdll, ntdll_sz)
    uc.mem_write(Ntdll, ntdll_img)

    e1, e2, e3, head = Ldr + 0x100, Ldr + 0x200, Ldr + 0x300, Ldr + 0x10
    uc.mem_write(head, struct.pack('<QQ', e1, e3))

    def write_ldr(addr, flink, blink, base, size, name):
        wn = name.encode('utf-16le')
        sa = addr + 0x80
        uc.mem_write(sa, wn + b'\x00\x00')
        uc.mem_write(addr, struct.pack('<QQ', flink, blink))
        uc.mem_write(addr + 0x30, struct.pack('<Q', base))
        uc.mem_write(addr + 0x40, struct.pack('<I', size))
        uc.mem_write(addr + 0x58, struct.pack('<HHIQ', len(wn), len(wn) + 2, 0, sa))

    write_ldr(e1, e2, head, exe, cfg['exe_size'], 'RobloxPlayerBeta.exe')
    write_ldr(e2, e3, e1, dll, cfg['dll_size'], 'RobloxPlayerBeta.dll')
    write_ldr(e3, head, e2, Ntdll, ntdll_sz, 'ntdll.dll')

    uc.mem_map(KuserShared, 0x1000)
    uc.mem_write(KuserShared + 0x320, struct.pack('<Q', 123456))
    uc.reg_write(UC_X86_REG_GS_BASE, Teb)

    uc.mem_map(PageTable, exe_map_sz)
    uc.mem_map(Heap, 0x1000000)

    heap_ptr = [Heap]
    mapped_stubs = set()

    def hook_unmapped(inst, access, addr, size, value, ud):
        page = addr & ~0xFFF
        if page not in mapped_stubs:
            inst.mem_map(page, 0x1000)
            if access == UC_MEM_FETCH_UNMAPPED:
                inst.mem_write(page, b'\xc3' * 0x1000)
            mapped_stubs.add(page)
        return True

    def hook_syscall(inst, ud):
        inst.reg_write(UC_X86_REG_RAX, 0)

    def hook_alloc(inst, addr, size, ud):
        req_sz = inst.reg_read(UC_X86_REG_R8)
        alloc_sz = (req_sz + 0xFFF) & ~0xFFF
        alloc_addr = heap_ptr[0]
        heap_ptr[0] += alloc_sz + 0x1000
        inst.mem_write(alloc_addr, b'\x00' * alloc_sz)
        inst.reg_write(UC_X86_REG_RAX, alloc_addr)
        inst.reg_write(UC_X86_REG_RIP, addr + 6)

    def hook_ext(inst, addr, size, ud):
        rsp = inst.reg_read(UC_X86_REG_RSP)
        ret_to = struct.unpack('<Q', inst.mem_read(rsp, 8))[0]
        inst.reg_write(UC_X86_REG_RSP, rsp + 8)
        inst.reg_write(UC_X86_REG_RIP, ret_to)
        inst.reg_write(UC_X86_REG_RAX, 0)

    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED, hook_unmapped)
    uc.hook_add(UC_HOOK_INSN, hook_syscall, None, 1, 0, UC_X86_INS_SYSCALL)
    uc.hook_add(UC_HOOK_CODE, lambda inst, a, sz, ud: inst.reg_write(UC_X86_REG_R11, 1),
                None, dll + cfg['page_state_check'], dll + cfg['page_state_check'])
    for hc in cfg['heap_calls']:
        uc.hook_add(UC_HOOK_CODE, hook_alloc, None, dll + hc, dll + hc)
    uc.hook_add(UC_HOOK_CODE, hook_ext, None, Ntdll, Ntdll + ntdll_sz)

    return uc, heap_ptr, mapped_stubs


def probe_pair(cfg, hyperion_bytes: bytes, client_bytes: bytes, test_rva: int) -> bool:
    uc, heap_ptr, mapped_stubs = make_uc_env(cfg, hyperion_bytes, client_bytes)
    dll, exe = cfg['dll_base'], cfg['exe_base']
    ravasp = Stack + 0x80000
    ret_addr = dll + cfg['ret1']

    a2 = bytearray(0x4D0)
    struct.pack_into('<I', a2, 0x30, 0x10001F)
    struct.pack_into('<H', a2, 0x38, 0x33)
    struct.pack_into('<H', a2, 0x42, 0x2B)
    struct.pack_into('<I', a2, 0x44, 0x10202)
    struct.pack_into('<Q', a2, 0x98, Stack + 0x90000)

    a1 = bytearray(0x98)
    struct.pack_into('<II', a1, 0x00, 0xC0000005, 0)
    struct.pack_into('<I', a1, 0x18, 2)
    struct.pack_into('<Q', a1, 0x20, 8)

    fault_va = exe + test_rva
    struct.pack_into('<Q', a2, 0xF8, fault_va)
    uc.mem_write(ravasp, bytes(a2))
    uc.mem_write(ravasp + 0x4D0, struct.pack('<IIII', 0xfffffb30, 0x4D0, 0xfffffb30, 0x4D0))
    struct.pack_into('<Q', a1, 0x10, fault_va)
    struct.pack_into('<Q', a1, 0x28, fault_va)
    uc.mem_write(ravasp + 0x4F0, bytes(a1))
    uc.mem_write(ravasp + 0x4F0 + 0xA0, struct.pack('<QQQQQ', fault_va, 0x33, 0x10202, Stack + 0x90000, 0x2B))
    uc.mem_write(ravasp - 8, struct.pack('<Q', ret_addr))
    uc.reg_write(UC_X86_REG_RSP, ravasp - 8)
    uc.reg_write(UC_X86_REG_RCX, ravasp + 0x4F0)
    uc.reg_write(UC_X86_REG_RDX, ravasp)
    uc.reg_write(UC_X86_REG_EFLAGS, 0x202)

    try:
        uc.emu_start(dll + cfg['kued_handler'], ret_addr, count=1000000)
    except UcError:
        pass

    dec_page = bytes(uc.mem_read(Secret + test_rva, 0x1000))
    return calc_entropy(dec_page) < 6.8


def auto_resolve_handlers(cfg):
    hyperion_bytes = open(cfg['hyperion_path'], 'rb').read()
    client_bytes = open(cfg['client_path'], 'rb').read()

    test_rva = None
    for rva in range(cfg['text_rva'], cfg['text_end'], Size3):
        if calc_entropy(client_bytes[rva:rva + 0x1000]) > 7.2:
            test_rva = rva
            break
    if test_rva is None:
        return False

    for kued in cfg['kued_cands']:
        near_psc = [p for p in cfg['psc_cands'] if kued < p < kued + 0x50000]
        for psc in near_psc:
            cfg['kued_handler'] = kued
            cfg['page_state_check'] = psc
            if probe_pair(cfg, hyperion_bytes, client_bytes, test_rva):
                return True
    return False


def emulate_batch(args):
    cfg, batch_start, batch_end = args
    hyperion_bytes = open(cfg['hyperion_path'], 'rb').read()
    client_bytes = open(cfg['client_path'], 'rb').read()

    uc, heap_ptr, mapped_stubs = make_uc_env(cfg, hyperion_bytes, client_bytes)
    dll, exe = cfg['dll_base'], cfg['exe_base']
    ravasp = Stack + 0x80000
    ret_addr = dll + cfg['ret1']
    data_va, data_end, tail_va = cfg['data_va'], cfg['data_end'], cfg['tail_va']
    data_snap = hyperion_bytes[data_va:data_end]
    tail_snap = hyperion_bytes[tail_va:]

    a2 = bytearray(0x4D0)
    struct.pack_into('<I', a2, 0x30, 0x10001F)
    struct.pack_into('<H', a2, 0x38, 0x33)
    struct.pack_into('<H', a2, 0x42, 0x2B)
    struct.pack_into('<I', a2, 0x44, 0x10202)
    struct.pack_into('<Q', a2, 0x98, Stack + 0x90000)

    a1 = bytearray(0x98)
    struct.pack_into('<II', a1, 0x00, 0xC0000005, 0)
    struct.pack_into('<I', a1, 0x18, 2)
    struct.pack_into('<Q', a1, 0x20, 8)

    for rva in range(batch_start, batch_end, Size3):
        chunk_orig = client_bytes[rva:min(rva + Size3, cfg['text_end'])]
        if not any(calc_entropy(chunk_orig[p:p + 0x1000]) > 7.2 for p in range(0, len(chunk_orig), 0x1000) if p + 0x1000 <= len(chunk_orig)):
            continue

        first16 = client_bytes[rva:rva + 16]
        for _ in range(2):
            heap_ptr[0] = Heap
            uc.mem_write(dll + data_va, data_snap)
            uc.mem_write(dll + tail_va, tail_snap)
            for page in list(mapped_stubs):
                uc.mem_write(page, b'\x00' * 0x1000)
            uc.mem_write(Stack, b'\x00' * 0x100000)
            uc.reg_write(UC_X86_REG_EFLAGS, 0x202)

            fault_va = exe + rva
            struct.pack_into('<Q', a2, 0xF8, fault_va)
            uc.mem_write(ravasp, bytes(a2))
            uc.mem_write(ravasp + 0x4D0, struct.pack('<IIII', 0xfffffb30, 0x4D0, 0xfffffb30, 0x4D0))
            struct.pack_into('<Q', a1, 0x10, fault_va)
            struct.pack_into('<Q', a1, 0x28, fault_va)
            uc.mem_write(ravasp + 0x4F0, bytes(a1))
            uc.mem_write(ravasp + 0x4F0 + 0xA0, struct.pack('<QQQQQ', fault_va, 0x33, 0x10202, Stack + 0x90000, 0x2B))
            uc.mem_write(ravasp - 8, struct.pack('<Q', ret_addr))
            uc.reg_write(UC_X86_REG_RSP, ravasp - 8)
            uc.reg_write(UC_X86_REG_RCX, ravasp + 0x4F0)
            uc.reg_write(UC_X86_REG_RDX, ravasp)

            try:
                uc.emu_start(dll + cfg['kued_handler'], ret_addr, count=1000000)
            except UcError:
                pass
            if bytes(uc.mem_read(Secret + rva, 16)) != first16:
                break

    chunk_len = min(batch_end, cfg['text_end']) - batch_start
    return batch_start, bytes(uc.mem_read(Secret + batch_start, chunk_len))


def main():
    client_path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_CLIENT
    hyperion_path = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_HYPERION
    out_path = sys.argv[3] if len(sys.argv) > 3 else DEFAULT_OUT

    t0 = time.time()
    cfg = analyze_binaries(client_path, hyperion_path)
    print(f"[*] Client .text={cfg['text_rva']:#x}..{cfg['text_end']:#x} @ {cfg['exe_base']:#x}")
    print(f"[*] Hyperion @ {cfg['dll_base']:#x} | HeapAlloc={len(cfg['heap_calls'])} | KuedCands={len(cfg['kued_cands'])} | PscCands={len(cfg['psc_cands'])}")

    if not auto_resolve_handlers(cfg):
        print('[!] Failed to auto-resolve KuedHandler/PageStateCheck on this build.')
        sys.exit(1)

    print(f"[+] Auto-resolved: KuedHandler={cfg['kued_handler']:#x}, PageStateCheck={cfg['page_state_check']:#x}, Ret1={cfg['ret1']:#x}")

    ravage = bytearray(open(client_path, 'rb').read())
    orig_copy = bytes(ravage)
    text_rva, text_size, text_end = cfg['text_rva'], cfg['text_size'], cfg['text_end']

    batch_span = Size3 * 200
    batches = [(cfg, s, min(s + batch_span, text_end)) for s in range(text_rva, text_end, batch_span)]

    with concurrent.futures.ProcessPoolExecutor(max_workers=8) as pool:
        for batch_start, chunk in pool.map(emulate_batch, batches):
            copy_len = min(len(chunk), text_size - (batch_start - text_rva))
            for off in range(0, copy_len, 0x1000):
                plen = min(0x1000, copy_len - off)
                if plen == 0x1000 and calc_entropy(orig_copy[batch_start + off:batch_start + off + 0x1000]) > 7.2:
                    ravage[batch_start + off:batch_start + off + plen] = chunk[off:off + plen]
            print(f'Decrypted Batch {batch_start:#x} in {time.time() - t0:.1f}s', flush=True)

    missed = []
    for rva in range(text_rva, text_end, Size3):
        er = min(rva + Size3, text_end)
        if any(calc_entropy(ravage[p:p + 0x1000]) > 7.2 for p in range(rva, er, 0x1000) if p + 0x1000 <= text_end):
            missed.append((cfg, rva, er))

    if missed:
        print(f'[*] Pass 2: retrying {len(missed)} missed clusters...', flush=True)
        with concurrent.futures.ProcessPoolExecutor(max_workers=8) as pool:
            for batch_start, chunk in pool.map(emulate_batch, missed):
                copy_len = min(len(chunk), text_size - (batch_start - text_rva))
                for off in range(0, copy_len, 0x1000):
                    plen = min(0x1000, copy_len - off)
                    if plen == 0x1000 and calc_entropy(ravage[batch_start + off:batch_start + off + 0x1000]) > 7.2:
                        if calc_entropy(chunk[off:off + plen]) < calc_entropy(ravage[batch_start + off:batch_start + off + plen]):
                            ravage[batch_start + off:batch_start + off + plen] = chunk[off:off + plen]

    with open(out_path, 'wb') as f:
        f.write(ravage)

    enc_before = sum(1 for off in range(text_rva, text_end, 0x1000) if calc_entropy(orig_copy[off:off + 0x1000]) > 7.2)
    enc_after = sum(1 for off in range(text_rva, text_end, 0x1000) if calc_entropy(ravage[off:off + 0x1000]) > 7.2)
    total_pages = (text_end - text_rva) // 0x1000
    print(f'[+] Finished in {time.time() - t0:.1f}s | Encrypted > 7.2: before={enc_before}/{total_pages}, after={enc_after}/{total_pages}')


if __name__ == '__main__':
    main()
