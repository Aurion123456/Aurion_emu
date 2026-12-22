.data
PUBLIC emu_probe_saved_rsp
emu_probe_saved_rsp DQ 0

.code
PUBLIC emu_probe_dispatch
emu_probe_dispatch PROC
    mov qword ptr [emu_probe_saved_rsp], rsp
    mov rax, rcx
    mov rsp, qword ptr [rax + 32]
    mov r9,  qword ptr [rax + 24]
    mov r8,  qword ptr [rax + 16]
    mov rdx, qword ptr [rax + 8]
    mov rcx, qword ptr [rax]
    jmp qword ptr [rax + 40]
emu_probe_dispatch ENDP

PUBLIC emu_probe_trampoline
emu_probe_trampoline PROC
    mov rsp, qword ptr [emu_probe_saved_rsp]
    ret
emu_probe_trampoline ENDP

END
