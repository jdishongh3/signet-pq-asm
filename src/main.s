.intel_syntax noprefix

# ==============================================================================
# src/main.s — SIGNET-PQ-ASM Zero-Libc Post-Quantum Signature CLI (_start)
# ==============================================================================
# Commands:
#   ./signet keygen <pk_out> <sk_out>             Generate ML-DSA-65 keypair (1952B pk, 4032B sk)
#   ./signet sign <sk_in> <file_in> <sig_out> [c] Hedged FIPS 204 signing of arbitrary file
#   ./signet verify <pk_in> <file_in> <sig_in> [c] Constant-time ML-DSA-65 signature verification
#   ./signet kat                                  Verify official OpenSSL 3.6.5 FIPS 204 KATs
#   ./signet chaos | selftest                     Run all 12 live verification scenarios
#   ./signet bench                                32-bit Scalar vs AVX2 NTT & ML-DSA-65 bench
#   ./signet dudect                               Hardware RDTSC Welch's t-test audit
#   ./signet cpuid                                Inspect CPUID + XGETBV AVX2 ISA dispatch
#   ./signet help                                 Show usage
# ==============================================================================

.section .rodata
cmd_keygen:   .asciz "keygen"
cmd_sign:     .asciz "sign"
cmd_verify:   .asciz "verify"
cmd_kat:      .asciz "kat"
cmd_chaos:    .asciz "chaos"
cmd_selftest: .asciz "selftest"
cmd_bench:    .asciz "bench"
cmd_dudect:   .asciz "dudect"
cmd_cpuid:    .asciz "cpuid"
cmd_help:     .asciz "help"
cmd_h:        .asciz "-h"
cmd_help2:    .asciz "--help"

msg_usage:
    .ascii "SIGNET-PQ-ASM v1.0.0 — 100% Pure x86-64 Assembly NIST FIPS 204 ML-DSA-65 + 256-Bit AVX2 32-Bit NTT\n"
    .ascii "Author: Jacob William Dishongh (@jdishongh3) | Zero libc | Static ELF64 | Zero div/idiv\n\n"
    .ascii "Usage:\n"
    .ascii "  ./signet keygen <pk_out> <sk_out>               Generate ML-DSA-65 keypair (1952B pk, 4032B sk)\n"
    .ascii "  ./signet sign <sk_in> <file> <sig_out> [ctx]    Hedged FIPS 204 ML-DSA-65 sign (3309B sig)\n"
    .ascii "  ./signet verify <pk_in> <file> <sig_in> [ctx]   Verify FIPS 204 ML-DSA-65 signature\n"
    .ascii "  ./signet kat                                    Verify OpenSSL 3.6.5 cross-checked KATs\n"
    .ascii "  ./signet chaos                                  Run all 12 live verification scenarios (SIG-01..12)\n"
    .ascii "  ./signet bench                                  Benchmark 32-bit Scalar vs AVX2 NTT & ML-DSA-65\n"
    .ascii "  ./signet dudect                                 Hardware RDTSC Welch's t-test timing audit\n"
    .ascii "  ./signet cpuid                                  Inspect CPUID + XGETBV AVX2 ISA dispatch\n"
    .asciz "  ./signet help                                   Show this help\n"

msg_err_args: .asciz "ERROR: Invalid or missing arguments. Run './signet help'.\n"
msg_err_cmd:  .asciz "ERROR: Unknown command. Run './signet help'.\n"
msg_err_io:   .asciz "ERROR: File I/O or signing operation failed.\n"
msg_ok_kg:    .asciz "OK: ML-DSA-65 keypair generated (1952B pk, 4032B sk, mode 0600).\n"
msg_ok_sg:    .asciz "OK: ML-DSA-65 hedged signature written (3309B, NIST FIPS 204).\n"
msg_ok_vf:    .asciz "VERIFIED: Valid NIST FIPS 204 ML-DSA-65 signature.\n"
msg_bad_vf:   .asciz "INVALID: ML-DSA-65 signature verification failed.\n"

.section .bss
.balign 4096
cli_sk:  .skip 4096
.balign 64
cli_pk:  .skip 1952
cli_sig: .skip 3309

.section .text

.global _start
_start:
    mov r12, qword ptr [rsp + 0]    # argc
    lea r13, [rsp + 8]              # argv
    and rsp, -16
    sub rsp, 32                     # [rsp+0]=file_len, [rsp+8]=file_ptr

    cmp r12, 2
    jb .Lrun_chaos

    mov r14, qword ptr [r13 + 8]    # argv[1]

    mov rdi, r14
    lea rsi, [rip + cmd_keygen]
    call cstr_eq
    test eax, eax
    jnz .Ldo_keygen

    mov rdi, r14
    lea rsi, [rip + cmd_sign]
    call cstr_eq
    test eax, eax
    jnz .Ldo_sign

    mov rdi, r14
    lea rsi, [rip + cmd_verify]
    call cstr_eq
    test eax, eax
    jnz .Ldo_verify

    mov rdi, r14
    lea rsi, [rip + cmd_kat]
    call cstr_eq
    test eax, eax
    jnz .Lrun_kat

    mov rdi, r14
    lea rsi, [rip + cmd_chaos]
    call cstr_eq
    test eax, eax
    jnz .Lrun_chaos

    mov rdi, r14
    lea rsi, [rip + cmd_selftest]
    call cstr_eq
    test eax, eax
    jnz .Lrun_chaos

    mov rdi, r14
    lea rsi, [rip + cmd_bench]
    call cstr_eq
    test eax, eax
    jnz .Lrun_bench

    mov rdi, r14
    lea rsi, [rip + cmd_dudect]
    call cstr_eq
    test eax, eax
    jnz .Lrun_dudect

    mov rdi, r14
    lea rsi, [rip + cmd_cpuid]
    call cstr_eq
    test eax, eax
    jnz .Lrun_cpuid

    mov rdi, r14
    lea rsi, [rip + cmd_help]
    call cstr_eq
    test eax, eax
    jnz .Lshow_help

    mov rdi, r14
    lea rsi, [rip + cmd_h]
    call cstr_eq
    test eax, eax
    jnz .Lshow_help

    mov rdi, r14
    lea rsi, [rip + cmd_help2]
    call cstr_eq
    test eax, eax
    jnz .Lshow_help

    # Fail closed on unknown commands!
    lea rdi, [rip + msg_err_cmd]
    call print_cstr
    mov edi, 2
    call sys_exit_group

.Lshow_help:
    lea rdi, [rip + msg_usage]
    call print_cstr
    xor edi, edi
    call sys_exit_group

.Ldo_keygen:
    cmp r12, 4
    jne .Lerr_args
    # Prevent overwriting pk_out with sk_out on identical path typo
    mov rdi, qword ptr [r13 + 16]
    mov rsi, qword ptr [r13 + 24]
    call cstr_eq
    test eax, eax
    jnz .Lerr_args
    # Enforce RAM secret vault (PR_SET_DUMPABLE=0, MADV_DONTDUMP, best-effort mlock)
    mov edi, 4
    xor esi, esi
    xor edx, edx
    xor ecx, ecx
    call sys_prctl
    lea rdi, [rip + cli_sk]
    mov esi, 4096
    mov edx, 16                     # MADV_DONTDUMP
    call sys_madvise
    lea rdi, [rip + cli_sk]
    mov esi, 4096
    call sys_mlock

    lea rdi, [rip + cli_pk]
    lea rsi, [rip + cli_sk]
    call mldsa65_keygen
    test eax, eax
    jnz .Lerr_io
    mov rdi, qword ptr [r13 + 16]
    lea rsi, [rip + cli_pk]
    mov edx, 1952
    call write_exact_file
    test eax, eax
    jnz .Lerr_io
    mov rdi, qword ptr [r13 + 24]
    lea rsi, [rip + cli_sk]
    mov edx, 4032
    call write_exact_file
    test eax, eax
    jnz .Lerr_io
    lea rdi, [rip + cli_sk]
    mov esi, 4096
    call ct_zeroize
    lea rdi, [rip + cli_sk]
    mov esi, 4096
    call sys_munlock
    lea rdi, [rip + msg_ok_kg]
    call print_cstr
    xor edi, edi
    call sys_exit_group

.Ldo_sign:
    cmp r12, 5
    jb .Lerr_args
    cmp r12, 6
    ja .Lerr_args
    # Enforce RAM secret vault (PR_SET_DUMPABLE=0, MADV_DONTDUMP, best-effort mlock)
    mov edi, 4
    xor esi, esi
    xor edx, edx
    xor ecx, ecx
    call sys_prctl
    lea rdi, [rip + cli_sk]
    mov esi, 4096
    mov edx, 16                     # MADV_DONTDUMP
    call sys_madvise
    lea rdi, [rip + cli_sk]
    mov esi, 4096
    call sys_mlock

    mov rdi, qword ptr [r13 + 16]   # sk_in
    lea rsi, [rip + cli_sk]
    mov edx, 4032
    call read_exact_file
    test eax, eax
    jnz .Lerr_io

    mov rdi, qword ptr [r13 + 24]   # file_in
    lea rsi, [rsp + 0]              # &file_len
    call mmap_read_file
    cmp rax, -1
    je .Lerr_io
    mov qword ptr [rsp + 8], rax    # file_ptr

    # Optional context string at argv[5]
    xor ecx, ecx
    xor r8d, r8d
    cmp r12, 6
    jb .Lsg_call
    mov r15, qword ptr [r13 + 40]
    mov rdi, r15
    call cstr_len
    mov rcx, r15
    mov r8, rax
.Lsg_call:
    lea rdi, [rip + cli_sig]
    mov rsi, qword ptr [rsp + 8]    # msg
    mov rdx, qword ptr [rsp + 0]    # mlen
    lea r9, [rip + cli_sk]
    call mldsa65_sign_hedged
    mov ebx, eax

    # Unmap file if non-empty
    mov rsi, qword ptr [rsp + 0]
    test rsi, rsi
    jz .Lsg_post
    mov rdi, qword ptr [rsp + 8]
    call sys_munmap
.Lsg_post:
    test ebx, ebx
    jnz .Lerr_io
    mov rdi, qword ptr [r13 + 32]   # sig_out
    lea rsi, [rip + cli_sig]
    mov edx, 3309
    call write_exact_file
    test eax, eax
    jnz .Lerr_io
    lea rdi, [rip + cli_sk]
    mov esi, 4096
    call ct_zeroize
    lea rdi, [rip + cli_sk]
    mov esi, 4096
    call sys_munlock
    lea rdi, [rip + msg_ok_sg]
    call print_cstr
    xor edi, edi
    call sys_exit_group

.Ldo_verify:
    cmp r12, 5
    jb .Lerr_args
    cmp r12, 6
    ja .Lerr_args
    mov rdi, qword ptr [r13 + 16]   # pk_in
    lea rsi, [rip + cli_pk]
    mov edx, 1952
    call read_exact_file
    test eax, eax
    jnz .Lerr_io

    mov rdi, qword ptr [r13 + 32]   # sig_in
    lea rsi, [rip + cli_sig]
    mov edx, 3309
    call read_exact_file
    test eax, eax
    jnz .Lerr_io

    mov rdi, qword ptr [r13 + 24]   # file_in
    lea rsi, [rsp + 0]
    call mmap_read_file
    cmp rax, -1
    je .Lerr_io
    mov qword ptr [rsp + 8], rax

    xor ecx, ecx
    xor r8d, r8d
    cmp r12, 6
    jb .Lvf_call
    mov r15, qword ptr [r13 + 40]
    mov rdi, r15
    call cstr_len
    mov rcx, r15
    mov r8, rax
.Lvf_call:
    lea rdi, [rip + cli_sig]
    mov rsi, qword ptr [rsp + 8]
    mov rdx, qword ptr [rsp + 0]
    lea r9, [rip + cli_pk]
    call mldsa65_verify
    mov ebx, eax

    mov rsi, qword ptr [rsp + 0]
    test rsi, rsi
    jz .Lvf_post
    mov rdi, qword ptr [rsp + 8]
    call sys_munmap
.Lvf_post:
    test ebx, ebx
    jnz .Lvf_bad
    lea rdi, [rip + msg_ok_vf]
    call print_cstr
    xor edi, edi
    call sys_exit_group
.Lvf_bad:
    lea rdi, [rip + msg_bad_vf]
    call print_cstr
    mov edi, 1
    call sys_exit_group

.Lrun_kat:
    mov edi, 1
    call signet_run_kat
    mov rdi, rax
    call sys_exit_group

.Lrun_chaos:
    call signet_run_chaos
    mov rdi, rax
    call sys_exit_group

.Lrun_bench:
    call signet_run_bench
    mov rdi, rax
    call sys_exit_group

.Lrun_dudect:
    mov edi, 1
    call signet_run_dudect
    xor edi, edi
    cmp rax, 450
    setae dil
    call sys_exit_group

.Lrun_cpuid:
    call signet_print_cpuid
    xor edi, edi
    call sys_exit_group

.Lerr_args:
    lea rdi, [rip + msg_err_args]
    call print_cstr
    mov edi, 2
    call sys_exit_group

.Lerr_io:
    lea rdi, [rip + cli_sk]
    mov esi, 4096
    call ct_zeroize
    lea rdi, [rip + cli_sk]
    mov esi, 4096
    call sys_munlock
    lea rdi, [rip + msg_err_io]
    call print_cstr
    mov edi, 1
    call sys_exit_group

.section .note.GNU-stack,"",@progbits
