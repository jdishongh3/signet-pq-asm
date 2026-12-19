.intel_syntax noprefix

# ==============================================================================
# src/keccak.s — Streaming Constant-Time NIST FIPS 202 Keccak-f[1600] Sponge
#                (SHA3-256, SHAKE128, SHAKE256 incremental absorb & squeeze)
# ==============================================================================
# struct KeccakCtx (208 bytes):
#   +0   uint64_t state[25]   (200 bytes)
#   +200 uint64_t pos         (current byte cursor inside [0, rate))
#
# ZERO variable-time div/idiv instructions; verified NIST FIPS 202 RC table!
# ==============================================================================

.section .rodata
.balign 8
keccak_rc:
    .quad 0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000
    .quad 0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009
    .quad 0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a
    .quad 0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003
    .quad 0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a
    .quad 0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008

keccak_pi_dest:
    .byte 10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4
    .byte 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1

keccak_rho_rot:
    .byte 1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14
    .byte 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44

.section .text

.global keccak_f1600
keccak_f1600:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 48

    mov r12, rdi
    lea r13, [rip + keccak_rc]
    lea r14, [rip + keccak_pi_dest]
    lea r15, [rip + keccak_rho_rot]
    xor ebx, ebx

.Lk_round:
    xor ecx, ecx
.Lk_th1:
    mov rax, qword ptr [r12 + rcx*8]
    xor rax, qword ptr [r12 + rcx*8 + 40]
    xor rax, qword ptr [r12 + rcx*8 + 80]
    xor rax, qword ptr [r12 + rcx*8 + 120]
    xor rax, qword ptr [r12 + rcx*8 + 160]
    mov qword ptr [rsp + rcx*8], rax
    inc ecx
    cmp ecx, 5
    jb .Lk_th1

    mov rax, qword ptr [rsp + 8]
    rol rax, 1
    xor rax, qword ptr [rsp + 32]
    xor qword ptr [r12 + 0], rax
    xor qword ptr [r12 + 40], rax
    xor qword ptr [r12 + 80], rax
    xor qword ptr [r12 + 120], rax
    xor qword ptr [r12 + 160], rax

    mov rax, qword ptr [rsp + 16]
    rol rax, 1
    xor rax, qword ptr [rsp + 0]
    xor qword ptr [r12 + 8], rax
    xor qword ptr [r12 + 48], rax
    xor qword ptr [r12 + 88], rax
    xor qword ptr [r12 + 128], rax
    xor qword ptr [r12 + 168], rax

    mov rax, qword ptr [rsp + 24]
    rol rax, 1
    xor rax, qword ptr [rsp + 8]
    xor qword ptr [r12 + 16], rax
    xor qword ptr [r12 + 56], rax
    xor qword ptr [r12 + 96], rax
    xor qword ptr [r12 + 136], rax
    xor qword ptr [r12 + 176], rax

    mov rax, qword ptr [rsp + 32]
    rol rax, 1
    xor rax, qword ptr [rsp + 16]
    xor qword ptr [r12 + 24], rax
    xor qword ptr [r12 + 64], rax
    xor qword ptr [r12 + 104], rax
    xor qword ptr [r12 + 144], rax
    xor qword ptr [r12 + 184], rax

    mov rax, qword ptr [rsp + 0]
    rol rax, 1
    xor rax, qword ptr [rsp + 24]
    xor qword ptr [r12 + 32], rax
    xor qword ptr [r12 + 72], rax
    xor qword ptr [r12 + 112], rax
    xor qword ptr [r12 + 152], rax
    xor qword ptr [r12 + 192], rax

    mov rax, qword ptr [r12 + 8]
    xor ebp, ebp
.Lk_rhopi:
    movzx r8d, byte ptr [r14 + rbp]
    movzx ecx, byte ptr [r15 + rbp]
    mov r9, qword ptr [r12 + r8*8]
    rol rax, cl
    mov qword ptr [r12 + r8*8], rax
    mov rax, r9
    inc ebp
    cmp ebp, 24
    jb .Lk_rhopi

    xor ecx, ecx
.Lk_chi:
    lea r11, [r12 + rcx]
    mov r8,  qword ptr [r11 + 0]
    mov r9,  qword ptr [r11 + 8]
    mov r10, qword ptr [r11 + 16]
    mov rax, qword ptr [r11 + 24]
    mov rdx, qword ptr [r11 + 32]

    mov rbp, r9
    not rbp
    and rbp, r10
    xor rbp, r8
    mov qword ptr [r11 + 0], rbp

    mov rbp, r10
    not rbp
    and rbp, rax
    xor rbp, r9
    mov qword ptr [r11 + 8], rbp

    mov rbp, rax
    not rbp
    and rbp, rdx
    xor rbp, r10
    mov qword ptr [r11 + 16], rbp

    mov rbp, rdx
    not rbp
    and rbp, r8
    xor rbp, rax
    mov qword ptr [r11 + 24], rbp

    mov rbp, r8
    not rbp
    and rbp, r9
    xor rbp, rdx
    mov qword ptr [r11 + 32], rbp

    add ecx, 40
    cmp ecx, 200
    jb .Lk_chi

    mov rax, qword ptr [r13 + rbx*8]
    xor qword ptr [r12 + 0], rax

    inc ebx
    cmp ebx, 24
    jb .Lk_round

    add rsp, 48
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# void keccak_ctx_init(KeccakCtx *ctx /*rdi*/) — zeroes 208 bytes (26 qwords)
.global keccak_ctx_init
keccak_ctx_init:
    xor eax, eax
    mov ecx, 26
    rep stosq
    ret

# void keccak_ctx_absorb(KeccakCtx *ctx /*rdi*/, const uint8_t *in /*rsi*/,
#                        size_t len /*rdx*/, size_t rate /*rcx*/)
.global keccak_ctx_absorb
keccak_ctx_absorb:
    push rbx
    push r12
    push r13
    push r14
    push r15

    mov r12, rdi                # ctx
    mov r13, rsi                # in
    mov r14, rdx                # rem
    mov r15, rcx                # rate
    mov rbx, qword ptr [r12 + 200]  # pos

.Lkca_loop:
    test r14, r14
    jz .Lkca_done
    mov al, byte ptr [r13]
    xor byte ptr [r12 + rbx], al
    inc r13
    dec r14
    inc rbx
    cmp rbx, r15
    jb .Lkca_loop
    mov rdi, r12
    call keccak_f1600
    xor ebx, ebx
    jmp .Lkca_loop

.Lkca_done:
    mov qword ptr [r12 + 200], rbx
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# void keccak_ctx_finalize(KeccakCtx *ctx /*rdi*/, size_t rate /*rsi*/, uint8_t ds /*dl*/)
.global keccak_ctx_finalize
keccak_ctx_finalize:
    push r12
    mov r12, rdi
    mov rax, qword ptr [r12 + 200]
    xor byte ptr [r12 + rax], dl
    xor byte ptr [r12 + rsi - 1], 0x80
    mov rdi, r12
    call keccak_f1600
    mov qword ptr [r12 + 200], 0
    pop r12
    ret

# void keccak_ctx_squeeze(KeccakCtx *ctx /*rdi*/, uint8_t *out /*rsi*/,
#                         size_t outlen /*rdx*/, size_t rate /*rcx*/)
# Supports arbitrary incremental streaming squeeze (byte-by-byte or multi-block)!
.global keccak_ctx_squeeze
keccak_ctx_squeeze:
    push rbx
    push r12
    push r13
    push r14
    push r15

    mov r12, rdi                # ctx
    mov r13, rsi                # out
    mov r14, rdx                # rem
    mov r15, rcx                # rate
    mov rbx, qword ptr [r12 + 200]  # pos

.Lkcs_loop:
    test r14, r14
    jz .Lkcs_done
    cmp rbx, r15
    jb .Lkcs_byte
    mov rdi, r12
    call keccak_f1600
    xor ebx, ebx
.Lkcs_byte:
    mov al, byte ptr [r12 + rbx]
    mov byte ptr [r13], al
    inc r13
    dec r14
    inc rbx
    jmp .Lkcs_loop

.Lkcs_done:
    mov qword ptr [r12 + 200], rbx
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# Convenience One-Shot Wrappers
# void sha3_256(uint8_t out[32] /*rdi*/, const uint8_t *in /*rsi*/, size_t len /*rdx*/)
.global sha3_256
sha3_256:
    push r12
    push r13
    push r14
    sub rsp, 208
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov rdi, rsp
    call keccak_ctx_init
    mov rdi, rsp
    mov rsi, r13
    mov rdx, r14
    mov ecx, 136
    call keccak_ctx_absorb
    mov rdi, rsp
    mov esi, 136
    mov edx, 0x06
    call keccak_ctx_finalize
    mov rdi, rsp
    mov rsi, r12
    mov edx, 32
    mov ecx, 136
    call keccak_ctx_squeeze
    mov rdi, rsp
    mov esi, 208
    call ct_zeroize
    add rsp, 208
    pop r14
    pop r13
    pop r12
    ret

# void shake256_once(uint8_t *out /*rdi*/, size_t outlen /*rsi*/, const uint8_t *in /*rdx*/, size_t inlen /*rcx*/)
.global shake256_once
shake256_once:
    push r12
    push r13
    push r14
    push r15
    sub rsp, 216
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    mov rdi, rsp
    call keccak_ctx_init
    mov rdi, rsp
    mov rsi, r14
    mov rdx, r15
    mov ecx, 136
    call keccak_ctx_absorb
    mov rdi, rsp
    mov esi, 136
    mov edx, 0x1F
    call keccak_ctx_finalize
    mov rdi, rsp
    mov rsi, r12
    mov rdx, r13
    mov ecx, 136
    call keccak_ctx_squeeze
    mov rdi, rsp
    mov esi, 208
    call ct_zeroize
    add rsp, 216
    pop r15
    pop r14
    pop r13
    pop r12
    ret

# void shake128_once(uint8_t *out /*rdi*/, size_t outlen /*rsi*/, const uint8_t *in /*rdx*/, size_t inlen /*rcx*/)
.global shake128_once
shake128_once:
    push r12
    push r13
    push r14
    push r15
    sub rsp, 216
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    mov rdi, rsp
    call keccak_ctx_init
    mov rdi, rsp
    mov rsi, r14
    mov rdx, r15
    mov ecx, 168
    call keccak_ctx_absorb
    mov rdi, rsp
    mov esi, 168
    mov edx, 0x1F
    call keccak_ctx_finalize
    mov rdi, rsp
    mov rsi, r12
    mov rdx, r13
    mov ecx, 168
    call keccak_ctx_squeeze
    mov rdi, rsp
    mov esi, 208
    call ct_zeroize
    add rsp, 216
    pop r15
    pop r14
    pop r13
    pop r12
    ret

.section .note.GNU-stack,"",@progbits
