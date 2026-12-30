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

.section .text

# Fused ping-pong Keccak-f[1600]: Theta (in-reg) + immediate-rotate Rho+Pi + Chi + Iota
# Zero table lookups, zero variable shifts, 75 mem ops/round (vs 236), full stack+reg scrub!
.global keccak_f1600
keccak_f1600:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 216                    # [rsp+0..199]=B[25] ping-pong scratch; 48+8+216=272 (%16==0)

    mov r12, rdi                    # src = A[25]
    mov r15, rsp                    # dst = B[25]
    lea r13, [rip + keccak_rc]
    xor ebx, ebx                    # round = 0..23 (even count -> final state lands in A!)

.Lk_round:
    # 1. Theta column parities C[0..4] in r8, r9, r10, r11, r14 (zero stack traffic!)
    mov r8,  qword ptr [r12 + 0]
    xor r8,  qword ptr [r12 + 40]
    xor r8,  qword ptr [r12 + 80]
    xor r8,  qword ptr [r12 + 120]
    xor r8,  qword ptr [r12 + 160]

    mov r9,  qword ptr [r12 + 8]
    xor r9,  qword ptr [r12 + 48]
    xor r9,  qword ptr [r12 + 88]
    xor r9,  qword ptr [r12 + 128]
    xor r9,  qword ptr [r12 + 168]

    mov r10, qword ptr [r12 + 16]
    xor r10, qword ptr [r12 + 56]
    xor r10, qword ptr [r12 + 96]
    xor r10, qword ptr [r12 + 136]
    xor r10, qword ptr [r12 + 176]

    mov r11, qword ptr [r12 + 24]
    xor r11, qword ptr [r12 + 64]
    xor r11, qword ptr [r12 + 104]
    xor r11, qword ptr [r12 + 144]
    xor r11, qword ptr [r12 + 184]

    mov r14, qword ptr [r12 + 32]
    xor r14, qword ptr [r12 + 72]
    xor r14, qword ptr [r12 + 112]
    xor r14, qword ptr [r12 + 152]
    xor r14, qword ptr [r12 + 192]

    # Theta D[0..4] in rbp, rsi, rdi, rdx, rcx
    mov rbp, r9
    rol rbp, 1
    xor rbp, r14                    # D[0]

    mov rsi, r10
    rol rsi, 1
    xor rsi, r8                     # D[1]

    mov rdi, r11
    rol rdi, 1
    xor rdi, r9                     # D[2]

    mov rdx, r14
    rol rdx, 1
    xor rdx, r10                    # D[3]

    mov rcx, r8
    rol rcx, 1
    xor rcx, r11                    # D[4]

    # 2. Fused Rho+Pi+Chi+Iota Row 0 -> dst[0..32]
    mov r8,  qword ptr [r12 + 0]
    xor r8,  rbp
    mov r9,  qword ptr [r12 + 48]
    xor r9,  rsi
    rol r9,  44
    mov r10, qword ptr [r12 + 96]
    xor r10, rdi
    rol r10, 43
    mov r11, qword ptr [r12 + 144]
    xor r11, rdx
    rol r11, 21
    mov rax, qword ptr [r12 + 192]
    xor rax, rcx
    rol rax, 14

    mov r14, r9
    not r14
    and r14, r10
    xor r14, r8
    xor r14, qword ptr [r13 + rbx*8]    # Iota fused into dst[0]!
    mov qword ptr [r15 + 0], r14
    mov r14, r10
    not r14
    and r14, r11
    xor r14, r9
    mov qword ptr [r15 + 8], r14
    mov r14, r11
    not r14
    and r14, rax
    xor r14, r10
    mov qword ptr [r15 + 16], r14
    mov r14, rax
    not r14
    and r14, r8
    xor r14, r11
    mov qword ptr [r15 + 24], r14
    mov r14, r8
    not r14
    and r14, r9
    xor r14, rax
    mov qword ptr [r15 + 32], r14

    # 3. Fused Rho+Pi+Chi Row 1 -> dst[40..72]
    mov r8,  qword ptr [r12 + 24]
    xor r8,  rdx
    rol r8,  28
    mov r9,  qword ptr [r12 + 72]
    xor r9,  rcx
    rol r9,  20
    mov r10, qword ptr [r12 + 80]
    xor r10, rbp
    rol r10, 3
    mov r11, qword ptr [r12 + 128]
    xor r11, rsi
    rol r11, 45
    mov rax, qword ptr [r12 + 176]
    xor rax, rdi
    rol rax, 61

    mov r14, r9
    not r14
    and r14, r10
    xor r14, r8
    mov qword ptr [r15 + 40], r14
    mov r14, r10
    not r14
    and r14, r11
    xor r14, r9
    mov qword ptr [r15 + 48], r14
    mov r14, r11
    not r14
    and r14, rax
    xor r14, r10
    mov qword ptr [r15 + 56], r14
    mov r14, rax
    not r14
    and r14, r8
    xor r14, r11
    mov qword ptr [r15 + 64], r14
    mov r14, r8
    not r14
    and r14, r9
    xor r14, rax
    mov qword ptr [r15 + 72], r14

    # 4. Fused Rho+Pi+Chi Row 2 -> dst[80..112]
    mov r8,  qword ptr [r12 + 8]
    xor r8,  rsi
    rol r8,  1
    mov r9,  qword ptr [r12 + 56]
    xor r9,  rdi
    rol r9,  6
    mov r10, qword ptr [r12 + 104]
    xor r10, rdx
    rol r10, 25
    mov r11, qword ptr [r12 + 152]
    xor r11, rcx
    rol r11, 8
    mov rax, qword ptr [r12 + 160]
    xor rax, rbp
    rol rax, 18

    mov r14, r9
    not r14
    and r14, r10
    xor r14, r8
    mov qword ptr [r15 + 80], r14
    mov r14, r10
    not r14
    and r14, r11
    xor r14, r9
    mov qword ptr [r15 + 88], r14
    mov r14, r11
    not r14
    and r14, rax
    xor r14, r10
    mov qword ptr [r15 + 96], r14
    mov r14, rax
    not r14
    and r14, r8
    xor r14, r11
    mov qword ptr [r15 + 104], r14
    mov r14, r8
    not r14
    and r14, r9
    xor r14, rax
    mov qword ptr [r15 + 112], r14

    # 5. Fused Rho+Pi+Chi Row 3 -> dst[120..152]
    mov r8,  qword ptr [r12 + 32]
    xor r8,  rcx
    rol r8,  27
    mov r9,  qword ptr [r12 + 40]
    xor r9,  rbp
    rol r9,  36
    mov r10, qword ptr [r12 + 88]
    xor r10, rsi
    rol r10, 10
    mov r11, qword ptr [r12 + 136]
    xor r11, rdi
    rol r11, 15
    mov rax, qword ptr [r12 + 184]
    xor rax, rdx
    rol rax, 56

    mov r14, r9
    not r14
    and r14, r10
    xor r14, r8
    mov qword ptr [r15 + 120], r14
    mov r14, r10
    not r14
    and r14, r11
    xor r14, r9
    mov qword ptr [r15 + 128], r14
    mov r14, r11
    not r14
    and r14, rax
    xor r14, r10
    mov qword ptr [r15 + 136], r14
    mov r14, rax
    not r14
    and r14, r8
    xor r14, r11
    mov qword ptr [r15 + 144], r14
    mov r14, r8
    not r14
    and r14, r9
    xor r14, rax
    mov qword ptr [r15 + 152], r14

    # 6. Fused Rho+Pi+Chi Row 4 -> dst[160..192]
    mov r8,  qword ptr [r12 + 16]
    xor r8,  rdi
    rol r8,  62
    mov r9,  qword ptr [r12 + 64]
    xor r9,  rdx
    rol r9,  55
    mov r10, qword ptr [r12 + 112]
    xor r10, rcx
    rol r10, 39
    mov r11, qword ptr [r12 + 120]
    xor r11, rbp
    rol r11, 41
    mov rax, qword ptr [r12 + 168]
    xor rax, rsi
    rol rax, 2

    mov r14, r9
    not r14
    and r14, r10
    xor r14, r8
    mov qword ptr [r15 + 160], r14
    mov r14, r10
    not r14
    and r14, r11
    xor r14, r9
    mov qword ptr [r15 + 168], r14
    mov r14, r11
    not r14
    and r14, rax
    xor r14, r10
    mov qword ptr [r15 + 176], r14
    mov r14, rax
    not r14
    and r14, r8
    xor r14, r11
    mov qword ptr [r15 + 184], r14
    mov r14, r8
    not r14
    and r14, r9
    xor r14, rax
    mov qword ptr [r15 + 192], r14

    xchg r12, r15                   # ping-pong src <-> dst (24 swaps -> final state in A!)
    inc ebx
    cmp ebx, 24
    jb .Lk_round

    # Zeroize 200-byte ping-pong stack scratch B[25] & volatile registers
    cld
    xor eax, eax
    mov rdi, rsp
    mov ecx, 25
    rep stosq
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
    xor r11d, r11d
    xor edx, edx
    xor esi, esi

    add rsp, 216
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

.Lkca_fast_chk:
    test rbx, rbx
    jnz .Lkca_loop
    test r15, 7
    jnz .Lkca_loop
.Lkca_fast_blk:
    cmp r14, r15
    jb .Lkca_loop
    xor ecx, ecx
.Lkca_qxor:
    mov rax, qword ptr [r13 + rcx]
    xor qword ptr [r12 + rcx], rax
    add rcx, 8
    cmp rcx, r15
    jb .Lkca_qxor
    add r13, r15
    sub r14, r15
    mov rdi, r12
    call keccak_f1600
    jmp .Lkca_fast_blk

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
    jmp .Lkca_fast_chk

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

.Lkcs_fast_chk:
    test r14, r14
    jz .Lkcs_done
    test r15, 7
    jnz .Lkcs_loop
.Lkcs_fast_blk:
    cmp r14, r15
    jb .Lkcs_loop
    test rbx, rbx
    jz .Lkcs_qcopy
    cmp rbx, r15
    jb .Lkcs_loop
    mov rdi, r12
    call keccak_f1600
    xor ebx, ebx
.Lkcs_qcopy:
    xor ecx, ecx
.Lkcs_qloop:
    mov rax, qword ptr [r12 + rcx]
    mov qword ptr [r13 + rcx], rax
    add rcx, 8
    cmp rcx, r15
    jb .Lkcs_qloop
    add r13, r15
    sub r14, r15
    mov rbx, r15
    jmp .Lkcs_fast_blk

.Lkcs_loop:
    test r14, r14
    jz .Lkcs_done
    cmp rbx, r15
    jb .Lkcs_byte
    mov rdi, r12
    call keccak_f1600
    xor ebx, ebx
    jmp .Lkcs_fast_chk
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
