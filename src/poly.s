.intel_syntax noprefix

# ==============================================================================
# src/poly.s — NIST FIPS 204 ML-DSA-65 Polynomial Codecs, Zero-Div Rounding,
#              Canonical Hint Packing/Unpacking & Rejection Sampling
# ==============================================================================
# ML-DSA-65 Parameters:
#   Q=8380417, K=6, L=5, ETA=4, D=13, TAU=49, BETA=196,
#   GAMMA1=524288 (2^19), GAMMA2=261888 ((Q-1)/32), OMEGA=55
#
# ZERO variable-time div/idiv instructions across all functions!
# ==============================================================================

.section .text

# ==============================================================================
# Zero-Div Constant-Time Rounding & Hint Auxiliaries
# ==============================================================================

# int32_t power2round_scalar(int32_t a /*edi in [0,Q-1]*/, int32_t *a0 /*rsi*/) -> eax = a1
.global power2round_scalar
power2round_scalar:
    lea eax, [rdi + 4095]           # a + (1 << 12) - 1
    sar eax, 13                     # a1
    mov edx, eax
    shl edx, 13
    sub edi, edx                    # a0 = a - (a1 << 13)
    mov dword ptr [rsi], edi
    ret

# int32_t decompose_scalar(int32_t a /*edi in [0,Q-1]*/, int32_t *a0 /*rsi*/) -> eax = a1
# Exact FIPS 204 Alg 36 for GAMMA2 = 261888 (ZERO div/idiv!)
.global decompose_scalar
decompose_scalar:
    lea eax, [rdi + 127]
    sar eax, 7                      # a1 = (a + 127) >> 7
    imul eax, eax, 1025
    add eax, 2097152                # + (1 << 21)
    sar eax, 22
    and eax, 15                     # a1 in [0, 15]

    imul edx, eax, 523776           # a1 * 2 * GAMMA2
    sub edi, edx                    # a0 = a - a1 * 523776
    # If a0 > (Q-1)/2 (4190208): subtract Q (branchless!)
    mov ecx, 4190208
    sub ecx, edi
    sar ecx, 31
    and ecx, 8380417
    sub edi, ecx
    mov dword ptr [rsi], edi
    ret

# int32_t make_hint_exact(int32_t z /*edi*/, int32_t r /*esi*/) -> eax = (HighBits(r) != HighBits(r+z))
.global make_hint_exact
make_hint_exact:
    push rbx
    push r12
    push r13
    sub rsp, 16                     # 3 pushes + 16 -> aligned
    mov ebx, edi                    # z
    mov r12d, esi                   # r

    mov edi, r12d
    call freeze_scalar
    mov edi, eax
    mov rsi, rsp
    call decompose_scalar
    mov r13d, eax                   # r1 = HighBits(r)

    lea edi, [r12 + rbx]            # r + z
    call freeze_scalar
    mov edi, eax
    mov rsi, rsp
    call decompose_scalar           # eax = HighBits(r + z)

    xor eax, r13d                   # 0 if equal, non-zero if hint=1
    mov edx, eax
    neg edx
    or eax, edx
    shr eax, 31                     # 1 iff r1 != v1, else 0 (branchless!)

    add rsp, 16
    pop r13
    pop r12
    pop rbx
    ret

# int32_t use_hint_scalar(int32_t a /*edi*/, int32_t hint /*esi*/) -> eax in [0, 15] (branchless!)
.global use_hint_scalar
use_hint_scalar:
    push rbx
    sub rsp, 16                     # [rsp+0] = a0
    mov ebx, esi                    # hint (0 or 1)

    call freeze_scalar
    mov edi, eax
    mov rsi, rsp
    call decompose_scalar           # eax = a1, [rsp] = a0

    mov ecx, dword ptr [rsp]        # a0
    neg ecx
    sar ecx, 31                     # -1 if a0 > 0, else 0
    and ecx, 2
    dec ecx                         # +1 if a0 > 0, -1 if a0 <= 0
    neg ebx                         # 0 if hint==0, -1 if hint==1
    and ecx, ebx                    # delta = hint ? (+1/-1) : 0
    add eax, ecx
    and eax, 15                     # mod 16

    add rsp, 16
    pop rbx
    ret

# ==============================================================================
# Constant-Time Norm Bound Check
# int poly_chknorm(const int32_t a[256] /*rdi*/, int32_t B /*esi*/) -> 0 OK, 1 FAIL
# ==============================================================================
.global poly_chknorm
poly_chknorm:
    test esi, esi
    jle .Lcn_bad_b
    xor ecx, ecx
    xor r8d, r8d                    # fail_accum
    lea r9d, [rsi - 1]              # B - 1
.Lcn_loop:
    cmp ecx, 256
    jae .Lcn_done
    mov eax, dword ptr [rdi + rcx*4]
    mov edx, eax
    sar edx, 31
    xor eax, edx
    sub eax, edx                    # abs(a[i])
    mov edx, r9d
    sub edx, eax                    # (B - 1) - abs(a[i]) < 0 iff abs >= B
    shr edx, 31
    or r8d, edx
    inc ecx
    jmp .Lcn_loop
.Lcn_done:
    mov eax, r8d
    ret
.Lcn_bad_b:
    mov eax, 1
    ret

# ==============================================================================
# Batch Constant-Time Zero-Div Polynomial Auxiliaries (Leaf Functions, 0 Calls)
# ==============================================================================

# void poly_power2round(int32_t a1[256] /*rdi*/, int32_t a0[256] /*rsi*/, const int32_t a[256] /*rdx*/)
# Supports in-place a1 == a. Input a[i] must be canonical in [0, Q-1].
.global poly_power2round
poly_power2round:
    xor ecx, ecx
.Lpp2r:
    cmp ecx, 256
    jae .Lpp2r_d
    mov r8d, dword ptr [rdx + rcx*4]
    lea eax, [r8 + 4095]
    sar eax, 13
    mov r9d, eax
    shl r9d, 13
    sub r8d, r9d
    mov dword ptr [rdi + rcx*4], eax
    mov dword ptr [rsi + rcx*4], r8d
    inc ecx
    jmp .Lpp2r
.Lpp2r_d:
    ret

# void poly_highbits(int32_t a1[256] /*rdi*/, const int32_t a[256] /*rsi*/)
# Input a[i] must be canonical in [0, Q-1].
.global poly_highbits
poly_highbits:
    xor ecx, ecx
.Lphb:
    cmp ecx, 256
    jae .Lphb_d
    mov edx, dword ptr [rsi + rcx*4]
    lea eax, [rdx + 127]
    sar eax, 7
    imul eax, eax, 1025
    add eax, 2097152
    sar eax, 22
    and eax, 15
    mov dword ptr [rdi + rcx*4], eax
    inc ecx
    jmp .Lphb
.Lphb_d:
    ret

# int poly_lowbits_chknorm(const int32_t a[256] /*rdi*/, int32_t B /*esi*/) -> 0 OK, 1 FAIL
# Constant-time scan over ALL 256 coeffs (zero early-exit branches on secret low bits!).
.global poly_lowbits_chknorm
poly_lowbits_chknorm:
    test esi, esi
    jle .Lplbc_bad
    xor ecx, ecx
    xor r8d, r8d                    # fail_accum
    lea r9d, [rsi - 1]              # B - 1
.Lplbc_loop:
    cmp ecx, 256
    jae .Lplbc_done
    mov r10d, dword ptr [rdi + rcx*4]
    lea eax, [r10 + 4194304]
    sar eax, 23
    imul eax, eax, 8380417
    sub r10d, eax                   # reduce32
    mov eax, r10d
    sar eax, 31
    and eax, 8380417
    add r10d, eax                   # freeze -> [0, Q-1]

    lea eax, [r10 + 127]
    sar eax, 7
    imul eax, eax, 1025
    add eax, 2097152
    sar eax, 22
    and eax, 15
    imul edx, eax, 523776
    sub r10d, edx                   # a0
    mov eax, 4190208
    sub eax, r10d
    sar eax, 31
    and eax, 8380417
    sub r10d, eax                   # centered a0 in [-GAMMA2, GAMMA2]

    mov edx, r10d
    sar edx, 31
    xor r10d, edx
    sub r10d, edx                   # abs(a0)
    mov edx, r9d
    sub edx, r10d                   # (B - 1) - abs(a0) < 0 iff abs >= B
    shr edx, 31
    or r8d, edx
    inc ecx
    jmp .Lplbc_loop
.Lplbc_done:
    mov eax, r8d
    ret
.Lplbc_bad:
    mov eax, 1
    ret

# uint32_t poly_make_hint(int32_t h[256] /*rdi*/, const int32_t ct0[256] /*rsi*/, const int32_t w0[256] /*rdx*/)
# Computes MakeHint(-ct0[i], w0[i] + ct0[i]) = (HighBits(w0+ct0) != HighBits(w0)) branchlessly.
# Supports in-place h == ct0. Returns hint Hamming weight in eax.
.global poly_make_hint
poly_make_hint:
    xor ecx, ecx
    xor r8d, r8d
.Lpmh_loop:
    cmp ecx, 256
    jae .Lpmh_done
    mov r9d, dword ptr [rdx + rcx*4]    # w0
    mov r10d, dword ptr [rsi + rcx*4]   # ct0
    add r10d, r9d                       # r = w0 + ct0

    lea eax, [r10 + 4194304]
    sar eax, 23
    imul eax, eax, 8380417
    sub r10d, eax
    mov eax, r10d
    sar eax, 31
    and eax, 8380417
    add r10d, eax                       # freeze(w0 + ct0)
    lea r11d, [r10 + 127]
    sar r11d, 7
    imul r11d, r11d, 1025
    add r11d, 2097152
    sar r11d, 22
    and r11d, 15                        # r1 = HighBits(w0 + ct0)

    lea eax, [r9 + 4194304]
    sar eax, 23
    imul eax, eax, 8380417
    sub r9d, eax
    mov eax, r9d
    sar eax, 31
    and eax, 8380417
    add r9d, eax                        # freeze(w0)
    lea eax, [r9 + 127]
    sar eax, 7
    imul eax, eax, 1025
    add eax, 2097152
    sar eax, 22
    and eax, 15                         # v1 = HighBits(w0)

    xor eax, r11d
    mov r10d, eax
    neg r10d
    or eax, r10d
    shr eax, 31                         # 1 iff r1 != v1, else 0
    mov dword ptr [rdi + rcx*4], eax
    add r8d, eax
    inc ecx
    jmp .Lpmh_loop
.Lpmh_done:
    mov eax, r8d
    ret

# void poly_use_hint(int32_t out[256] /*rdi*/, const int32_t a[256] /*rsi*/, const int32_t h[256] /*rdx*/)
.global poly_use_hint
poly_use_hint:
    xor ecx, ecx
.Lpuh_loop:
    cmp ecx, 256
    jae .Lpuh_done
    mov r8d, dword ptr [rsi + rcx*4]
    lea eax, [r8 + 4194304]
    sar eax, 23
    imul eax, eax, 8380417
    sub r8d, eax
    mov eax, r8d
    sar eax, 31
    and eax, 8380417
    add r8d, eax                        # freeze(a) -> [0, Q-1]

    lea eax, [r8 + 127]
    sar eax, 7
    imul eax, eax, 1025
    add eax, 2097152
    sar eax, 22
    and eax, 15                         # a1
    imul r9d, eax, 523776
    sub r8d, r9d
    mov r9d, 4190208
    sub r9d, r8d
    sar r9d, 31
    and r9d, 8380417
    sub r8d, r9d                        # a0

    mov r9d, r8d
    neg r9d
    sar r9d, 31
    and r9d, 2
    dec r9d                             # +1 if a0 > 0, -1 if a0 <= 0
    mov r10d, dword ptr [rdx + rcx*4]   # hint (0 or 1)
    neg r10d
    and r9d, r10d
    add eax, r9d
    and eax, 15
    mov dword ptr [rdi + rcx*4], eax
    inc ecx
    jmp .Lpuh_loop
.Lpuh_done:
    ret

# ==============================================================================
# Bit-Packing & Unpacking Codecs (ML-DSA-65 Exact FIPS 204 Layouts)
# ==============================================================================

# void polyt1_pack(uint8_t r[320] /*rdi*/, const int32_t a[256] /*rsi*/)
.global polyt1_pack
polyt1_pack:
    push rbx
    xor ecx, ecx                    # i = 0..63 (4 coeffs -> 5 bytes)
.Lpt1p:
    cmp ecx, 64
    jae .Lpt1p_d
    mov r8d, ecx
    shl r8d, 2                      # 4 * i
    lea r9, [rcx + rcx*4]           # 5 * i
    mov eax, dword ptr [rsi + r8*4 + 0]
    mov edx, dword ptr [rsi + r8*4 + 4]
    mov r10d, dword ptr [rsi + r8*4 + 8]
    mov r11d, dword ptr [rsi + r8*4 + 12]

    mov byte ptr [rdi + r9 + 0], al
    mov ebx, eax
    shr ebx, 8
    mov eax, edx
    shl eax, 2
    or ebx, eax
    mov byte ptr [rdi + r9 + 1], bl

    mov ebx, edx
    shr ebx, 6
    mov eax, r10d
    shl eax, 4
    or ebx, eax
    mov byte ptr [rdi + r9 + 2], bl

    mov ebx, r10d
    shr ebx, 4
    mov eax, r11d
    shl eax, 6
    or ebx, eax
    mov byte ptr [rdi + r9 + 3], bl

    shr r11d, 2
    mov byte ptr [rdi + r9 + 4], r11b

    inc ecx
    jmp .Lpt1p
.Lpt1p_d:
    pop rbx
    ret

# void polyt1_unpack(int32_t a[256] /*rdi*/, const uint8_t r[320] /*rsi*/)
.global polyt1_unpack
polyt1_unpack:
    push rbx
    xor ecx, ecx
.Lpt1u:
    cmp ecx, 64
    jae .Lpt1u_d
    mov r8d, ecx
    shl r8d, 2
    lea r9, [rcx + rcx*4]
    movzx eax, byte ptr [rsi + r9 + 0]
    movzx edx, byte ptr [rsi + r9 + 1]
    movzx r10d, byte ptr [rsi + r9 + 2]
    movzx ebx, byte ptr [rsi + r9 + 4]

    # c0 = (b0 | (b1 << 8)) & 0x3FF
    mov r11d, edx
    shl r11d, 8
    or eax, r11d
    and eax, 0x3FF
    mov dword ptr [rdi + r8*4 + 0], eax

    movzx r11d, byte ptr [rsi + r9 + 3]

    # c1 = ((b1 >> 2) | (b2 << 6)) & 0x3FF
    shr edx, 2
    mov eax, r10d
    shl eax, 6
    or edx, eax
    and edx, 0x3FF
    mov dword ptr [rdi + r8*4 + 4], edx

    # c2 = ((b2 >> 4) | (b3 << 4)) & 0x3FF
    shr r10d, 4
    mov eax, r11d
    shl eax, 4
    or r10d, eax
    and r10d, 0x3FF
    mov dword ptr [rdi + r8*4 + 8], r10d

    # c3 = ((b3 >> 6) | (b4 << 2)) & 0x3FF
    shr r11d, 6
    shl ebx, 2
    or r11d, ebx
    and r11d, 0x3FF
    mov dword ptr [rdi + r8*4 + 12], r11d

    inc ecx
    jmp .Lpt1u
.Lpt1u_d:
    pop rbx
    ret

# void polyt0_pack(uint8_t r[416] /*rdi*/, const int32_t a[256] /*rsi*/)
# 8 coeffs (t = 4096 - a) -> 13 bytes per group (32 groups = 416B)
.global polyt0_pack
polyt0_pack:
    push rbx
    push rbp
    push r12
    push r13
    sub rsp, 40                     # [rsp+0..31] = t[0..7]

    mov r12, rdi
    mov r13, rsi
    xor ecx, ecx                    # g = 0..31

.Lpt0p_g:
    cmp ecx, 32
    jae .Lpt0p_d
    mov r8d, ecx
    shl r8d, 3                      # 8 * g
    xor edx, edx
.Lpt0p_t:
    lea eax, [r8 + rdx]
    mov ebx, 4096
    sub ebx, dword ptr [r13 + rax*4]
    mov dword ptr [rsp + rdx*4], ebx
    inc edx
    cmp edx, 8
    jb .Lpt0p_t

    imul r9, rcx, 13
    lea rbp, [r12 + r9]             # &r[13 * g]

    mov eax, dword ptr [rsp + 0]    # t0
    mov byte ptr [rbp + 0], al
    shr eax, 8
    mov edx, dword ptr [rsp + 4]    # t1
    mov ebx, edx
    shl ebx, 5
    or eax, ebx
    mov byte ptr [rbp + 1], al
    mov eax, edx
    shr eax, 3
    mov byte ptr [rbp + 2], al
    shr edx, 11
    mov eax, dword ptr [rsp + 8]    # t2
    mov ebx, eax
    shl ebx, 2
    or edx, ebx
    mov byte ptr [rbp + 3], dl
    shr eax, 6
    mov edx, dword ptr [rsp + 12]   # t3
    mov ebx, edx
    shl ebx, 7
    or eax, ebx
    mov byte ptr [rbp + 4], al
    mov eax, edx
    shr eax, 1
    mov byte ptr [rbp + 5], al
    shr edx, 9
    mov eax, dword ptr [rsp + 16]   # t4
    mov ebx, eax
    shl ebx, 4
    or edx, ebx
    mov byte ptr [rbp + 6], dl
    mov ebx, eax
    shr ebx, 4
    mov byte ptr [rbp + 7], bl
    shr eax, 12
    mov edx, dword ptr [rsp + 20]   # t5
    mov ebx, edx
    shl ebx, 1
    or eax, ebx
    mov byte ptr [rbp + 8], al
    shr edx, 7
    mov eax, dword ptr [rsp + 24]   # t6
    mov ebx, eax
    shl ebx, 6
    or edx, ebx
    mov byte ptr [rbp + 9], dl
    mov ebx, eax
    shr ebx, 2
    mov byte ptr [rbp + 10], bl
    shr eax, 10
    mov edx, dword ptr [rsp + 28]   # t7
    mov ebx, edx
    shl ebx, 3
    or eax, ebx
    mov byte ptr [rbp + 11], al
    shr edx, 5
    mov byte ptr [rbp + 12], dl

    inc ecx
    jmp .Lpt0p_g
.Lpt0p_d:
    add rsp, 40
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# void polyt0_unpack(int32_t a[256] /*rdi*/, const uint8_t r[416] /*rsi*/)
.global polyt0_unpack
polyt0_unpack:
    push rbx
    push rbp
    push r12
    push r13
    mov r12, rdi
    mov r13, rsi
    xor ecx, ecx                    # g = 0..31

.Lpt0u_g:
    cmp ecx, 32
    jae .Lpt0u_d
    imul r8, rcx, 13
    lea rbp, [r13 + r8]             # &r[13 * g]
    mov r9d, ecx
    shl r9d, 3                      # 8 * g

    # t0 = (b0 | (b1 << 8)) & 0x1FFF
    movzx eax, byte ptr [rbp + 0]
    movzx edx, byte ptr [rbp + 1]
    shl edx, 8
    or eax, edx
    and eax, 0x1FFF
    mov ebx, 4096
    sub ebx, eax
    mov dword ptr [r12 + r9*4 + 0], ebx

    # t1 = ((b1 >> 5) | (b2 << 3) | (b3 << 11)) & 0x1FFF
    movzx eax, byte ptr [rbp + 1]
    shr eax, 5
    movzx edx, byte ptr [rbp + 2]
    shl edx, 3
    or eax, edx
    movzx edx, byte ptr [rbp + 3]
    shl edx, 11
    or eax, edx
    and eax, 0x1FFF
    mov ebx, 4096
    sub ebx, eax
    mov dword ptr [r12 + r9*4 + 4], ebx

    # t2 = ((b3 >> 2) | (b4 << 6)) & 0x1FFF
    movzx eax, byte ptr [rbp + 3]
    shr eax, 2
    movzx edx, byte ptr [rbp + 4]
    shl edx, 6
    or eax, edx
    and eax, 0x1FFF
    mov ebx, 4096
    sub ebx, eax
    mov dword ptr [r12 + r9*4 + 8], ebx

    # t3 = ((b4 >> 7) | (b5 << 1) | (b6 << 9)) & 0x1FFF
    movzx eax, byte ptr [rbp + 4]
    shr eax, 7
    movzx edx, byte ptr [rbp + 5]
    shl edx, 1
    or eax, edx
    movzx edx, byte ptr [rbp + 6]
    shl edx, 9
    or eax, edx
    and eax, 0x1FFF
    mov ebx, 4096
    sub ebx, eax
    mov dword ptr [r12 + r9*4 + 12], ebx

    # t4 = ((b6 >> 4) | (b7 << 4) | (b8 << 12)) & 0x1FFF
    movzx eax, byte ptr [rbp + 6]
    shr eax, 4
    movzx edx, byte ptr [rbp + 7]
    shl edx, 4
    or eax, edx
    movzx edx, byte ptr [rbp + 8]
    shl edx, 12
    or eax, edx
    and eax, 0x1FFF
    mov ebx, 4096
    sub ebx, eax
    mov dword ptr [r12 + r9*4 + 16], ebx

    # t5 = ((b8 >> 1) | (b9 << 7)) & 0x1FFF
    movzx eax, byte ptr [rbp + 8]
    shr eax, 1
    movzx edx, byte ptr [rbp + 9]
    shl edx, 7
    or eax, edx
    and eax, 0x1FFF
    mov ebx, 4096
    sub ebx, eax
    mov dword ptr [r12 + r9*4 + 20], ebx

    # t6 = ((b9 >> 6) | (b10 << 2) | (b11 << 10)) & 0x1FFF
    movzx eax, byte ptr [rbp + 9]
    shr eax, 6
    movzx edx, byte ptr [rbp + 10]
    shl edx, 2
    or eax, edx
    movzx edx, byte ptr [rbp + 11]
    shl edx, 10
    or eax, edx
    and eax, 0x1FFF
    mov ebx, 4096
    sub ebx, eax
    mov dword ptr [r12 + r9*4 + 24], ebx

    # t7 = ((b11 >> 3) | (b12 << 5)) & 0x1FFF
    movzx eax, byte ptr [rbp + 11]
    shr eax, 3
    movzx edx, byte ptr [rbp + 12]
    shl edx, 5
    or eax, edx
    and eax, 0x1FFF
    mov ebx, 4096
    sub ebx, eax
    mov dword ptr [r12 + r9*4 + 28], ebx

    inc ecx
    jmp .Lpt0u_g
.Lpt0u_d:
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# void polyeta4_pack(uint8_t r[128] /*rdi*/, const int32_t a[256] /*rsi*/)
.global polyeta4_pack
polyeta4_pack:
    xor ecx, ecx
.Lpe4p:
    cmp ecx, 128
    jae .Lpe4p_d
    mov eax, 4
    sub eax, dword ptr [rsi + rcx*8 + 0]
    mov edx, 4
    sub edx, dword ptr [rsi + rcx*8 + 4]
    shl edx, 4
    or eax, edx
    mov byte ptr [rdi + rcx], al
    inc ecx
    jmp .Lpe4p
.Lpe4p_d:
    ret

# void polyeta4_unpack(int32_t a[256] /*rdi*/, const uint8_t r[128] /*rsi*/)
.global polyeta4_unpack
polyeta4_unpack:
    xor ecx, ecx
.Lpe4u:
    cmp ecx, 128
    jae .Lpe4u_d
    movzx eax, byte ptr [rsi + rcx]
    mov edx, eax
    and eax, 0x0F
    shr edx, 4
    mov r8d, 4
    sub r8d, eax
    mov dword ptr [rdi + rcx*8 + 0], r8d
    mov r9d, 4
    sub r9d, edx
    mov dword ptr [rdi + rcx*8 + 4], r9d
    inc ecx
    jmp .Lpe4u
.Lpe4u_d:
    ret

# int polyeta4_unpack_checked(int32_t a[256] /*rdi*/, const uint8_t r[128] /*rsi*/)
# Constant-time unpack + FIPS 204 nibble range check (all nibbles <= 2*ETA = 8).
# Returns 0 if valid, 1 if any nibble > 8 (corrupted secret key).
.global polyeta4_unpack_checked
polyeta4_unpack_checked:
    xor ecx, ecx
    xor r10d, r10d                  # bad_mask
.Lpe4uc:
    cmp ecx, 128
    jae .Lpe4uc_d
    movzx eax, byte ptr [rsi + rcx]
    mov edx, eax
    and eax, 0x0F                   # t0
    shr edx, 4                      # t1
    mov r11d, 8
    sub r11d, eax
    shr r11d, 31
    or r10d, r11d
    mov r11d, 8
    sub r11d, edx
    shr r11d, 31
    or r10d, r11d
    mov r8d, 4
    sub r8d, eax
    mov dword ptr [rdi + rcx*8 + 0], r8d
    mov r9d, 4
    sub r9d, edx
    mov dword ptr [rdi + rcx*8 + 4], r9d
    inc ecx
    jmp .Lpe4uc
.Lpe4uc_d:
    mov eax, r10d
    ret

# void polyz20_pack(uint8_t r[640] /*rdi*/, const int32_t a[256] /*rsi*/)
# 2 coeffs (t = GAMMA1 - a = 524288 - a) -> 5 bytes (128 groups = 640B)
.global polyz20_pack
polyz20_pack:
    xor ecx, ecx
.Lpz20p:
    cmp ecx, 128
    jae .Lpz20p_d
    mov eax, 524288
    sub eax, dword ptr [rsi + rcx*8 + 0]    # t0
    mov edx, 524288
    sub edx, dword ptr [rsi + rcx*8 + 4]    # t1
    lea r8, [rcx + rcx*4]                   # 5 * i
    mov byte ptr [rdi + r8 + 0], al
    mov r9d, eax
    shr r9d, 8
    mov byte ptr [rdi + r8 + 1], r9b
    shr eax, 16
    mov r10d, edx
    shl r10d, 4
    or eax, r10d
    mov byte ptr [rdi + r8 + 2], al
    mov r9d, edx
    shr r9d, 4
    mov byte ptr [rdi + r8 + 3], r9b
    shr edx, 12
    mov byte ptr [rdi + r8 + 4], dl
    inc ecx
    jmp .Lpz20p
.Lpz20p_d:
    ret

# void polyz20_unpack(int32_t a[256] /*rdi*/, const uint8_t r[640] /*rsi*/)
.global polyz20_unpack
polyz20_unpack:
    xor ecx, ecx
.Lpz20u:
    cmp ecx, 128
    jae .Lpz20u_d
    lea r8, [rcx + rcx*4]
    movzx eax, byte ptr [rsi + r8 + 0]
    movzx edx, byte ptr [rsi + r8 + 1]
    shl edx, 8
    or eax, edx
    movzx edx, byte ptr [rsi + r8 + 2]
    mov r9d, edx
    and r9d, 0x0F
    shl r9d, 16
    or eax, r9d
    mov r10d, 524288
    sub r10d, eax
    mov dword ptr [rdi + rcx*8 + 0], r10d

    shr edx, 4
    movzx eax, byte ptr [rsi + r8 + 3]
    shl eax, 4
    or edx, eax
    movzx eax, byte ptr [rsi + r8 + 4]
    shl eax, 12
    or edx, eax
    mov r10d, 524288
    sub r10d, edx
    mov dword ptr [rdi + rcx*8 + 4], r10d
    inc ecx
    jmp .Lpz20u
.Lpz20u_d:
    ret

# void polyw1_pack(uint8_t r[128] /*rdi*/, const int32_t a[256] /*rsi*/)
.global polyw1_pack
polyw1_pack:
    xor ecx, ecx
.Lpw1p:
    cmp ecx, 128
    jae .Lpw1p_d
    mov eax, dword ptr [rsi + rcx*8 + 0]
    mov edx, dword ptr [rsi + rcx*8 + 4]
    shl edx, 4
    or eax, edx
    mov byte ptr [rdi + rcx], al
    inc ecx
    jmp .Lpw1p
.Lpw1p_d:
    ret

# ==============================================================================
# FIPS 204 Strict Canonical Hint Packing & Unpacking (OMEGA=55, K=6 -> 61 bytes)
# ==============================================================================

# void hint_pack(uint8_t out[61] /*rdi*/, const int32_t h[6*256] /*rsi*/)
.global hint_pack
hint_pack:
    push rbx
    push r12
    mov r12, rdi
    # Zero all 61 bytes first
    xor eax, eax
    mov ecx, 61
    rep stosb

    xor ebx, ebx                    # k_idx = 0 (total hints written)
    xor ecx, ecx                    # poly i = 0..5
.Lhp_i:
    cmp ecx, 6
    jae .Lhp_done
    mov r8d, ecx
    shl r8d, 8                      # i * 256
    xor edx, edx                    # j = 0..255
.Lhp_j:
    cmp edx, 256
    jae .Lhp_end_i
    lea r9, [r8 + rdx]
    cmp dword ptr [rsi + r9*4], 0
    je .Lhp_next_j
    cmp ebx, 55                     # strict OMEGA=55 bounds guard against caller overflow
    jae .Lhp_next_j
    mov byte ptr [r12 + rbx], dl
    inc ebx
.Lhp_next_j:
    inc edx
    jmp .Lhp_j
.Lhp_end_i:
    mov byte ptr [r12 + 55 + rcx], bl
    inc ecx
    jmp .Lhp_i
.Lhp_done:
    pop r12
    pop rbx
    ret

# int hint_unpack(int32_t h[6*256] /*rdi*/, const uint8_t in[61] /*rsi*/)
# Rejects non-canonical hints: out-of-range offsets, unsorted/duplicate indices,
# wt(h) > 55, OR any non-zero trailing padding byte! Returns 0 valid, -1 malformed.
.global hint_unpack
hint_unpack:
    push rbx
    push r12
    push r13
    mov r12, rdi                    # h[6*256]
    mov r13, rsi                    # in[61]

    # Zero h[6*256] (6144 bytes = 768 qwords)
    xor eax, eax
    mov ecx, 768
    rep stosq

    xor ebx, ebx                    # k = 0
    xor ecx, ecx                    # poly i = 0..5
.Lhu_i:
    cmp ecx, 6
    jae .Lhu_pad_chk
    movzx edx, byte ptr [r13 + 55 + rcx]    # limit = in[55 + i]
    cmp edx, ebx
    jb .Lhu_bad                     # limit < k -> invalid!
    cmp edx, 55
    ja .Lhu_bad                     # limit > OMEGA (55) -> invalid!

    mov r8d, ebx                    # first = k
    mov r9d, ecx
    shl r9d, 8                      # i * 256
.Lhu_k:
    cmp ebx, edx
    jae .Lhu_next_i
    movzx eax, byte ptr [r13 + rbx] # idx = in[k]
    cmp ebx, r8d
    jbe .Lhu_set
    movzx r10d, byte ptr [r13 + rbx - 1]
    cmp eax, r10d
    jbe .Lhu_bad                    # unsorted or duplicate index -> malleability!
.Lhu_set:
    lea r11, [r9 + rax]
    mov dword ptr [r12 + r11*4], 1
    inc ebx
    jmp .Lhu_k
.Lhu_next_i:
    inc ecx
    jmp .Lhu_i

.Lhu_pad_chk:
    # Verify all remaining padding bytes in[k..54] are strictly 0!
    cmp ebx, 55
    jae .Lhu_ok
    cmp byte ptr [r13 + rbx], 0
    jne .Lhu_bad
    inc ebx
    jmp .Lhu_pad_chk

.Lhu_ok:
    xor eax, eax
    pop r13
    pop r12
    pop rbx
    ret
.Lhu_bad:
    mov eax, -1
    pop r13
    pop r12
    pop rbx
    ret

# ==============================================================================
# FIPS 204 Sampling Primitives (RejNTTPoly, RejBoundedPoly_4, ExpandMask, SampleInBall)
# ==============================================================================

# void poly_uniform_a(int32_t a[256] /*rdi*/, const uint8_t rho[32] /*rsi*/,
#                     uint8_t col_j /*dl*/, uint8_t row_i /*cl*/)
.global poly_uniform_a
poly_uniform_a:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 264                # [rsp+0..207]=KeccakCtx, [rsp+208..241]=34B seed, [rsp+248..251]=3B buf

    mov r12, rdi                # a[256]
    mov byte ptr [rsp + 240], dl    # col j FIRST (FIPS 204!)
    mov byte ptr [rsp + 241], cl    # row i SECOND
    lea rdi, [rsp + 208]
    mov ecx, 32
    rep movsb

    mov rdi, rsp
    call keccak_ctx_init
    mov rdi, rsp
    lea rsi, [rsp + 208]
    mov edx, 34
    mov ecx, 168
    call keccak_ctx_absorb
    mov rdi, rsp
    mov esi, 168
    mov edx, 0x1F
    call keccak_ctx_finalize

    xor ebx, ebx                # ctr = 0..255
    xor r13d, r13d              # pos in 168-byte SHAKE128 block (168 = 56 * 3 exact!)
.Lpua_loop:
    cmp ebx, 256
    jae .Lpua_done
    cmp r13d, 168
    jb .Lpua_read
    mov rdi, rsp
    call keccak_f1600
    xor r13d, r13d
.Lpua_read:
    # r13d <= 165 -> 4-byte load stays within 200B state; mask to low 23 bits!
    mov eax, dword ptr [rsp + r13]
    add r13d, 3
    and eax, 0x7FFFFF
    cmp eax, 8380417
    jae .Lpua_loop
    mov dword ptr [r12 + rbx*4], eax
    inc ebx
    jmp .Lpua_loop

.Lpua_done:
    add rsp, 264
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# void poly_uniform_eta4(int32_t a[256] /*rdi*/, const uint8_t rhop[64] /*rsi*/, uint16_t nonce /*dx*/)
.global poly_uniform_eta4
poly_uniform_eta4:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 296                # [rsp+0..207]=KeccakCtx, [rsp+208..273]=66B seed, [rsp+280]=1B buf

    mov r12, rdi
    mov word ptr [rsp + 272], dx    # LE16(nonce)
    lea rdi, [rsp + 208]
    mov ecx, 64
    rep movsb

    mov rdi, rsp
    call keccak_ctx_init
    mov rdi, rsp
    lea rsi, [rsp + 208]
    mov edx, 66
    mov ecx, 136
    call keccak_ctx_absorb
    mov rdi, rsp
    mov esi, 136
    mov edx, 0x1F
    call keccak_ctx_finalize

    xor ebx, ebx
    xor r13d, r13d              # pos in 136-byte SHAKE256 block
.Lpue_loop:
    cmp ebx, 256
    jae .Lpue_done
    cmp r13d, 136
    jb .Lpue_read
    mov rdi, rsp
    call keccak_f1600
    xor r13d, r13d
.Lpue_read:
    movzx eax, byte ptr [rsp + r13]
    inc r13d
    mov edx, eax
    and eax, 0x0F               # t0
    shr edx, 4                  # t1
    cmp eax, 9
    jae .Lpue_t1
    mov ecx, 4
    sub ecx, eax
    mov dword ptr [r12 + rbx*4], ecx
    inc ebx
    cmp ebx, 256
    jae .Lpue_done
.Lpue_t1:
    cmp edx, 9
    jae .Lpue_loop
    mov ecx, 4
    sub ecx, edx
    mov dword ptr [r12 + rbx*4], ecx
    inc ebx
    jmp .Lpue_loop

.Lpue_done:
    mov rdi, rsp
    mov esi, 288
    call ct_zeroize
    add rsp, 296
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# void poly_uniform_gamma1(int32_t a[256] /*rdi*/, const uint8_t rhopp[64] /*rsi*/, uint16_t nonce /*dx*/)
.global poly_uniform_gamma1
poly_uniform_gamma1:
    push r12
    push r13
    sub rsp, 712                # [rsp+0..639]=640B packed, [rsp+640..705]=66B seed
    mov r12, rdi
    mov word ptr [rsp + 704], dx
    lea rdi, [rsp + 640]
    mov ecx, 64
    rep movsb

    mov rdi, rsp                # out = 640B
    mov esi, 640
    lea rdx, [rsp + 640]        # in = 66B
    mov ecx, 66
    call shake256_once

    mov rdi, r12
    mov rsi, rsp
    call polyz20_unpack

    mov rdi, rsp
    mov esi, 712
    call ct_zeroize
    add rsp, 712
    pop r13
    pop r12
    ret

# void poly_challenge(int32_t c[256] /*rdi*/, const uint8_t ctilde[48] /*rsi*/)
# FIPS 204 Algorithm 29: SampleInBall(c_tilde) with TAU = 49
.global poly_challenge
poly_challenge:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 232                # [rsp+0..207]=KeccakCtx, [rsp+208..215]=signs, [rsp+216]=b

    mov r12, rdi                # c[256]
    mov r13, rsi                # ctilde[48]

    # Zero c[256] (1024 bytes = 128 qwords)
    xor eax, eax
    mov ecx, 128
    rep stosq

    mov rdi, rsp
    call keccak_ctx_init
    mov rdi, rsp
    mov rsi, r13
    mov edx, 48
    mov ecx, 136
    call keccak_ctx_absorb
    mov rdi, rsp
    mov esi, 136
    mov edx, 0x1F
    call keccak_ctx_finalize

    # Squeeze 8-byte signs directly from first finalized SHAKE256 block
    mov r14, qword ptr [rsp + 0]    # signs
    mov r13d, 8                     # pos in 136-byte SHAKE256 block

    mov ebx, 207                # i = 256 - TAU (49) = 207..255
.Lpc_i:
    cmp ebx, 256
    jae .Lpc_done
.Lpc_draw:
    cmp r13d, 136
    jb .Lpc_read
    mov rdi, rsp
    call keccak_f1600
    xor r13d, r13d
.Lpc_read:
    movzx eax, byte ptr [rsp + r13] # j
    inc r13d
    cmp eax, ebx
    ja .Lpc_draw

    # c[i] = c[j]; c[j] = 1 - 2 * (signs & 1); signs >>= 1
    mov edx, dword ptr [r12 + rax*4]
    mov dword ptr [r12 + rbx*4], edx
    mov r8d, r14d
    and r8d, 1
    shl r8d, 1
    mov ecx, 1
    sub ecx, r8d
    mov dword ptr [r12 + rax*4], ecx
    shr r14, 1

    inc ebx
    jmp .Lpc_i

.Lpc_done:
    add rsp, 232
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# ==============================================================================
# Dot Product in NTT Domain for L = 5:
# void polyvecl_pointwise_acc(int32_t out[256] /*rdi*/,
#                             const int32_t a[5*256] /*rsi*/,
#                             const int32_t b[5*256] /*rdx*/)
# ==============================================================================
.global polyvecl_pointwise_acc
polyvecl_pointwise_acc:
    push rdi
    push rsi
    push rdx
    call cpuid_detect_isa
    pop rdx
    pop rsi
    pop rdi
    test eax, 4
    jnz polyvecl_pointwise_acc_avx2
    jmp polyvecl_pointwise_acc_scalar

.global polyvecl_pointwise_acc_scalar
polyvecl_pointwise_acc_scalar:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 1032               # 1024B tmp + align

    mov r12, rdi
    mov r13, rsi
    mov r14, rdx

    # j = 0: out = pointwise_mont(a[0], b[0])
    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    call poly_pointwise_mont_scalar

    # j = 1..4: out += pointwise_mont(a[j], b[j])
    mov ebx, 1
.Lpva_j:
    cmp ebx, 5
    jae .Lpva_red
    mov eax, ebx
    shl eax, 10                 # j * 1024
    mov rdi, rsp
    lea rsi, [r13 + rax]
    lea rdx, [r14 + rax]
    call poly_pointwise_mont_scalar
    mov rdi, r12
    mov rsi, r12
    mov rdx, rsp
    call poly_add
    inc ebx
    jmp .Lpva_j

.Lpva_red:
    mov rdi, r12
    call poly_reduce32

    add rsp, 1032
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.section .note.GNU-stack,"",@progbits
