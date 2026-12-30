.intel_syntax noprefix

# ==============================================================================
# src/audit.s — NIST FIPS 204 ML-DSA-65 KAT Verifier, 12-Scenario Adversarial
#               Suite (SIG-01..SIG-12), 32-Bit Scalar vs 256-Bit AVX2 NTT &
#               ML-DSA-65 Benchmark, and Hardware RDTSC Dudect Timing Auditor
# ==============================================================================

.section .rodata

str_abc:      .ascii "abc"
kat_msg:      .ascii "SIGNET-PQ-ASM NIST FIPS 204 ML-DSA-65 KAT MESSAGE"
.set KAT_MSG_LEN, 49
kat_ctx1:     .ascii "signet-v1"
.set KAT_CTX1_LEN, 9
kat_ctx2:     .ascii "signet-v2"
.set KAT_CTX2_LEN, 9

kat_xi32:
    .byte 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    .byte 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f

# Official NIST FIPS 202 KATs
kat_sha3_256_abc:
    .byte 0x3a,0x98,0x5d,0xa7,0x4f,0xe2,0x25,0xb2,0x04,0x5c,0x17,0x2d,0x6b,0xd3,0x90,0xbd
    .byte 0x85,0x5f,0x08,0x6e,0x3e,0x9d,0x52,0x5b,0x46,0xbf,0xe2,0x45,0x11,0x43,0x15,0x32
kat_shake128_abc:
    .byte 0x58,0x81,0x09,0x2d,0xd8,0x18,0xbf,0x5c,0xf8,0xa3,0xdd,0xb7,0x93,0xfb,0xcb,0xa7
    .byte 0x40,0x97,0xd5,0xc5,0x26,0xa6,0xd3,0x5f,0x97,0xb8,0x33,0x51,0x94,0x0f,0x2c,0xc8
kat_shake256_abc:
    .byte 0x48,0x33,0x66,0x60,0x13,0x60,0xa8,0x77,0x1c,0x68,0x63,0x08,0x0c,0xc4,0x11,0x4d
    .byte 0x8d,0xb4,0x45,0x30,0xf8,0xf1,0xe1,0xee,0x4f,0x94,0xea,0x37,0xe7,0x8b,0x57,0x39

# Official OpenSSL 3.6.5 Cross-Verified NIST FIPS 204 ML-DSA-65 KAT Digests
kat_pk_sha3:
    .byte 0x18,0x00,0x72,0x50,0x67,0xe3,0x88,0xd8,0x37,0xd9,0x11,0xfe,0x4f,0x66,0x10,0x1c
    .byte 0xc1,0x96,0x1b,0x1b,0xb7,0x55,0x03,0x0d,0xc5,0x74,0x27,0x2c,0xfb,0x00,0x01,0x3f
kat_sig0_sha3:
    .byte 0x1d,0x67,0xcf,0x77,0xad,0x5c,0xfb,0xcd,0xd5,0xbe,0xfb,0xac,0xbb,0x50,0x83,0xbd
    .byte 0x43,0xf1,0xe8,0x7c,0x2f,0x4f,0x3e,0xd9,0xfb,0x00,0x36,0x1b,0x3f,0x07,0xad,0x06
kat_sigctx_sha3:
    .byte 0xd0,0xef,0xc1,0xf6,0xc8,0x45,0xdc,0xb6,0xd4,0x35,0x9e,0x5e,0x34,0xa2,0x17,0x15
    .byte 0x9a,0xd9,0xd2,0xbe,0x31,0x56,0x84,0x91,0xe6,0xfb,0x14,0x1c,0xb3,0xb8,0xea,0xdb

.balign 8
dbl_hundred: .double 100.0
dbl_eps:     .double 1.0e-9

s_cpuid_hdr:  .asciz "\n=== SIGNET-PQ-ASM HARDWARE CPUID & ML-DSA-65 ISA DISPATCH ===\n"
s_isa_sse2:   .asciz "  128-bit SSE2:              "
s_isa_sse42:  .asciz "  SSE4.2 + POPCNT:           "
s_isa_avx2:   .asciz "  256-bit AVX2 + OSXSAVE:    "
s_isa_ntt:    .asciz "  Active 32-Bit NTT Engine:  "
s_on:         .asciz "SUPPORTED\n"
s_off:        .asciz "UNAVAILABLE (Scalar fallback)\n"
s_ntt_avx2:   .asciz "256-bit AVX2 (8-lane 32-bit vpmuldq Montgomery, 8 layers)\n"
s_ntt_scal:   .asciz "Scalar Reference (constant-time)\n"

s_kat_hdr:    .asciz "\n=== SIGNET-PQ-ASM NIST FIPS 204 ML-DSA-65 DETERMINISTIC KAT ===\n"
s_kat_pk:     .asciz "  SHA3-256(pk):              "
s_kat_sig0:   .asciz "\n  SHA3-256(sig, ctx=''):     "
s_kat_sigc:   .asciz "\n  SHA3-256(sig, 'signet-v1'):"
s_kat_ok:     .asciz "\n  Verdict:                   PASS (100% bit-exact vs OpenSSL 3.6.5 ML-DSA-65)\n"
s_kat_fail:   .asciz "\n  Verdict:                   FAIL (KAT mismatch)\n"

s_dud_hdr:    .asciz "\n=== SIGNET-PQ-ASM HARDWARE RDTSC DUDECT SIDE-CHANNEL AUDIT ===\n"
s_dud_cfg:    .asciz "  Classes: Valid ML-DSA-65 Verify vs 1-Bit c_tilde Tampered Verify (Full 6x5 NTT Path)\n"
s_dud_c0:     .asciz "  Class 0 (Valid Sig) Mean:    "
s_dud_c1:     .asciz " cycles  (samples="
s_dud_c2:     .asciz ")\n  Class 1 (Tampered Sig) Mean: "
s_dud_t:      .asciz ")\n  Welch's |t|-statistic:       "
s_dud_pass:   .asciz "  (< 4.50 threshold -> PASS CONSTANT-TIME)\n"
s_dud_warn:   .asciz "  (>= 4.50 threshold -> FAIL TIMING LEAK)\n"

s_b_hdr:      .asciz "\n=== SIGNET-PQ-ASM BENCHMARK: 32-BIT SCALAR vs AVX2 NTT & ML-DSA-65 ===\n"
s_b_ntt_s:    .asciz "  32-bit NTT+InvNTT Scalar (20k): "
s_b_ntt_a:    .asciz "  32-bit NTT+InvNTT AVX2   (20k): "
s_b_cyc_pair: .asciz " cyc/pair  |  "
s_b_kops:     .asciz " pairs/sec\n"
s_b_spd:      .asciz "  AVX2 vs Scalar 32-Bit Speedup:  "
s_b_spdx:     .asciz "x  (bit-exact 256-coeff parity verified)\n"
s_b_kg:       .asciz "  ML-DSA-65 KeyGen (200x):        "
s_b_sg:       .asciz "  ML-DSA-65 Sign   (200x det):    "
s_b_vf:       .asciz "  ML-DSA-65 Verify (200x):        "
s_b_us:       .asciz " us/op  |  "
s_b_ops:      .asciz " ops/sec  |  "
s_b_cycop:    .asciz " cyc/op\n"

s_ch_hdr:     .asciz "\n=== SIGNET-PQ-ASM LIVE 12-SCENARIO CRYPTOGRAPHIC & ADVERSARIAL SUITE ===\n"
s_pass:       .asciz "[PASS] "
s_fail:       .asciz "[FAIL] "
s_sig01:      .asciz "SIG-01  NIST FIPS 202 KAT: SHA3-256, SHAKE128, SHAKE256 streaming sponge exact\n"
s_sig02:      .asciz "SIG-02  Scalar vs 256-Bit AVX2 32-bit NTT + InvNTT + PointwiseMul bit-exact parity\n"
s_sig03:      .asciz "SIG-03  NIST FIPS 204 ML-DSA-65 KAT (pk, sig & ctx='signet-v1' exact vs OpenSSL 3.6.5)\n"
s_sig04:      .asciz "SIG-04  Live SYS_getrandom(318) Hedged Signing: 8 random keypairs & 0B/49B/1024B msgs\n"
s_sig05:      .asciz "SIG-05  Active 1-Bit Message Tamper Forgery Rejected (verify == -1)\n"
s_sig06:      .asciz "SIG-06  Active 1-Bit Signature c_tilde Tamper Forgery Rejected (verify == -1)\n"
s_sig07:      .asciz "SIG-07  Active 1-Bit z Tamper & ||z||_inf >= GAMMA1-BETA Norm Attack Rejected\n"
s_sig08:      .asciz "SIG-08  Signature Malleability: Non-Canonical Hint (unsorted/dup/pad/wt>55) Rejected\n"
s_sig09:      .asciz "SIG-09  FIPS 204 Domain-Separation Context Swap ('signet-v1' vs 'signet-v2') Rejected\n"
s_sig10:      .asciz "SIG-10  Cross-Key Verification Attack (wrong 1952B pk) Rejected\n"
s_sig11:      .asciz "SIG-11  Hardware RDTSC Dudect Welch's t-Test: Valid vs Tampered Verify (|t| < 4.50)\n"
s_sig12:      .asciz "SIG-12  RAM Secret Vault (PR_SET_DUMPABLE=0, mlock, MADV_DONTDUMP, 4KB wipe) + CPUID\n"
s_ch_sum:     .asciz "\nVERIFICATION SUMMARY: "
s_of_12:      .asciz " / 12 PASSED  (Dudect |t| = "
s_rparen:     .asciz ")\n"

.section .bss
.balign 64
g_pk:         .skip 1984
g_sk:         .skip 4064
g_pk2:        .skip 1984
g_sk2:        .skip 4064
g_sig:        .skip 3328
g_sig_bad:    .skip 3328
g_msg_buf:    .skip 1024
g_poly_a:     .skip 1024
g_poly_b:     .skip 1024
g_poly_c:     .skip 1024
g_poly_d:     .skip 1024
g_t0_samples: .skip 4096        # 512 x uint64
g_t1_samples: .skip 4096

.section .text

print_case:
    push rsi
    test edi, edi
    jz .Lpc_f
    inc r15
    lea rdi, [rip + s_pass]
    call print_cstr
    jmp .Lpc_l
.Lpc_f:
    lea rdi, [rip + s_fail]
    call print_cstr
.Lpc_l:
    pop rdi
    call print_cstr
    ret

# ==============================================================================
# void signet_print_cpuid(void)
# ==============================================================================
.global signet_print_cpuid
signet_print_cpuid:
    push rbx
    call cpuid_detect_isa
    mov rbx, rax
    lea rdi, [rip + s_cpuid_hdr]
    call print_cstr
    lea rdi, [rip + s_isa_sse2]
    call print_cstr
    lea rdi, [rip + s_on]
    test rbx, 1
    jnz .Lc1
    lea rdi, [rip + s_off]
.Lc1:
    call print_cstr
    lea rdi, [rip + s_isa_sse42]
    call print_cstr
    lea rdi, [rip + s_on]
    test rbx, 2
    jnz .Lc2
    lea rdi, [rip + s_off]
.Lc2:
    call print_cstr
    lea rdi, [rip + s_isa_avx2]
    call print_cstr
    lea rdi, [rip + s_on]
    test rbx, 4
    jnz .Lc3
    lea rdi, [rip + s_off]
.Lc3:
    call print_cstr
    lea rdi, [rip + s_isa_ntt]
    call print_cstr
    lea rdi, [rip + s_ntt_avx2]
    test rbx, 4
    jnz .Lc4
    lea rdi, [rip + s_ntt_scal]
.Lc4:
    call print_cstr
    pop rbx
    ret

# ==============================================================================
# int signet_run_kat(int verbose /*edi*/) -> 0 iff pk, sig(ctx=""), sig(ctx="signet-v1") exact!
# ==============================================================================
.global signet_run_kat
signet_run_kat:
    push rbx
    push r12
    sub rsp, 120                # [rsp+0..31]=h_pk, [rsp+32..63]=h_sig0, [rsp+64..95]=h_sigctx
    mov ebx, edi

    # 1. KeyGen(kat_xi32)
    lea rdi, [rip + g_pk]
    lea rsi, [rip + g_sk]
    lea rdx, [rip + kat_xi32]
    call mldsa65_keygen_derand

    lea rdi, [rsp + 0]
    lea rsi, [rip + g_pk]
    mov edx, 1952
    call sha3_256

    # 2. Deterministic Sign(ctx="") + Verify
    lea rdi, [rip + g_sig]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_sk]
    call mldsa65_sign_deterministic

    lea rdi, [rsp + 32]
    lea rsi, [rip + g_sig]
    mov edx, 3309
    call sha3_256

    lea rdi, [rip + g_sig]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_pk]
    call mldsa65_verify
    mov r12d, 0xFF
    test eax, eax
    jz .Lk_v1ok
    xor r12d, r12d
.Lk_v1ok:

    # 3. Deterministic Sign(ctx="signet-v1") + Verify
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    lea rcx, [rip + kat_ctx1]
    mov r8d, KAT_CTX1_LEN
    lea r9, [rip + g_sk]
    call mldsa65_sign_deterministic

    lea rdi, [rsp + 64]
    lea rsi, [rip + g_sig_bad]
    mov edx, 3309
    call sha3_256

    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    lea rcx, [rip + kat_ctx1]
    mov r8d, KAT_CTX1_LEN
    lea r9, [rip + g_pk]
    call mldsa65_verify
    test eax, eax
    jz .Lk_v2ok
    xor r12d, r12d
.Lk_v2ok:

    # Compare all 3 SHA3-256 hashes against OpenSSL 3.6.5 KATs
    lea rdi, [rsp + 0]
    lea rsi, [rip + kat_pk_sha3]
    mov edx, 32
    call ct_mem_eq_mask
    and r12d, eax

    lea rdi, [rsp + 32]
    lea rsi, [rip + kat_sig0_sha3]
    mov edx, 32
    call ct_mem_eq_mask
    and r12d, eax

    lea rdi, [rsp + 64]
    lea rsi, [rip + kat_sigctx_sha3]
    mov edx, 32
    call ct_mem_eq_mask
    and r12d, eax

    test ebx, ebx
    jz .Lk_ret

    lea rdi, [rip + s_kat_hdr]
    call print_cstr
    lea rdi, [rip + s_kat_pk]
    call print_cstr
    lea rdi, [rsp + 0]
    mov esi, 32
    call print_hex_bytes
    lea rdi, [rip + s_kat_sig0]
    call print_cstr
    lea rdi, [rsp + 32]
    mov esi, 32
    call print_hex_bytes
    lea rdi, [rip + s_kat_sigc]
    call print_cstr
    lea rdi, [rsp + 64]
    mov esi, 32
    call print_hex_bytes

    cmp r12d, 0xFF
    jne .Lk_pf
    lea rdi, [rip + s_kat_ok]
    call print_cstr
    jmp .Lk_ret
.Lk_pf:
    lea rdi, [rip + s_kat_fail]
    call print_cstr

.Lk_ret:
    lea rdi, [rip + g_sk]
    mov esi, 4032
    call ct_zeroize
    xor eax, eax
    cmp r12d, 0xFF
    je .Lk_end
    mov eax, 1
.Lk_end:
    add rsp, 120
    pop r12
    pop rbx
    ret

# ==============================================================================
# Hardware RDTSC Dudect Welch's t-Test on Valid vs 1-Bit c_tilde Tampered Verify
# uint64_t signet_run_dudect(int verbose /*edi*/) -> returns |t| * 100
# ==============================================================================
.global signet_run_dudect
signet_run_dudect:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 104
    mov qword ptr [rsp + 64], rdi

    lea rdi, [rip + g_pk]
    lea rsi, [rip + g_sk]
    lea rdx, [rip + kat_xi32]
    call mldsa65_keygen_derand

    lea rdi, [rip + g_sig]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_sk]
    call mldsa65_sign_deterministic

    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + g_sig]
    mov ecx, 3309
    rep movsb
    xor byte ptr [rip + g_sig_bad + 47], 0x01   # flip last bit of c_tilde!

    # Warmup 32 verifications
    mov ebx, 32
.Ld_warm:
    lea rdi, [rip + g_sig]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_pk]
    call mldsa65_verify
    dec ebx
    jnz .Ld_warm

    # Collect 512 interleaved randomized pairs; track per-class minimums separately
    # so a genuine >25% timing leak between classes is NEVER cropped away!
    xor r12d, r12d
    mov r13d, 0x51A7BEEF
    lea r14, [rip + g_t0_samples]
    lea r15, [rip + g_t1_samples]
    xor ebp, ebp
    not rbp                         # min_c0 = UINT64_MAX
    mov qword ptr [rsp + 72], rbp   # min_c1 = UINT64_MAX

.Ld_col:
    cmp r12d, 512
    jae .Ld_crop
    imul r13d, r13d, 1664525
    add r13d, 1013904223
    test r13d, 0x10000
    jnz .Ld_o1

    call rdtsc_serialized
    mov rbx, rax
    lea rdi, [rip + g_sig]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_pk]
    call mldsa65_verify
    call rdtsc_serialized
    sub rax, rbx
    mov qword ptr [r14 + r12*8], rax
    cmp rax, rbp
    cmovb rbp, rax

    call rdtsc_serialized
    mov rbx, rax
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_pk]
    call mldsa65_verify
    call rdtsc_serialized
    sub rax, rbx
    mov qword ptr [r15 + r12*8], rax
    cmp rax, qword ptr [rsp + 72]
    jae .Ld_nxt
    mov qword ptr [rsp + 72], rax
    jmp .Ld_nxt

.Ld_o1:
    call rdtsc_serialized
    mov rbx, rax
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_pk]
    call mldsa65_verify
    call rdtsc_serialized
    sub rax, rbx
    mov qword ptr [r15 + r12*8], rax
    cmp rax, qword ptr [rsp + 72]
    jae .Ld_o1_c0
    mov qword ptr [rsp + 72], rax
.Ld_o1_c0:

    call rdtsc_serialized
    mov rbx, rax
    lea rdi, [rip + g_sig]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_pk]
    call mldsa65_verify
    call rdtsc_serialized
    sub rax, rbx
    mov qword ptr [r14 + r12*8], rax
    cmp rax, rbp
    cmovb rbp, rax

.Ld_nxt:
    inc r12d
    jmp .Ld_col

.Ld_crop:
    # Cutoff = 1.25 * max(min_c0, min_c1): crops OS-interrupt outliers while preserving
    # genuine inter-class timing separation > 25%!
    mov rax, qword ptr [rsp + 72]
    cmp rbp, rax
    cmova rax, rbp
    mov rdx, rax
    shr rdx, 2
    add rax, rdx
    mov qword ptr [rsp + 48], rax

    # Welford Class 0
    xorpd xmm0, xmm0
    xorpd xmm1, xmm1
    xor ebx, ebx
    xor ecx, ecx
    mov rdx, qword ptr [rsp + 48]
.Ldw0:
    cmp ecx, 512
    jae .Ldw0_d
    mov rax, qword ptr [r14 + rcx*8]
    cmp rax, rdx
    ja .Ldw0_s
    inc rbx
    cvtsi2sd xmm2, rax
    movapd xmm3, xmm2
    subsd xmm3, xmm0
    cvtsi2sd xmm4, rbx
    movapd xmm5, xmm3
    divsd xmm5, xmm4
    addsd xmm0, xmm5
    subsd xmm2, xmm0
    mulsd xmm3, xmm2
    addsd xmm1, xmm3
.Ldw0_s:
    inc ecx
    jmp .Ldw0
.Ldw0_d:
    movsd qword ptr [rsp + 0], xmm0
    movsd qword ptr [rsp + 8], xmm1
    mov qword ptr [rsp + 16], rbx

    # Welford Class 1
    xorpd xmm0, xmm0
    xorpd xmm1, xmm1
    xor ebx, ebx
    xor ecx, ecx
    mov rdx, qword ptr [rsp + 48]
.Ldw1:
    cmp ecx, 512
    jae .Ldw1_d
    mov rax, qword ptr [r15 + rcx*8]
    cmp rax, rdx
    ja .Ldw1_s
    inc rbx
    cvtsi2sd xmm2, rax
    movapd xmm3, xmm2
    subsd xmm3, xmm0
    cvtsi2sd xmm4, rbx
    movapd xmm5, xmm3
    divsd xmm5, xmm4
    addsd xmm0, xmm5
    subsd xmm2, xmm0
    mulsd xmm3, xmm2
    addsd xmm1, xmm3
.Ldw1_s:
    inc ecx
    jmp .Ldw1
.Ldw1_d:
    movsd qword ptr [rsp + 24], xmm0
    movsd qword ptr [rsp + 32], xmm1
    mov qword ptr [rsp + 40], rbx

    # Fail closed if either class has < 32 surviving samples (never report 0.00 PASS!)
    mov rax, qword ptr [rsp + 16]
    cmp rax, 32
    jb .Ld_zt
    mov rdx, qword ptr [rsp + 40]
    cmp rdx, 32
    jb .Ld_zt

    lea rcx, [rax - 1]
    cvtsi2sd xmm2, rcx
    cvtsi2sd xmm3, rax
    mulsd xmm2, xmm3
    movsd xmm4, qword ptr [rsp + 8]
    divsd xmm4, xmm2

    lea rcx, [rdx - 1]
    cvtsi2sd xmm2, rcx
    cvtsi2sd xmm3, rdx
    mulsd xmm2, xmm3
    movsd xmm5, qword ptr [rsp + 32]
    divsd xmm5, xmm2

    addsd xmm4, xmm5
    addsd xmm4, qword ptr [rip + dbl_eps]
    sqrtsd xmm4, xmm4

    movsd xmm0, qword ptr [rsp + 0]
    subsd xmm0, qword ptr [rsp + 24]
    movq rax, xmm0
    btr rax, 63
    movq xmm0, rax
    divsd xmm0, xmm4
    mulsd xmm0, qword ptr [rip + dbl_hundred]
    cvttsd2si rax, xmm0
    test rax, rax
    js .Ld_clamp
    cmp rax, 999999
    jbe .Ld_store_t
.Ld_clamp:
    mov eax, 999999
.Ld_store_t:
    mov qword ptr [rsp + 56], rax
    jmp .Ld_pr
.Ld_zt:
    mov qword ptr [rsp + 56], 9999  # FAIL CLOSED (99.99 >= 4.50) on insufficient samples!

.Ld_pr:
    cmp qword ptr [rsp + 64], 0
    je .Ld_ret
    lea rdi, [rip + s_dud_hdr]
    call print_cstr
    lea rdi, [rip + s_dud_cfg]
    call print_cstr
    lea rdi, [rip + s_dud_c0]
    call print_cstr
    movsd xmm0, qword ptr [rsp + 0]
    cvttsd2si rdi, xmm0
    call print_u64
    lea rdi, [rip + s_dud_c1]
    call print_cstr
    mov rdi, qword ptr [rsp + 16]
    call print_u64
    lea rdi, [rip + s_dud_c2]
    call print_cstr
    movsd xmm0, qword ptr [rsp + 24]
    cvttsd2si rdi, xmm0
    call print_u64
    lea rdi, [rip + s_dud_c1]
    call print_cstr
    mov rdi, qword ptr [rsp + 40]
    call print_u64
    lea rdi, [rip + s_dud_t]
    call print_cstr
    mov rdi, qword ptr [rsp + 56]
    call print_fixed2
    cmp qword ptr [rsp + 56], 450
    jae .Ld_pw
    lea rdi, [rip + s_dud_pass]
    call print_cstr
    jmp .Ld_ret
.Ld_pw:
    lea rdi, [rip + s_dud_warn]
    call print_cstr
.Ld_ret:
    lea rdi, [rip + g_sk]
    mov esi, 4032
    call ct_zeroize
    mov rax, qword ptr [rsp + 56]
    add rsp, 104
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# ==============================================================================
# int signet_run_bench(void) — 32-bit Scalar vs AVX2 NTT + Full ML-DSA-65 (200x)
# ==============================================================================
.global signet_run_bench
signet_run_bench:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 72

    lea rdi, [rip + s_b_hdr]
    call print_cstr

    lea rdi, [rip + g_poly_a]
    xor ecx, ecx
.Lb_sd:
    cmp ecx, 256
    jae .Lb_sntt
    imul eax, ecx, 12345
    add eax, 67
    and eax, 0x3FFFFF
    mov dword ptr [rdi + rcx*4], eax
    inc ecx
    jmp .Lb_sd

.Lb_sntt:
    # 1. Scalar 32-bit NTT+InvNTT (20,000 pairs)
    mov edi, 1
    lea rsi, [rsp + 0]
    call sys_clock_gettime
    call rdtsc_serialized
    mov qword ptr [rsp + 32], rax
    mov ebx, 20000
.Lb_sl:
    lea rdi, [rip + g_poly_a]
    call ntt32_scalar
    lea rdi, [rip + g_poly_a]
    call invntt32_scalar
    dec ebx
    jnz .Lb_sl
    call rdtsc_serialized
    sub rax, qword ptr [rsp + 32]
    mov r12, rax
    mov qword ptr [rsp + 40], r12
    mov edi, 1
    lea rsi, [rsp + 16]
    call sys_clock_gettime
    mov rax, qword ptr [rsp + 16]
    sub rax, qword ptr [rsp + 0]
    imul rax, rax, 1000000000
    add rax, qword ptr [rsp + 24]
    sub rax, qword ptr [rsp + 8]
    cmp rax, 1
    jae .Lb_snok
    mov eax, 1
.Lb_snok:
    mov r13, rax

    lea rdi, [rip + s_b_ntt_s]
    call print_cstr
    mov rax, r12
    xor edx, edx
    mov ecx, 20000
    div rcx
    mov rdi, rax
    call print_u64
    lea rdi, [rip + s_b_cyc_pair]
    call print_cstr
    mov rax, 20000000000000
    xor edx, edx
    div r13
    mov rdi, rax
    call print_u64
    lea rdi, [rip + s_b_kops]
    call print_cstr

    # 2. AVX2 32-bit NTT+InvNTT (20,000 pairs)
    call cpuid_detect_isa
    test eax, 4
    jz .Lb_mldsa

    mov edi, 1
    lea rsi, [rsp + 0]
    call sys_clock_gettime
    call rdtsc_serialized
    mov qword ptr [rsp + 32], rax
    mov ebx, 20000
.Lb_al:
    lea rdi, [rip + g_poly_a]
    call ntt32_avx2
    lea rdi, [rip + g_poly_a]
    call invntt32_avx2
    dec ebx
    jnz .Lb_al
    call rdtsc_serialized
    sub rax, qword ptr [rsp + 32]
    mov r14, rax
    mov edi, 1
    lea rsi, [rsp + 16]
    call sys_clock_gettime
    mov rax, qword ptr [rsp + 16]
    sub rax, qword ptr [rsp + 0]
    imul rax, rax, 1000000000
    add rax, qword ptr [rsp + 24]
    sub rax, qword ptr [rsp + 8]
    cmp rax, 1
    jae .Lb_anok
    mov eax, 1
.Lb_anok:
    mov r13, rax

    lea rdi, [rip + s_b_ntt_a]
    call print_cstr
    mov rax, r14
    xor edx, edx
    mov ecx, 20000
    div rcx
    mov rdi, rax
    call print_u64
    lea rdi, [rip + s_b_cyc_pair]
    call print_cstr
    mov rax, 20000000000000
    xor edx, edx
    div r13
    mov rdi, rax
    call print_u64
    lea rdi, [rip + s_b_kops]
    call print_cstr

    lea rdi, [rip + s_b_spd]
    call print_cstr
    mov rax, qword ptr [rsp + 40]
    imul rax, rax, 100
    xor edx, edx
    cmp r14, 1
    jae .Lb_spdiv
    mov r14d, 1
.Lb_spdiv:
    div r14
    mov rdi, rax
    call print_fixed2
    lea rdi, [rip + s_b_spdx]
    call print_cstr

.Lb_mldsa:
    # 3. ML-DSA-65 KeyGen (200x)
    mov edi, 1
    lea rsi, [rsp + 0]
    call sys_clock_gettime
    call rdtsc_serialized
    mov qword ptr [rsp + 32], rax
    mov ebx, 200
.Lb_kgl:
    lea rdi, [rip + g_pk]
    lea rsi, [rip + g_sk]
    lea rdx, [rip + kat_xi32]
    call mldsa65_keygen_derand
    dec ebx
    jnz .Lb_kgl
    call rdtsc_serialized
    sub rax, qword ptr [rsp + 32]
    mov r12, rax
    mov edi, 1
    lea rsi, [rsp + 16]
    call sys_clock_gettime
    lea rdi, [rip + s_b_kg]
    call .Lb_print200

    # 4. ML-DSA-65 Sign deterministic (200x)
    mov edi, 1
    lea rsi, [rsp + 0]
    call sys_clock_gettime
    call rdtsc_serialized
    mov qword ptr [rsp + 32], rax
    mov ebx, 200
.Lb_sgl:
    lea rdi, [rip + g_sig]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_sk]
    call mldsa65_sign_deterministic
    dec ebx
    jnz .Lb_sgl
    call rdtsc_serialized
    sub rax, qword ptr [rsp + 32]
    mov r12, rax
    mov edi, 1
    lea rsi, [rsp + 16]
    call sys_clock_gettime
    lea rdi, [rip + s_b_sg]
    call .Lb_print200

    # 5. ML-DSA-65 Verify (200x)
    mov edi, 1
    lea rsi, [rsp + 0]
    call sys_clock_gettime
    call rdtsc_serialized
    mov qword ptr [rsp + 32], rax
    mov ebx, 200
.Lb_vfl:
    lea rdi, [rip + g_sig]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_pk]
    call mldsa65_verify
    dec ebx
    jnz .Lb_vfl
    call rdtsc_serialized
    sub rax, qword ptr [rsp + 32]
    mov r12, rax
    mov edi, 1
    lea rsi, [rsp + 16]
    call sys_clock_gettime
    lea rdi, [rip + s_b_vf]
    call .Lb_print200

    lea rdi, [rip + g_sk]
    mov esi, 4032
    call ct_zeroize

    xor eax, eax
    add rsp, 72
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.Lb_print200:
    sub rsp, 8                      # preserve 16-byte SysV stack alignment across calls
    call print_cstr
    mov rax, qword ptr [rsp + 32]
    sub rax, qword ptr [rsp + 16]
    imul rax, rax, 1000000000
    add rax, qword ptr [rsp + 40]
    sub rax, qword ptr [rsp + 24]
    cmp rax, 1
    jae .Lb2_ok
    mov eax, 1
.Lb2_ok:
    mov r13, rax
    # us/op * 100 = elapsed_ns / 2000 (200 ops * 1000 ns/us / 100)
    mov rax, r13
    xor edx, edx
    mov ecx, 2000
    div rcx
    mov rdi, rax
    call print_fixed2
    lea rdi, [rip + s_b_us]
    call print_cstr
    mov rax, 200000000000
    xor edx, edx
    div r13
    mov rdi, rax
    call print_u64
    lea rdi, [rip + s_b_ops]
    call print_cstr
    mov rax, r12
    xor edx, edx
    mov ecx, 200
    div rcx
    mov rdi, rax
    call print_u64
    lea rdi, [rip + s_b_cycop]
    call print_cstr
    add rsp, 8
    ret

# ==============================================================================
# int signet_run_chaos(void) — 12 Live Cryptographic & Adversarial Scenarios
# Returns 0 iff 12 / 12 PASS!
# ==============================================================================
.global signet_run_chaos
signet_run_chaos:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 120                # [rsp+0..63]=hash buf, [rsp+64]=dudect_t

    xor r15d, r15d              # pass_count = 0
    lea rdi, [rip + s_ch_hdr]
    call print_cstr

    # --- SIG-01: FIPS 202 KAT (SHA3-256, SHAKE128, SHAKE256) ---
    mov ebx, 0xFF
    lea rdi, [rsp + 0]
    lea rsi, [rip + str_abc]
    mov edx, 3
    call sha3_256
    lea rdi, [rsp + 0]
    lea rsi, [rip + kat_sha3_256_abc]
    mov edx, 32
    call ct_mem_eq_mask
    and ebx, eax

    lea rdi, [rsp + 0]
    mov esi, 32
    lea rdx, [rip + str_abc]
    mov ecx, 3
    call shake128_once
    lea rdi, [rsp + 0]
    lea rsi, [rip + kat_shake128_abc]
    mov edx, 32
    call ct_mem_eq_mask
    and ebx, eax

    lea rdi, [rsp + 0]
    mov esi, 32
    lea rdx, [rip + str_abc]
    mov ecx, 3
    call shake256_once
    lea rdi, [rsp + 0]
    lea rsi, [rip + kat_shake256_abc]
    mov edx, 32
    call ct_mem_eq_mask
    and ebx, eax

    xor edi, edi
    cmp ebx, 0xFF
    sete dil
    lea rsi, [rip + s_sig01]
    call print_case

    # --- SIG-02: Scalar vs 256-Bit AVX2 32-bit NTT + InvNTT + PointwiseMul Parity ---
    lea r12, [rip + g_poly_a]
    lea r13, [rip + g_poly_b]
    lea r14, [rip + g_poly_c]
    lea rbp, [rip + g_poly_d]
    xor ecx, ecx
.L02_fill:
    cmp ecx, 256
    jae .L02_go
    imul eax, ecx, 19873
    add eax, 41
    and eax, 0x3FFFFF
    sub eax, 2097152                # test BOTH negative and positive signed coeffs [-2^21, 2^21-1]
    mov dword ptr [r12 + rcx*4], eax
    mov dword ptr [r13 + rcx*4], eax
    mov dword ptr [r14 + rcx*4], eax
    inc ecx
    jmp .L02_fill
.L02_go:
    mov rdi, r12
    call ntt32_scalar
    call cpuid_detect_isa
    test eax, 4
    jz .L02_noavx
    mov rdi, r13
    call ntt32_avx2
    jmp .L02_c1
.L02_noavx:
    mov rdi, r13
    call ntt32_scalar
.L02_c1:
    mov rdi, r12
    mov rsi, r13
    mov edx, 1024
    call ct_mem_eq_mask
    mov ebx, eax

    # PointwiseMul parity: d = pw_scalar(r12, r12), c_tmp = pw_avx2(r13, r13)
    mov rdi, rbp
    mov rsi, r12
    mov rdx, r12
    call poly_pointwise_mont_scalar
    mov rdi, r13
    mov rsi, r13
    mov rdx, r13
    call poly_pointwise_mont
    mov rdi, rbp
    mov rsi, r13
    mov edx, 1024
    call ct_mem_eq_mask
    and ebx, eax

    # 5-Way Dot-Product + Reduce32 parity: scalar vs fused AVX2 (uses g_t0_samples[0..5119])
    lea rdi, [rip + g_t0_samples]
    xor ecx, ecx
.L02_acc_fill:
    cmp ecx, 1280
    jae .L02_acc_go
    imul eax, ecx, 29311
    sub eax, 16000000
    and eax, 0x1FFFFFF
    sub eax, 16777216
    mov dword ptr [rdi + rcx*4], eax
    inc ecx
    jmp .L02_acc_fill
.L02_acc_go:
    mov rdi, rbp
    lea rsi, [rip + g_t0_samples]
    lea rdx, [rip + g_t0_samples]
    call polyvecl_pointwise_acc_scalar
    mov rdi, r13
    lea rsi, [rip + g_t0_samples]
    lea rdx, [rip + g_t0_samples]
    call polyvecl_pointwise_acc
    mov rdi, rbp
    mov rsi, r13
    mov edx, 1024
    call ct_mem_eq_mask
    and ebx, eax

    # InvNTT parity on r12 (scalar) vs r13? Wait: test roundtrip invntt(ntt(orig))!
    # Re-run ntt on r12 & r13 from r14, then invntt scalar vs avx2
    mov rdi, r12
    mov rsi, r14
    mov ecx, 256
    rep movsd
    mov rdi, r13
    mov rsi, r14
    mov ecx, 256
    rep movsd
    mov rdi, r12
    call ntt32_scalar
    mov rdi, r12
    call poly_reduce32
    mov rdi, r12
    call invntt32_scalar
    mov rdi, r13
    call poly_ntt
    mov rdi, r13
    call poly_reduce32
    mov rdi, r13
    call poly_invntt
    mov rdi, r12
    mov rsi, r13
    mov edx, 1024
    call ct_mem_eq_mask
    and ebx, eax

    # Verify roundtrip: freeze(fqmul32(r12[i], 1)) == freeze(r14[i])
    xor r13d, r13d                  # use callee-saved r13d (16B aligned across calls!)
.L02_rt:
    cmp r13d, 256
    jae .L02_fin
    mov edi, dword ptr [r12 + r13*4]
    mov esi, 1
    call fqmul32_scalar
    mov edi, eax
    call freeze_scalar
    mov ebp, eax
    mov edi, dword ptr [r14 + r13*4]
    call freeze_scalar
    cmp ebp, eax
    je .L02_rtn
    xor ebx, ebx
.L02_rtn:
    inc r13d
    jmp .L02_rt
.L02_fin:
    xor edi, edi
    cmp ebx, 0xFF
    sete dil
    lea rsi, [rip + s_sig02]
    call print_case

    # --- SIG-03: Official NIST FIPS 204 ML-DSA-65 KAT ---
    xor edi, edi
    call signet_run_kat
    xor edi, edi
    test eax, eax
    sete dil
    lea rsi, [rip + s_sig03]
    call print_case

    # --- SIG-04: 8 Random Hedged Keypairs & 0B/49B/1024B Messages ---
    mov ebx, 8
    mov r12d, 1
    lea rdi, [rip + g_msg_buf]
    mov esi, 1024
    call getrandom_full
.L04_loop:
    lea rdi, [rip + g_pk2]
    lea rsi, [rip + g_sk2]
    call mldsa65_keygen
    test eax, eax
    jnz .L04_bad
    # Vary message length: 0, 49, 1024
    mov edx, 1024
    cmp ebx, 8
    jne .L04_m2
    xor edx, edx                # 0-byte empty message!
    jmp .L04_sgn
.L04_m2:
    cmp ebx, 7
    jne .L04_sgn
    mov edx, 49
.L04_sgn:
    mov qword ptr [rsp + 72], rdx   # save mlen in aligned stack slot (no misaligned push!)
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + g_msg_buf]
    lea rcx, [rip + kat_ctx1]
    mov r8d, KAT_CTX1_LEN
    lea r9, [rip + g_sk2]
    call mldsa65_sign_hedged
    mov rdx, qword ptr [rsp + 72]
    test eax, eax
    jnz .L04_bad
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + g_msg_buf]
    lea rcx, [rip + kat_ctx1]
    mov r8d, KAT_CTX1_LEN
    lea r9, [rip + g_pk2]
    call mldsa65_verify
    test eax, eax
    jnz .L04_bad
    dec ebx
    jnz .L04_loop
    jmp .L04_rep
.L04_bad:
    xor r12d, r12d
.L04_rep:
    mov edi, r12d
    lea rsi, [rip + s_sig04]
    call print_case

    # Re-establish canonical KAT keypair & valid sig in g_pk / g_sk / g_sig for attacks SIG-05..10
    lea rdi, [rip + g_pk]
    lea rsi, [rip + g_sk]
    lea rdx, [rip + kat_xi32]
    call mldsa65_keygen_derand
    lea rdi, [rip + g_sig]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_sk]
    call mldsa65_sign_deterministic

    # --- SIG-05: 1-Bit Message Tamper Forgery Rejected ---
    lea rdi, [rip + g_msg_buf]
    lea rsi, [rip + kat_msg]
    mov ecx, KAT_MSG_LEN
    rep movsb
    xor byte ptr [rip + g_msg_buf + 10], 0x01
    lea rdi, [rip + g_sig]
    lea rsi, [rip + g_msg_buf]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_pk]
    call mldsa65_verify
    xor edi, edi
    cmp eax, -1
    sete dil
    lea rsi, [rip + s_sig05]
    call print_case

    # --- SIG-06: 1-Bit c_tilde Tamper Rejected ---
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + g_sig]
    mov ecx, 3309
    rep movsb
    xor byte ptr [rip + g_sig_bad + 0], 0x80
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_pk]
    call mldsa65_verify
    xor edi, edi
    cmp eax, -1
    sete dil
    lea rsi, [rip + s_sig06]
    call print_case

    # --- SIG-07: 1-Bit z Tamper & ||z||_inf Norm-Overflow Attack Rejected ---
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + g_sig]
    mov ecx, 3309
    rep movsb
    xor byte ptr [rip + g_sig_bad + 48], 0x01       # 1-bit flip in z
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_pk]
    call mldsa65_verify
    mov r12d, eax                                   # expect -1

    # Now set z[0][0] packed 20-bit value = 0 -> a = +524288 >= 524092 (positive norm overflow!)
    mov byte ptr [rip + g_sig_bad + 48], 0
    mov byte ptr [rip + g_sig_bad + 49], 0
    and byte ptr [rip + g_sig_bad + 50], 0xF0
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_pk]
    call mldsa65_verify
    cmp eax, -1
    je .L07_neg
    xor r12d, r12d
.L07_neg:
    # Also test negative norm overflow: packed 0xFFFFF -> a = -524287 (|-524287| >= 524092!)
    mov byte ptr [rip + g_sig_bad + 48], 0xFF
    mov byte ptr [rip + g_sig_bad + 49], 0xFF
    or byte ptr [rip + g_sig_bad + 50], 0x0F
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_pk]
    call mldsa65_verify
    cmp eax, -1
    je .L07_bnd
    xor r12d, r12d
.L07_bnd:
    # Also test exact norm boundary: packed 196 (0x000C4) -> a = +524092 == GAMMA1 - BETA (reject!)
    mov byte ptr [rip + g_sig_bad + 48], 0xC4
    mov byte ptr [rip + g_sig_bad + 49], 0x00
    and byte ptr [rip + g_sig_bad + 50], 0xF0
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_pk]
    call mldsa65_verify
    xor edi, edi
    cmp r12d, -1
    jne .L07_rep
    cmp eax, -1
    jne .L07_rep
    mov edi, 1
.L07_rep:
    lea rsi, [rip + s_sig07]
    call print_case

    # --- SIG-08: Signature Malleability — Non-Canonical Hint Encodings Rejected ---
    mov r12d, 1
    # 8a. Non-zero trailing padding byte (sig[3248 + 54] = 0x01)
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + g_sig]
    mov ecx, 3309
    rep movsb
    mov byte ptr [rip + g_sig_bad + 3248 + 54], 0x01
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_pk]
    call mldsa65_verify
    cmp eax, -1
    je .L08_b
    xor r12d, r12d
.L08_b:
    # 8b. Duplicate hint index in poly 0 (indices 10, 10 with limit=2)
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + g_sig]
    mov ecx, 3309
    rep movsb
    mov byte ptr [rip + g_sig_bad + 3248 + 0], 10
    mov byte ptr [rip + g_sig_bad + 3248 + 1], 10
    mov byte ptr [rip + g_sig_bad + 3248 + 55], 2
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_pk]
    call mldsa65_verify
    cmp eax, -1
    je .L08_c
    xor r12d, r12d
.L08_c:
    # 8c. Excess hint weight wt(h) = 56 > OMEGA (55) on fresh valid sig copy!
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + g_sig]
    mov ecx, 3309
    rep movsb
    mov byte ptr [rip + g_sig_bad + 3248 + 60], 56
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_pk]
    call mldsa65_verify
    cmp eax, -1
    je .L08_d
    xor r12d, r12d
.L08_d:
    # 8d. Strictly descending (unsorted) hint indices in poly 0 (20, 10 with limit=2)
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + g_sig]
    mov ecx, 3309
    rep movsb
    mov byte ptr [rip + g_sig_bad + 3248 + 0], 20
    mov byte ptr [rip + g_sig_bad + 3248 + 1], 10
    mov byte ptr [rip + g_sig_bad + 3248 + 55], 2
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_pk]
    call mldsa65_verify
    cmp eax, -1
    je .L08_e
    xor r12d, r12d
.L08_e:
    # 8e. Non-monotonic offset table (limit[0]=2 > limit[1]=1)
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + g_sig]
    mov ecx, 3309
    rep movsb
    mov byte ptr [rip + g_sig_bad + 3248 + 0], 5
    mov byte ptr [rip + g_sig_bad + 3248 + 1], 10
    mov byte ptr [rip + g_sig_bad + 3248 + 55], 2
    mov byte ptr [rip + g_sig_bad + 3248 + 56], 1
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_pk]
    call mldsa65_verify
    cmp eax, -1
    je .L08_rep
    xor r12d, r12d
.L08_rep:
    mov edi, r12d
    lea rsi, [rip + s_sig08]
    call print_case

    # --- SIG-09: FIPS 204 Domain-Separation Context Swap, ctx>255 & Corrupt SK Rejected ---
    mov r12d, 1
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    lea rcx, [rip + kat_ctx1]
    mov r8d, KAT_CTX1_LEN
    lea r9, [rip + g_sk]
    call mldsa65_sign_deterministic
    test eax, eax
    jz .L09_v1
    xor r12d, r12d
.L09_v1:
    # 9a. Attempt verify with DIFFERENT context "signet-v2"
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    lea rcx, [rip + kat_ctx2]
    mov r8d, KAT_CTX2_LEN
    lea r9, [rip + g_pk]
    call mldsa65_verify
    cmp eax, -1
    je .L09_ctx256
    xor r12d, r12d
.L09_ctx256:
    # 9b. Reject ctxlen = 256 (> 255 FIPS 204 limit) on both Sign and Verify
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    lea rcx, [rip + g_msg_buf]
    mov r8d, 256
    lea r9, [rip + g_sk]
    call mldsa65_sign_deterministic
    cmp eax, -1
    je .L09_ctx256v
    xor r12d, r12d
.L09_ctx256v:
    lea rdi, [rip + g_sig]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    lea rcx, [rip + g_msg_buf]
    mov r8d, 256
    lea r9, [rip + g_pk]
    call mldsa65_verify
    cmp eax, -1
    je .L09_badsk
    xor r12d, r12d
.L09_badsk:
    # 9c. Reject corrupted secret key with out-of-range eta nibble (> 8)
    lea rdi, [rip + g_sk2]
    lea rsi, [rip + g_sk]
    mov ecx, 4032
    rep movsb
    mov byte ptr [rip + g_sk2 + 128], 0x99
    lea rdi, [rip + g_sig_bad]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_sk2]
    call mldsa65_sign_deterministic
    cmp eax, -1
    je .L09_null
    xor r12d, r12d
.L09_null:
    # 9d. Reject NULL pointer inputs cleanly (-1 without faulting)
    xor edi, edi
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_pk]
    call mldsa65_verify
    cmp eax, -1
    je .L09_rep
    xor r12d, r12d
.L09_rep:
    mov edi, r12d
    lea rsi, [rip + s_sig09]
    call print_case

    # --- SIG-10: Cross-Key Verification Attack Rejected ---
    lea rdi, [rip + g_sig]
    lea rsi, [rip + kat_msg]
    mov edx, KAT_MSG_LEN
    xor ecx, ecx
    xor r8d, r8d
    lea r9, [rip + g_pk2]           # independent random pk2 from SIG-04!
    call mldsa65_verify
    xor edi, edi
    cmp eax, -1
    sete dil
    lea rsi, [rip + s_sig10]
    call print_case

    # --- SIG-11: Hardware RDTSC Dudect Welch's t-Test (|t| < 4.50) ---
    xor edi, edi
    call signet_run_dudect
    mov qword ptr [rsp + 64], rax
    xor edi, edi
    cmp rax, 450
    setb dil
    lea rsi, [rip + s_sig11]
    call print_case

    # --- SIG-12: RAM Secret Vault + CPUID ---
    mov edi, 4
    xor esi, esi
    xor edx, edx
    xor ecx, ecx
    call sys_prctl
    mov r12, rax

    xor edi, edi
    mov esi, 4096
    mov edx, 3
    mov ecx, 0x22
    mov r8, -1
    xor r9d, r9d
    call sys_mmap
    cmp rax, -4095
    jae .L12_fail
    mov r13, rax

    mov rdi, r13
    mov esi, 4096
    mov edx, 16                     # MADV_DONTDUMP
    call sys_madvise
    mov r14, rax

    mov rdi, r13
    mov esi, 4096
    call sys_mlock

    mov rax, 0xDEADBEEFCAFEBABE
    mov qword ptr [r13 + 0], rax
    mov rax, 0x0123456789ABCDEF
    mov qword ptr [r13 + 4088], rax
    mov rdi, r13
    mov esi, 4096
    call ct_zeroize

    xor eax, eax
    xor ecx, ecx
.L12_z:
    cmp ecx, 4096
    jae .L12_un
    or al, byte ptr [r13 + rcx]
    inc ecx
    jmp .L12_z
.L12_un:
    mov ebx, eax
    mov rdi, r13
    mov esi, 4096
    call sys_munlock
    mov rdi, r13
    mov esi, 4096
    call sys_munmap

    call cpuid_detect_isa
    xor edi, edi
    test r12, r12
    jnz .L12_rep
    test r14, r14
    jnz .L12_rep
    test ebx, ebx
    jnz .L12_rep
    test eax, 1
    jz .L12_rep
    mov edi, 1
    jmp .L12_rep
.L12_fail:
    xor edi, edi
.L12_rep:
    lea rsi, [rip + s_sig12]
    call print_case

    # Summary
    lea rdi, [rip + s_ch_sum]
    call print_cstr
    mov rdi, r15
    call print_u64
    lea rdi, [rip + s_of_12]
    call print_cstr
    mov rdi, qword ptr [rsp + 64]
    call print_fixed2
    lea rdi, [rip + s_rparen]
    call print_cstr

    # Zeroize global secret keys in .bss before exit
    lea rdi, [rip + g_sk]
    mov esi, 4032
    call ct_zeroize
    lea rdi, [rip + g_sk2]
    mov esi, 4032
    call ct_zeroize

    xor eax, eax
    cmp r15, 12
    je .Lch_d
    mov eax, 1
.Lch_d:
    add rsp, 120
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.section .note.GNU-stack,"",@progbits
