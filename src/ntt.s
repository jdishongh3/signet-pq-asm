.intel_syntax noprefix

# ==============================================================================
# src/ntt.s — Dual-ISA Scalar & All-8-Layer 256-Bit AVX2 32-Bit Montgomery NTT
#             over Z_8380417[X]/(X^256 + 1) for NIST FIPS 204 ML-DSA-65
# ==============================================================================
# Constants:
#   Q     = 8380417  (2^23 - 2^13 + 1 = 0x7FE001)
#   QINV  = 58728449 (Q * QINV === 1 mod 2^32)
#   F_INV = 41978    (R^2 / 256 mod Q for InvNTT scaling)
#
# Both Scalar and 256-bit AVX2 NTT / InvNTT / PointwiseMul produce BIT-FOR-BIT
# IDENTICAL int32_t outputs across all 256 polynomial coefficients!
# ZERO variable-time div/idiv instructions.
# ==============================================================================

.section .rodata
.balign 32
vec_q:      .fill 8, 4, 8380417
vec_qinv:   .fill 8, 4, 58728449
vec_finv:   .fill 8, 4, 41978
vec_r32b:   .fill 8, 4, 4194304     # 1 << 22 for reduce32

.global mldsa_zetas
.balign 32
mldsa_zetas:
    .long 0, 25847, -2608894, -518909, 237124, -777960, -876248, 466468
    .long 1826347, 2353451, -359251, -2091905, 3119733, -2884855, 3111497, 2680103
    .long 2725464, 1024112, -1079900, 3585928, -549488, -1119584, 2619752, -2108549
    .long -2118186, -3859737, -1399561, -3277672, 1757237, -19422, 4010497, 280005
    .long 2706023, 95776, 3077325, 3530437, -1661693, -3592148, -2537516, 3915439
    .long -3861115, -3043716, 3574422, -2867647, 3539968, -300467, 2348700, -539299
    .long -1699267, -1643818, 3505694, -3821735, 3507263, -2140649, -1600420, 3699596
    .long 811944, 531354, 954230, 3881043, 3900724, -2556880, 2071892, -2797779
    .long -3930395, -1528703, -3677745, -3041255, -1452451, 3475950, 2176455, -1585221
    .long -1257611, 1939314, -4083598, -1000202, -3190144, -3157330, -3632928, 126922
    .long 3412210, -983419, 2147896, 2715295, -2967645, -3693493, -411027, -2477047
    .long -671102, -1228525, -22981, -1308169, -381987, 1349076, 1852771, -1430430
    .long -3343383, 264944, 508951, 3097992, 44288, -1100098, 904516, 3958618
    .long -3724342, -8578, 1653064, -3249728, 2389356, -210977, 759969, -1316856
    .long 189548, -3553272, 3159746, -1851402, -2409325, -177440, 1315589, 1341330
    .long 1285669, -1584928, -812732, -1439742, -3019102, -3881060, -3628969, 3839961
    .long 2091667, 3407706, 2316500, 3817976, -3342478, 2244091, -2446433, -3562462
    .long 266997, 2434439, -1235728, 3513181, -3520352, -3759364, -1197226, -3193378
    .long 900702, 1859098, 909542, 819034, 495491, -1613174, -43260, -522500
    .long -655327, -3122442, 2031748, 3207046, -3556995, -525098, -768622, -3595838
    .long 342297, 286988, -2437823, 4108315, 3437287, -3342277, 1735879, 203044
    .long 2842341, 2691481, -2590150, 1265009, 4055324, 1247620, 2486353, 1595974
    .long -3767016, 1250494, 2635921, -3548272, -2994039, 1869119, 1903435, -1050970
    .long -1333058, 1237275, -3318210, -1430225, -451100, 1312455, 3306115, -1962642
    .long -1279661, 1917081, -2546312, -1374803, 1500165, 777191, 2235880, 3406031
    .long -542412, -2831860, -1671176, -1846953, -2584293, -3724270, 594136, -3776993
    .long -2013608, 2432395, 2454455, -164721, 1957272, 3369112, 185531, -1207385
    .long -3183426, 162844, 1616392, 3014001, 810149, 1652634, -3694233, -1799107
    .long -3038916, 3523897, 3866901, 269760, 2213111, -975884, 1717735, 472078
    .long -426683, 1723600, -1803090, 1910376, -1667432, -1104333, -260646, -3833893
    .long -2939036, -2235985, -420899, -2286327, 183443, -976891, 1612842, -3545687
    .long -554416, 3919660, -48306, -1362209, 3937738, 1400424, -846154, 1976782
.balign 32
avx2_fwd_z4:
    .long 2706023, 2706023, 2706023, 2706023, 95776, 95776, 95776, 95776
    .long 3077325, 3077325, 3077325, 3077325, 3530437, 3530437, 3530437, 3530437
    .long -1661693, -1661693, -1661693, -1661693, -3592148, -3592148, -3592148, -3592148
    .long -2537516, -2537516, -2537516, -2537516, 3915439, 3915439, 3915439, 3915439
    .long -3861115, -3861115, -3861115, -3861115, -3043716, -3043716, -3043716, -3043716
    .long 3574422, 3574422, 3574422, 3574422, -2867647, -2867647, -2867647, -2867647
    .long 3539968, 3539968, 3539968, 3539968, -300467, -300467, -300467, -300467
    .long 2348700, 2348700, 2348700, 2348700, -539299, -539299, -539299, -539299
    .long -1699267, -1699267, -1699267, -1699267, -1643818, -1643818, -1643818, -1643818
    .long 3505694, 3505694, 3505694, 3505694, -3821735, -3821735, -3821735, -3821735
    .long 3507263, 3507263, 3507263, 3507263, -2140649, -2140649, -2140649, -2140649
    .long -1600420, -1600420, -1600420, -1600420, 3699596, 3699596, 3699596, 3699596
    .long 811944, 811944, 811944, 811944, 531354, 531354, 531354, 531354
    .long 954230, 954230, 954230, 954230, 3881043, 3881043, 3881043, 3881043
    .long 3900724, 3900724, 3900724, 3900724, -2556880, -2556880, -2556880, -2556880
    .long 2071892, 2071892, 2071892, 2071892, -2797779, -2797779, -2797779, -2797779
.balign 32
avx2_fwd_z2:
    .long -3930395, -3930395, -3677745, -3677745, -1528703, -1528703, -3041255, -3041255
    .long -1452451, -1452451, 2176455, 2176455, 3475950, 3475950, -1585221, -1585221
    .long -1257611, -1257611, -4083598, -4083598, 1939314, 1939314, -1000202, -1000202
    .long -3190144, -3190144, -3632928, -3632928, -3157330, -3157330, 126922, 126922
    .long 3412210, 3412210, 2147896, 2147896, -983419, -983419, 2715295, 2715295
    .long -2967645, -2967645, -411027, -411027, -3693493, -3693493, -2477047, -2477047
    .long -671102, -671102, -22981, -22981, -1228525, -1228525, -1308169, -1308169
    .long -381987, -381987, 1852771, 1852771, 1349076, 1349076, -1430430, -1430430
    .long -3343383, -3343383, 508951, 508951, 264944, 264944, 3097992, 3097992
    .long 44288, 44288, 904516, 904516, -1100098, -1100098, 3958618, 3958618
    .long -3724342, -3724342, 1653064, 1653064, -8578, -8578, -3249728, -3249728
    .long 2389356, 2389356, 759969, 759969, -210977, -210977, -1316856, -1316856
    .long 189548, 189548, 3159746, 3159746, -3553272, -3553272, -1851402, -1851402
    .long -2409325, -2409325, 1315589, 1315589, -177440, -177440, 1341330, 1341330
    .long 1285669, 1285669, -812732, -812732, -1584928, -1584928, -1439742, -1439742
    .long -3019102, -3019102, -3628969, -3628969, -3881060, -3881060, 3839961, 3839961
.balign 32
avx2_fwd_z1:
    .long 2091667, 3407706, -3342478, 2244091, 2316500, 3817976, -2446433, -3562462
    .long 266997, 2434439, -3520352, -3759364, -1235728, 3513181, -1197226, -3193378
    .long 900702, 1859098, 495491, -1613174, 909542, 819034, -43260, -522500
    .long -655327, -3122442, -3556995, -525098, 2031748, 3207046, -768622, -3595838
    .long 342297, 286988, 3437287, -3342277, -2437823, 4108315, 1735879, 203044
    .long 2842341, 2691481, 4055324, 1247620, -2590150, 1265009, 2486353, 1595974
    .long -3767016, 1250494, -2994039, 1869119, 2635921, -3548272, 1903435, -1050970
    .long -1333058, 1237275, -451100, 1312455, -3318210, -1430225, 3306115, -1962642
    .long -1279661, 1917081, 1500165, 777191, -2546312, -1374803, 2235880, 3406031
    .long -542412, -2831860, -2584293, -3724270, -1671176, -1846953, 594136, -3776993
    .long -2013608, 2432395, 1957272, 3369112, 2454455, -164721, 185531, -1207385
    .long -3183426, 162844, 810149, 1652634, 1616392, 3014001, -3694233, -1799107
    .long -3038916, 3523897, 2213111, -975884, 3866901, 269760, 1717735, 472078
    .long -426683, 1723600, -1667432, -1104333, -1803090, 1910376, -260646, -3833893
    .long -2939036, -2235985, 183443, -976891, -420899, -2286327, 1612842, -3545687
    .long -554416, 3919660, 3937738, 1400424, -48306, -1362209, -846154, 1976782
.balign 32
avx2_inv_z1:
    .long -1976782, 846154, 1362209, 48306, -1400424, -3937738, -3919660, 554416
    .long 3545687, -1612842, 2286327, 420899, 976891, -183443, 2235985, 2939036
    .long 3833893, 260646, -1910376, 1803090, 1104333, 1667432, -1723600, 426683
    .long -472078, -1717735, -269760, -3866901, 975884, -2213111, -3523897, 3038916
    .long 1799107, 3694233, -3014001, -1616392, -1652634, -810149, -162844, 3183426
    .long 1207385, -185531, 164721, -2454455, -3369112, -1957272, -2432395, 2013608
    .long 3776993, -594136, 1846953, 1671176, 3724270, 2584293, 2831860, 542412
    .long -3406031, -2235880, 1374803, 2546312, -777191, -1500165, -1917081, 1279661
    .long 1962642, -3306115, 1430225, 3318210, -1312455, 451100, -1237275, 1333058
    .long 1050970, -1903435, 3548272, -2635921, -1869119, 2994039, -1250494, 3767016
    .long -1595974, -2486353, -1265009, 2590150, -1247620, -4055324, -2691481, -2842341
    .long -203044, -1735879, -4108315, 2437823, 3342277, -3437287, -286988, -342297
    .long 3595838, 768622, -3207046, -2031748, 525098, 3556995, 3122442, 655327
    .long 522500, 43260, -819034, -909542, 1613174, -495491, -1859098, -900702
    .long 3193378, 1197226, -3513181, 1235728, 3759364, 3520352, -2434439, -266997
    .long 3562462, 2446433, -3817976, -2316500, -2244091, 3342478, -3407706, -2091667
.balign 32
avx2_inv_z2:
    .long -3839961, -3839961, 3881060, 3881060, 3628969, 3628969, 3019102, 3019102
    .long 1439742, 1439742, 1584928, 1584928, 812732, 812732, -1285669, -1285669
    .long -1341330, -1341330, 177440, 177440, -1315589, -1315589, 2409325, 2409325
    .long 1851402, 1851402, 3553272, 3553272, -3159746, -3159746, -189548, -189548
    .long 1316856, 1316856, 210977, 210977, -759969, -759969, -2389356, -2389356
    .long 3249728, 3249728, 8578, 8578, -1653064, -1653064, 3724342, 3724342
    .long -3958618, -3958618, 1100098, 1100098, -904516, -904516, -44288, -44288
    .long -3097992, -3097992, -264944, -264944, -508951, -508951, 3343383, 3343383
    .long 1430430, 1430430, -1349076, -1349076, -1852771, -1852771, 381987, 381987
    .long 1308169, 1308169, 1228525, 1228525, 22981, 22981, 671102, 671102
    .long 2477047, 2477047, 3693493, 3693493, 411027, 411027, 2967645, 2967645
    .long -2715295, -2715295, 983419, 983419, -2147896, -2147896, -3412210, -3412210
    .long -126922, -126922, 3157330, 3157330, 3632928, 3632928, 3190144, 3190144
    .long 1000202, 1000202, -1939314, -1939314, 4083598, 4083598, 1257611, 1257611
    .long 1585221, 1585221, -3475950, -3475950, -2176455, -2176455, 1452451, 1452451
    .long 3041255, 3041255, 1528703, 1528703, 3677745, 3677745, 3930395, 3930395
.balign 32
avx2_inv_z4:
    .long 2797779, 2797779, 2797779, 2797779, -2071892, -2071892, -2071892, -2071892
    .long 2556880, 2556880, 2556880, 2556880, -3900724, -3900724, -3900724, -3900724
    .long -3881043, -3881043, -3881043, -3881043, -954230, -954230, -954230, -954230
    .long -531354, -531354, -531354, -531354, -811944, -811944, -811944, -811944
    .long -3699596, -3699596, -3699596, -3699596, 1600420, 1600420, 1600420, 1600420
    .long 2140649, 2140649, 2140649, 2140649, -3507263, -3507263, -3507263, -3507263
    .long 3821735, 3821735, 3821735, 3821735, -3505694, -3505694, -3505694, -3505694
    .long 1643818, 1643818, 1643818, 1643818, 1699267, 1699267, 1699267, 1699267
    .long 539299, 539299, 539299, 539299, -2348700, -2348700, -2348700, -2348700
    .long 300467, 300467, 300467, 300467, -3539968, -3539968, -3539968, -3539968
    .long 2867647, 2867647, 2867647, 2867647, -3574422, -3574422, -3574422, -3574422
    .long 3043716, 3043716, 3043716, 3043716, 3861115, 3861115, 3861115, 3861115
    .long -3915439, -3915439, -3915439, -3915439, 2537516, 2537516, 2537516, 2537516
    .long 3592148, 3592148, 3592148, 3592148, 1661693, 1661693, 1661693, 1661693
    .long -3530437, -3530437, -3530437, -3530437, -3077325, -3077325, -3077325, -3077325
    .long -95776, -95776, -95776, -95776, -2706023, -2706023, -2706023, -2706023

.section .text

# ==============================================================================
# Scalar Constant-Time Field Primitives (Q = 8380417)
# ==============================================================================

# int32_t fqmul32_scalar(int32_t a /*edi*/, int32_t b /*esi*/) -> eax
.global fqmul32_scalar
fqmul32_scalar:
    movsxd rax, edi
    movsxd rdx, esi
    imul rax, rdx                   # 64-bit signed product a*b
    mov ecx, eax                    # low 32 bits
    imul ecx, ecx, 58728449         # t = (int32)(a*b) * QINV
    movsxd rcx, ecx                 # sign-extend 32-bit t
    imul rcx, rcx, 8380417          # t * Q
    sub rax, rcx
    sar rax, 32
    ret

# int32_t reduce32_scalar(int32_t a /*edi*/) -> eax in [-6283009, 6283008]
.global reduce32_scalar
reduce32_scalar:
    lea eax, [rdi + 4194304]        # a + (1 << 22)
    sar eax, 23
    imul eax, eax, 8380417
    sub edi, eax
    mov eax, edi
    ret

# int32_t caddq_scalar(int32_t a /*edi*/) -> if a < 0, a + Q (ZERO branches!)
.global caddq_scalar
caddq_scalar:
    mov eax, edi
    sar eax, 31
    and eax, 8380417
    add eax, edi
    ret

# int32_t freeze_scalar(int32_t a /*edi*/) -> canonical [0, Q-1] (ZERO branches!)
.global freeze_scalar
freeze_scalar:
    call reduce32_scalar
    mov edi, eax
    jmp caddq_scalar

# ==============================================================================
# 1. Scalar Forward NTT (8 layers: len = 128, 64, 32, 16, 8, 4, 2, 1)
# void ntt32_scalar(int32_t a[256] /*rdi*/)
# ==============================================================================
.global ntt32_scalar
ntt32_scalar:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    mov r12, rdi                    # a[256]
    lea r13, [rip + mldsa_zetas]
    xor r14d, r14d                  # k = 0
    mov r15d, 128                   # len = 128

.Lns_len:
    test r15d, r15d
    jz .Lns_done
    xor ebx, ebx                    # start = 0
.Lns_start:
    cmp ebx, 256
    jae .Lns_next_len
    inc r14d
    movsxd rbp, dword ptr [r13 + r14*4]     # zeta = mldsa_zetas[++k]
    mov ecx, ebx                    # j = start
    lea r8d, [rbx + r15]            # end = start + len
.Lns_j:
    cmp ecx, r8d
    jae .Lns_next_start
    lea r9d, [rcx + r15]            # j + len
    movsxd rax, dword ptr [r12 + r9*4]
    imul rax, rbp
    mov edx, eax
    imul edx, edx, 58728449
    movsxd rdx, edx
    imul rdx, rdx, 8380417
    sub rax, rdx
    sar rax, 32                     # eax = t = fqmul(zeta, a[j+len])

    mov edx, dword ptr [r12 + rcx*4]
    mov r10d, edx
    sub r10d, eax
    mov dword ptr [r12 + r9*4], r10d
    add edx, eax
    mov dword ptr [r12 + rcx*4], edx
    inc ecx
    jmp .Lns_j
.Lns_next_start:
    lea ebx, [rbx + r15*2]
    jmp .Lns_start
.Lns_next_len:
    shr r15d, 1
    jmp .Lns_len

.Lns_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# ==============================================================================
# 2. Scalar Inverse NTT (8 layers: len = 1..128 + final F_INV = 41978)
# void invntt32_scalar(int32_t a[256] /*rdi*/)
# ==============================================================================
.global invntt32_scalar
invntt32_scalar:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    mov r12, rdi
    lea r13, [rip + mldsa_zetas]
    mov r14d, 256                   # k = 256
    mov r15d, 1                     # len = 1

.Lis_len:
    cmp r15d, 256
    jae .Lis_scale
    xor ebx, ebx
.Lis_start:
    cmp ebx, 256
    jae .Lis_next_len
    dec r14d
    mov eax, dword ptr [r13 + r14*4]
    neg eax
    movsxd rbp, eax                 # -zetas[--k]
    mov ecx, ebx
    lea r8d, [rbx + r15]
.Lis_j:
    cmp ecx, r8d
    jae .Lis_next_start
    lea r9d, [rcx + r15]
    mov r10d, dword ptr [r12 + rcx*4]       # t = a[j]
    mov r11d, dword ptr [r12 + r9*4]        # a[j+len]
    lea edx, [r10 + r11]
    mov dword ptr [r12 + rcx*4], edx        # a[j] = t + a[j+len]

    sub r10d, r11d                          # t - a[j+len]
    movsxd rax, r10d
    imul rax, rbp
    mov edx, eax
    imul edx, edx, 58728449
    movsxd rdx, edx
    imul rdx, rdx, 8380417
    sub rax, rdx
    sar rax, 32
    mov dword ptr [r12 + r9*4], eax
    inc ecx
    jmp .Lis_j
.Lis_next_start:
    lea ebx, [rbx + r15*2]
    jmp .Lis_start
.Lis_next_len:
    shl r15d, 1
    jmp .Lis_len

.Lis_scale:
    xor ecx, ecx
.Lis_sl:
    cmp ecx, 256
    jae .Lis_done
    movsxd rax, dword ptr [r12 + rcx*4]
    imul rax, rax, 41978
    mov edx, eax
    imul edx, edx, 58728449
    movsxd rdx, edx
    imul rdx, rdx, 8380417
    sub rax, rdx
    sar rax, 32
    mov dword ptr [r12 + rcx*4], eax
    inc ecx
    jmp .Lis_sl

.Lis_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# ==============================================================================
# 3. 256-Bit AVX2 8-Wide 32-Bit Montgomery Macros (ALL 8 LAYERS VECTORIZED!)
# ==============================================================================
# Register invariants:
#   ymm0 = vec_q (8380417), ymm1 = vec_qinv (58728449)
#   Clobbers ymm9..ymm12.
.macro AVX2_MONT_MUL32 res, a, b
    vpmuldq ymm9,  \a, \b
    vpmulld ymm10, ymm9, ymm1
    vpmuldq ymm10, ymm10, ymm0
    vpsubq  ymm9,  ymm9, ymm10
    vpsrlq  ymm9,  ymm9, 32

    vpsrlq  ymm11, \a, 32
    vpsrlq  ymm12, \b, 32
    vpmuldq ymm11, ymm11, ymm12
    vpmulld ymm12, ymm11, ymm1
    vpmuldq ymm12, ymm12, ymm0
    vpsubq  ymm11, ymm11, ymm12

    vpblendd \res, ymm9, ymm11, 0xAA
.endm

.macro AVX2_CT32_BFLY lo, hi, zeta
    AVX2_MONT_MUL32 ymm13, \hi, \zeta
    vpsubd \hi, \lo, ymm13
    vpaddd \lo, \lo, ymm13
.endm

.macro AVX2_GS32_BFLY lo, hi, zeta
    vpaddd ymm14, \lo, \hi
    vpsubd ymm15, \lo, \hi
    vmovdqa \lo, ymm14
    AVX2_MONT_MUL32 \hi, ymm15, \zeta
.endm

# ==============================================================================
# 256-Bit AVX2 Forward NTT (8 layers, 8 x int32_t per ymm!)
# void ntt32_avx2(int32_t a[256] /*rdi*/)
# ==============================================================================
.global ntt32_avx2
ntt32_avx2:
    vmovdqa ymm0, ymmword ptr [rip + vec_q]
    vmovdqa ymm1, ymmword ptr [rip + vec_qinv]
    lea rsi, [rip + mldsa_zetas]

    # --- Layer 1 (len=128, 1 block, k=1, 16 ymm pairs = 512B half) ---
    vpbroadcastd ymm8, dword ptr [rsi + 4]
    xor ecx, ecx
.Laf128:
    vmovdqu ymm6, ymmword ptr [rdi + rcx]
    vmovdqu ymm7, ymmword ptr [rdi + rcx + 512]
    AVX2_CT32_BFLY ymm6, ymm7, ymm8
    vmovdqu ymmword ptr [rdi + rcx], ymm6
    vmovdqu ymmword ptr [rdi + rcx + 512], ymm7
    add ecx, 32
    cmp ecx, 512
    jb .Laf128

    # --- Layer 2 (len=64, 2 blocks, k=2..3) ---
    mov r8d, 2
    xor r9d, r9d
.Laf64_b:
    vpbroadcastd ymm8, dword ptr [rsi + r8*4]
    inc r8d
    lea r10, [rdi + r9]
    xor ecx, ecx
.Laf64_j:
    vmovdqu ymm6, ymmword ptr [r10 + rcx]
    vmovdqu ymm7, ymmword ptr [r10 + rcx + 256]
    AVX2_CT32_BFLY ymm6, ymm7, ymm8
    vmovdqu ymmword ptr [r10 + rcx], ymm6
    vmovdqu ymmword ptr [r10 + rcx + 256], ymm7
    add ecx, 32
    cmp ecx, 256
    jb .Laf64_j
    add r9d, 512
    cmp r9d, 1024
    jb .Laf64_b

    # --- Layer 3 (len=32, 4 blocks, k=4..7) ---
    xor r9d, r9d
.Laf32_b:
    vpbroadcastd ymm8, dword ptr [rsi + r8*4]
    inc r8d
    lea r10, [rdi + r9]
    xor ecx, ecx
.Laf32_j:
    vmovdqu ymm6, ymmword ptr [r10 + rcx]
    vmovdqu ymm7, ymmword ptr [r10 + rcx + 128]
    AVX2_CT32_BFLY ymm6, ymm7, ymm8
    vmovdqu ymmword ptr [r10 + rcx], ymm6
    vmovdqu ymmword ptr [r10 + rcx + 128], ymm7
    add ecx, 32
    cmp ecx, 128
    jb .Laf32_j
    add r9d, 256
    cmp r9d, 1024
    jb .Laf32_b

    # --- Layer 4 (len=16, 8 blocks, k=8..15) ---
    xor r9d, r9d
.Laf16_b:
    vpbroadcastd ymm8, dword ptr [rsi + r8*4]
    inc r8d
    lea r10, [rdi + r9]
    vmovdqu ymm6, ymmword ptr [r10 + 0]
    vmovdqu ymm7, ymmword ptr [r10 + 64]
    AVX2_CT32_BFLY ymm6, ymm7, ymm8
    vmovdqu ymmword ptr [r10 + 0], ymm6
    vmovdqu ymmword ptr [r10 + 64], ymm7
    vmovdqu ymm6, ymmword ptr [r10 + 32]
    vmovdqu ymm7, ymmword ptr [r10 + 96]
    AVX2_CT32_BFLY ymm6, ymm7, ymm8
    vmovdqu ymmword ptr [r10 + 32], ymm6
    vmovdqu ymmword ptr [r10 + 96], ymm7
    add r9d, 128
    cmp r9d, 1024
    jb .Laf16_b

    # --- Layer 5 (len=8, 16 blocks, k=16..31) ---
    xor r9d, r9d
.Laf8_b:
    vpbroadcastd ymm8, dword ptr [rsi + r8*4]
    inc r8d
    lea r10, [rdi + r9]
    vmovdqu ymm6, ymmword ptr [r10 + 0]
    vmovdqu ymm7, ymmword ptr [r10 + 32]
    AVX2_CT32_BFLY ymm6, ymm7, ymm8
    vmovdqu ymmword ptr [r10 + 0], ymm6
    vmovdqu ymmword ptr [r10 + 32], ymm7
    add r9d, 64
    cmp r9d, 1024
    jb .Laf8_b

    # --- Layer 6 (len=4, 16 groups x 64B using vperm2i128) ---
    lea rdx, [rip + avx2_fwd_z4]
    xor ecx, ecx
.Laf4:
    mov r9d, ecx
    shl r9d, 6
    mov r10d, ecx
    shl r10d, 5
    vmovdqu ymm4, ymmword ptr [rdi + r9 + 0]
    vmovdqu ymm5, ymmword ptr [rdi + r9 + 32]
    vmovdqa ymm8, ymmword ptr [rdx + r10]
    vperm2i128 ymm6, ymm4, ymm5, 0x20
    vperm2i128 ymm7, ymm4, ymm5, 0x31
    AVX2_CT32_BFLY ymm6, ymm7, ymm8
    vperm2i128 ymm4, ymm6, ymm7, 0x20
    vperm2i128 ymm5, ymm6, ymm7, 0x31
    vmovdqu ymmword ptr [rdi + r9 + 0], ymm4
    vmovdqu ymmword ptr [rdi + r9 + 32], ymm5
    inc ecx
    cmp ecx, 16
    jb .Laf4

    # --- Layer 7 (len=2, 16 groups x 64B using vpunpcklqdq/hqdq) ---
    lea rdx, [rip + avx2_fwd_z2]
    xor ecx, ecx
.Laf2:
    mov r9d, ecx
    shl r9d, 6
    mov r10d, ecx
    shl r10d, 5
    vmovdqu ymm4, ymmword ptr [rdi + r9 + 0]
    vmovdqu ymm5, ymmword ptr [rdi + r9 + 32]
    vmovdqa ymm8, ymmword ptr [rdx + r10]
    vpunpcklqdq ymm6, ymm4, ymm5
    vpunpckhqdq ymm7, ymm4, ymm5
    AVX2_CT32_BFLY ymm6, ymm7, ymm8
    vpunpcklqdq ymm4, ymm6, ymm7
    vpunpckhqdq ymm5, ymm6, ymm7
    vmovdqu ymmword ptr [rdi + r9 + 0], ymm4
    vmovdqu ymmword ptr [rdi + r9 + 32], ymm5
    inc ecx
    cmp ecx, 16
    jb .Laf2

    # --- Layer 8 (len=1, 16 groups x 64B using vpshufd 0xD8 + vpunpcklqdq/hqdq) ---
    lea rdx, [rip + avx2_fwd_z1]
    xor ecx, ecx
.Laf1:
    mov r9d, ecx
    shl r9d, 6
    mov r10d, ecx
    shl r10d, 5
    vmovdqu ymm4, ymmword ptr [rdi + r9 + 0]
    vmovdqu ymm5, ymmword ptr [rdi + r9 + 32]
    vmovdqa ymm8, ymmword ptr [rdx + r10]
    vpshufd ymm4, ymm4, 0xD8
    vpshufd ymm5, ymm5, 0xD8
    vpunpcklqdq ymm6, ymm4, ymm5
    vpunpckhqdq ymm7, ymm4, ymm5
    AVX2_CT32_BFLY ymm6, ymm7, ymm8
    vpunpcklqdq ymm4, ymm6, ymm7
    vpunpckhqdq ymm5, ymm6, ymm7
    vpshufd ymm4, ymm4, 0xD8
    vpshufd ymm5, ymm5, 0xD8
    vmovdqu ymmword ptr [rdi + r9 + 0], ymm4
    vmovdqu ymmword ptr [rdi + r9 + 32], ymm5
    inc ecx
    cmp ecx, 16
    jb .Laf1

    vzeroupper
    ret

# ==============================================================================
# 256-Bit AVX2 Inverse NTT (8 layers + F_INV = 41978 fused into Layer 8!)
# void invntt32_avx2(int32_t a[256] /*rdi*/)
# ==============================================================================
.global invntt32_avx2
invntt32_avx2:
    vmovdqa ymm0, ymmword ptr [rip + vec_q]
    vmovdqa ymm1, ymmword ptr [rip + vec_qinv]
    lea rsi, [rip + mldsa_zetas]

    # --- Layer 1 (len=1) ---
    lea rdx, [rip + avx2_inv_z1]
    xor ecx, ecx
.Lai1:
    mov r9d, ecx
    shl r9d, 6
    mov r10d, ecx
    shl r10d, 5
    vmovdqu ymm4, ymmword ptr [rdi + r9 + 0]
    vmovdqu ymm5, ymmword ptr [rdi + r9 + 32]
    vmovdqa ymm8, ymmword ptr [rdx + r10]
    vpshufd ymm4, ymm4, 0xD8
    vpshufd ymm5, ymm5, 0xD8
    vpunpcklqdq ymm6, ymm4, ymm5
    vpunpckhqdq ymm7, ymm4, ymm5
    AVX2_GS32_BFLY ymm6, ymm7, ymm8
    vpunpcklqdq ymm4, ymm6, ymm7
    vpunpckhqdq ymm5, ymm6, ymm7
    vpshufd ymm4, ymm4, 0xD8
    vpshufd ymm5, ymm5, 0xD8
    vmovdqu ymmword ptr [rdi + r9 + 0], ymm4
    vmovdqu ymmword ptr [rdi + r9 + 32], ymm5
    inc ecx
    cmp ecx, 16
    jb .Lai1

    # --- Layer 2 (len=2) ---
    lea rdx, [rip + avx2_inv_z2]
    xor ecx, ecx
.Lai2:
    mov r9d, ecx
    shl r9d, 6
    mov r10d, ecx
    shl r10d, 5
    vmovdqu ymm4, ymmword ptr [rdi + r9 + 0]
    vmovdqu ymm5, ymmword ptr [rdi + r9 + 32]
    vmovdqa ymm8, ymmword ptr [rdx + r10]
    vpunpcklqdq ymm6, ymm4, ymm5
    vpunpckhqdq ymm7, ymm4, ymm5
    AVX2_GS32_BFLY ymm6, ymm7, ymm8
    vpunpcklqdq ymm4, ymm6, ymm7
    vpunpckhqdq ymm5, ymm6, ymm7
    vmovdqu ymmword ptr [rdi + r9 + 0], ymm4
    vmovdqu ymmword ptr [rdi + r9 + 32], ymm5
    inc ecx
    cmp ecx, 16
    jb .Lai2

    # --- Layer 3 (len=4) ---
    lea rdx, [rip + avx2_inv_z4]
    xor ecx, ecx
.Lai4:
    mov r9d, ecx
    shl r9d, 6
    mov r10d, ecx
    shl r10d, 5
    vmovdqu ymm4, ymmword ptr [rdi + r9 + 0]
    vmovdqu ymm5, ymmword ptr [rdi + r9 + 32]
    vmovdqa ymm8, ymmword ptr [rdx + r10]
    vperm2i128 ymm6, ymm4, ymm5, 0x20
    vperm2i128 ymm7, ymm4, ymm5, 0x31
    AVX2_GS32_BFLY ymm6, ymm7, ymm8
    vperm2i128 ymm4, ymm6, ymm7, 0x20
    vperm2i128 ymm5, ymm6, ymm7, 0x31
    vmovdqu ymmword ptr [rdi + r9 + 0], ymm4
    vmovdqu ymmword ptr [rdi + r9 + 32], ymm5
    inc ecx
    cmp ecx, 16
    jb .Lai4

    # --- Layer 4 (len=8, k=31 down to 16) ---
    mov r8d, 31
    xor r9d, r9d
.Lai8:
    mov eax, dword ptr [rsi + r8*4]
    neg eax
    dec r8d
    vmovd xmm8, eax
    vpbroadcastd ymm8, xmm8
    lea r10, [rdi + r9]
    vmovdqu ymm6, ymmword ptr [r10 + 0]
    vmovdqu ymm7, ymmword ptr [r10 + 32]
    AVX2_GS32_BFLY ymm6, ymm7, ymm8
    vmovdqu ymmword ptr [r10 + 0], ymm6
    vmovdqu ymmword ptr [r10 + 32], ymm7
    add r9d, 64
    cmp r9d, 1024
    jb .Lai8

    # --- Layer 5 (len=16, k=15 down to 8) ---
    xor r9d, r9d
.Lai16:
    mov eax, dword ptr [rsi + r8*4]
    neg eax
    dec r8d
    vmovd xmm8, eax
    vpbroadcastd ymm8, xmm8
    lea r10, [rdi + r9]
    vmovdqu ymm6, ymmword ptr [r10 + 0]
    vmovdqu ymm7, ymmword ptr [r10 + 64]
    AVX2_GS32_BFLY ymm6, ymm7, ymm8
    vmovdqu ymmword ptr [r10 + 0], ymm6
    vmovdqu ymmword ptr [r10 + 64], ymm7
    vmovdqu ymm6, ymmword ptr [r10 + 32]
    vmovdqu ymm7, ymmword ptr [r10 + 96]
    AVX2_GS32_BFLY ymm6, ymm7, ymm8
    vmovdqu ymmword ptr [r10 + 32], ymm6
    vmovdqu ymmword ptr [r10 + 96], ymm7
    add r9d, 128
    cmp r9d, 1024
    jb .Lai16

    # --- Layer 6 (len=32, k=7 down to 4) ---
    xor r9d, r9d
.Lai32:
    mov eax, dword ptr [rsi + r8*4]
    neg eax
    dec r8d
    vmovd xmm8, eax
    vpbroadcastd ymm8, xmm8
    lea r10, [rdi + r9]
    xor ecx, ecx
.Lai32_j:
    vmovdqu ymm6, ymmword ptr [r10 + rcx]
    vmovdqu ymm7, ymmword ptr [r10 + rcx + 128]
    AVX2_GS32_BFLY ymm6, ymm7, ymm8
    vmovdqu ymmword ptr [r10 + rcx], ymm6
    vmovdqu ymmword ptr [r10 + rcx + 128], ymm7
    add ecx, 32
    cmp ecx, 128
    jb .Lai32_j
    add r9d, 256
    cmp r9d, 1024
    jb .Lai32

    # --- Layer 7 (len=64, k=3 down to 2) ---
    xor r9d, r9d
.Lai64:
    mov eax, dword ptr [rsi + r8*4]
    neg eax
    dec r8d
    vmovd xmm8, eax
    vpbroadcastd ymm8, xmm8
    lea r10, [rdi + r9]
    xor ecx, ecx
.Lai64_j:
    vmovdqu ymm6, ymmword ptr [r10 + rcx]
    vmovdqu ymm7, ymmword ptr [r10 + rcx + 256]
    AVX2_GS32_BFLY ymm6, ymm7, ymm8
    vmovdqu ymmword ptr [r10 + rcx], ymm6
    vmovdqu ymmword ptr [r10 + rcx + 256], ymm7
    add ecx, 32
    cmp ecx, 256
    jb .Lai64_j
    add r9d, 512
    cmp r9d, 1024
    jb .Lai64

    # --- Layer 8 (len=128, k=1) fused with F_INV = 41978 scaling! ---
    mov eax, dword ptr [rsi + 4]
    neg eax
    vmovd xmm8, eax
    vpbroadcastd ymm8, xmm8
    vmovdqa ymm2, ymmword ptr [rip + vec_finv]
    xor ecx, ecx
.Lai128:
    vmovdqu ymm6, ymmword ptr [rdi + rcx]
    vmovdqu ymm7, ymmword ptr [rdi + rcx + 512]
    AVX2_GS32_BFLY ymm6, ymm7, ymm8
    AVX2_MONT_MUL32 ymm6, ymm6, ymm2
    AVX2_MONT_MUL32 ymm7, ymm7, ymm2
    vmovdqu ymmword ptr [rdi + rcx], ymm6
    vmovdqu ymmword ptr [rdi + rcx + 512], ymm7
    add ecx, 32
    cmp ecx, 512
    jb .Lai128

    vzeroupper
    ret

# ==============================================================================
# 256-Bit AVX2 & Scalar Pointwise Montgomery Multiplication (256 x int32_t)
# void poly_pointwise_mont_scalar(int32_t c[256] /*rdi*/, const int32_t a[256] /*rsi*/, const int32_t b[256] /*rdx*/)
# void poly_pointwise_mont_avx2  (int32_t c[256] /*rdi*/, const int32_t a[256] /*rsi*/, const int32_t b[256] /*rdx*/)
# ==============================================================================
.global poly_pointwise_mont_scalar
poly_pointwise_mont_scalar:
    xor ecx, ecx
.Lpw_s:
    cmp ecx, 256
    jae .Lpw_sd
    movsxd rax, dword ptr [rsi + rcx*4]
    movsxd r8,  dword ptr [rdx + rcx*4]
    imul rax, r8
    mov r9d, eax
    imul r9d, r9d, 58728449
    movsxd r9, r9d
    imul r9, r9, 8380417
    sub rax, r9
    sar rax, 32
    mov dword ptr [rdi + rcx*4], eax
    inc ecx
    jmp .Lpw_s
.Lpw_sd:
    ret

.global poly_pointwise_mont_avx2
poly_pointwise_mont_avx2:
    vmovdqa ymm0, ymmword ptr [rip + vec_q]
    vmovdqa ymm1, ymmword ptr [rip + vec_qinv]
    xor ecx, ecx
.Lpw_a:
    vmovdqu ymm6, ymmword ptr [rsi + rcx]
    vmovdqu ymm7, ymmword ptr [rdx + rcx]
    AVX2_MONT_MUL32 ymm8, ymm6, ymm7
    vmovdqu ymmword ptr [rdi + rcx], ymm8
    add ecx, 32
    cmp ecx, 1024
    jb .Lpw_a
    vzeroupper
    ret

# CPUID-dispatched NTT, InvNTT, PointwiseMul
.global poly_ntt
poly_ntt:
    push rdi
    call cpuid_detect_isa
    pop rdi
    test eax, 4
    jnz ntt32_avx2
    jmp ntt32_scalar

.global poly_invntt
poly_invntt:
    push rdi
    call cpuid_detect_isa
    pop rdi
    test eax, 4
    jnz invntt32_avx2
    jmp invntt32_scalar

.global poly_pointwise_mont
poly_pointwise_mont:
    push rdi
    push rsi
    push rdx
    call cpuid_detect_isa
    pop rdx
    pop rsi
    pop rdi
    test eax, 4
    jnz poly_pointwise_mont_avx2
    jmp poly_pointwise_mont_scalar

# Fused 256-Bit AVX2 5-Way Dot Product + Reduce32 (zero stack, single pass, bit-exact!)
# void polyvecl_pointwise_acc_avx2(int32_t out[256] /*rdi*/,
#                                  const int32_t a[5*256] /*rsi*/,
#                                  const int32_t b[5*256] /*rdx*/)
.global polyvecl_pointwise_acc_avx2
polyvecl_pointwise_acc_avx2:
    vmovdqa ymm0, ymmword ptr [rip + vec_q]
    vmovdqa ymm1, ymmword ptr [rip + vec_qinv]
    vmovdqa ymm2, ymmword ptr [rip + vec_r32b]
    xor ecx, ecx
.Lpva_avx:
    vmovdqu ymm6, ymmword ptr [rsi + rcx]
    vmovdqu ymm7, ymmword ptr [rdx + rcx]
    AVX2_MONT_MUL32 ymm3, ymm6, ymm7

    vmovdqu ymm6, ymmword ptr [rsi + rcx + 1024]
    vmovdqu ymm7, ymmword ptr [rdx + rcx + 1024]
    AVX2_MONT_MUL32 ymm8, ymm6, ymm7
    vpaddd  ymm3, ymm3, ymm8

    vmovdqu ymm6, ymmword ptr [rsi + rcx + 2048]
    vmovdqu ymm7, ymmword ptr [rdx + rcx + 2048]
    AVX2_MONT_MUL32 ymm8, ymm6, ymm7
    vpaddd  ymm3, ymm3, ymm8

    vmovdqu ymm6, ymmword ptr [rsi + rcx + 3072]
    vmovdqu ymm7, ymmword ptr [rdx + rcx + 3072]
    AVX2_MONT_MUL32 ymm8, ymm6, ymm7
    vpaddd  ymm3, ymm3, ymm8

    vmovdqu ymm6, ymmword ptr [rsi + rcx + 4096]
    vmovdqu ymm7, ymmword ptr [rdx + rcx + 4096]
    AVX2_MONT_MUL32 ymm8, ymm6, ymm7
    vpaddd  ymm3, ymm3, ymm8

    vpaddd  ymm4, ymm3, ymm2
    vpsrad  ymm4, ymm4, 23
    vpmulld ymm4, ymm4, ymm0
    vpsubd  ymm3, ymm3, ymm4
    vmovdqu ymmword ptr [rdi + rcx], ymm3

    add ecx, 32
    cmp ecx, 1024
    jb .Lpva_avx
    vzeroupper
    ret

# Vectorized (AVX2) + Scalar fallback poly_reduce32, poly_caddq, poly_add, poly_sub, poly_shiftl13
.global poly_reduce32
poly_reduce32:
    push rdi
    call cpuid_detect_isa
    pop rdi
    test eax, 4
    jnz .Lpr32_avx
    xor ecx, ecx
.Lpr32:
    cmp ecx, 256
    jae .Lpr32_d
    mov edx, dword ptr [rdi + rcx*4]
    lea eax, [rdx + 4194304]
    sar eax, 23
    imul eax, eax, 8380417
    sub edx, eax
    mov dword ptr [rdi + rcx*4], edx
    inc ecx
    jmp .Lpr32
.Lpr32_d:
    ret
.Lpr32_avx:
    vmovdqa ymm0, ymmword ptr [rip + vec_q]
    vmovdqa ymm1, ymmword ptr [rip + vec_r32b]
    xor ecx, ecx
.Lpr32_al:
    vmovdqu ymm2, ymmword ptr [rdi + rcx]
    vpaddd  ymm3, ymm2, ymm1
    vpsrad  ymm3, ymm3, 23
    vpmulld ymm3, ymm3, ymm0
    vpsubd  ymm2, ymm2, ymm3
    vmovdqu ymmword ptr [rdi + rcx], ymm2
    add ecx, 32
    cmp ecx, 1024
    jb .Lpr32_al
    vzeroupper
    ret

.global poly_caddq
poly_caddq:
    push rdi
    call cpuid_detect_isa
    pop rdi
    test eax, 4
    jnz .Lpca_avx
    xor ecx, ecx
.Lpca:
    cmp ecx, 256
    jae .Lpca_d
    mov edx, dword ptr [rdi + rcx*4]
    mov eax, edx
    sar eax, 31
    and eax, 8380417
    add edx, eax
    mov dword ptr [rdi + rcx*4], edx
    inc ecx
    jmp .Lpca
.Lpca_d:
    ret
.Lpca_avx:
    vmovdqa ymm0, ymmword ptr [rip + vec_q]
    xor ecx, ecx
.Lpca_al:
    vmovdqu ymm1, ymmword ptr [rdi + rcx]
    vpsrad  ymm2, ymm1, 31
    vpand   ymm2, ymm2, ymm0
    vpaddd  ymm1, ymm1, ymm2
    vmovdqu ymmword ptr [rdi + rcx], ymm1
    add ecx, 32
    cmp ecx, 1024
    jb .Lpca_al
    vzeroupper
    ret

.global poly_add
poly_add:
    push rdi
    push rsi
    push rdx
    call cpuid_detect_isa
    pop rdx
    pop rsi
    pop rdi
    test eax, 4
    jnz .Lpa_avx
    xor ecx, ecx
.Lpa:
    cmp ecx, 256
    jae .Lpa_d
    mov eax, dword ptr [rsi + rcx*4]
    add eax, dword ptr [rdx + rcx*4]
    mov dword ptr [rdi + rcx*4], eax
    inc ecx
    jmp .Lpa
.Lpa_d:
    ret
.Lpa_avx:
    xor ecx, ecx
.Lpa_al:
    vmovdqu ymm0, ymmword ptr [rsi + rcx]
    vpaddd  ymm0, ymm0, ymmword ptr [rdx + rcx]
    vmovdqu ymmword ptr [rdi + rcx], ymm0
    add ecx, 32
    cmp ecx, 1024
    jb .Lpa_al
    vzeroupper
    ret

.global poly_sub
poly_sub:
    push rdi
    push rsi
    push rdx
    call cpuid_detect_isa
    pop rdx
    pop rsi
    pop rdi
    test eax, 4
    jnz .Lps_avx
    xor ecx, ecx
.Lps:
    cmp ecx, 256
    jae .Lps_d
    mov eax, dword ptr [rsi + rcx*4]
    sub eax, dword ptr [rdx + rcx*4]
    mov dword ptr [rdi + rcx*4], eax
    inc ecx
    jmp .Lps
.Lps_d:
    ret
.Lps_avx:
    xor ecx, ecx
.Lps_al:
    vmovdqu ymm0, ymmword ptr [rsi + rcx]
    vpsubd  ymm0, ymm0, ymmword ptr [rdx + rcx]
    vmovdqu ymmword ptr [rdi + rcx], ymm0
    add ecx, 32
    cmp ecx, 1024
    jb .Lps_al
    vzeroupper
    ret

.global poly_shiftl13
poly_shiftl13:
    push rdi
    call cpuid_detect_isa
    pop rdi
    test eax, 4
    jnz .Lpsh_avx
    xor ecx, ecx
.Lpsh:
    cmp ecx, 256
    jae .Lpsh_d
    shl dword ptr [rdi + rcx*4], 13
    inc ecx
    jmp .Lpsh
.Lpsh_d:
    ret
.Lpsh_avx:
    xor ecx, ecx
.Lpsh_al:
    vmovdqu ymm0, ymmword ptr [rdi + rcx]
    vpslld  ymm0, ymm0, 13
    vmovdqu ymmword ptr [rdi + rcx], ymm0
    add ecx, 32
    cmp ecx, 1024
    jb .Lpsh_al
    vzeroupper
    ret

.section .note.GNU-stack,"",@progbits
