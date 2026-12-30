.intel_syntax noprefix

# ==============================================================================
# src/mldsa.s — Complete NIST FIPS 204 ML-DSA-65 (Dilithium-3)
#               KeyGen, Hedged/Deterministic Sign (Rejection Sampling) & Verify
# ==============================================================================
# Exact FIPS 204 ML-DSA-65 Sizes:
#   Public Key (pk):  1,952 bytes (32 rho + 6*320 t1)
#   Secret Key (sk):  4,032 bytes (32 rho + 32 K + 64 tr + 640 s1 + 768 s2 + 2496 t0)
#   Signature (sig):  3,309 bytes (48 c_tilde + 3200 z + 61 h)
#
# ZERO variable-time div/idiv instructions; explicit stack secret zeroization!
# ==============================================================================

.section .text

# Helper: stack page probe before large frames so Linux stack expands cleanly
# Clobbers rax, rcx. Caller saves nothing needed across probe.
# (Inlined cleanly per function with sub rsp, 4096 loop.)

# ==============================================================================
# FIPS 204 Pure Message Hash: mu = SHAKE256(tr[64] || 0x00 || ctxlen || ctx || msg, 64)
# int mldsa65_compute_mu(uint8_t mu[64] /*rdi*/, const uint8_t tr[64] /*rsi*/,
#                        const uint8_t *msg /*rdx*/, size_t mlen /*rcx*/,
#                        const uint8_t *ctx /*r8*/, size_t ctxlen /*r9*/)
# Returns 0 on success, -1 if ctxlen > 255 (FIPS 204 Alg 2/3 limit).
# ==============================================================================
.global mldsa65_compute_mu
mldsa65_compute_mu:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 232                # [rsp+0..207]=KeccakCtx, [rsp+208..209]=domain hdr

    test rdi, rdi
    jz .Lmu_err
    test rsi, rsi
    jz .Lmu_err
    cmp r9, 255
    ja .Lmu_err
    test r9, r9
    jz .Lmu_chk_msg
    test r8, r8
    jz .Lmu_err
.Lmu_chk_msg:
    test rcx, rcx
    jz .Lmu_args_ok
    test rdx, rdx
    jz .Lmu_err
.Lmu_args_ok:

    mov r12, rdi                # mu[64]
    mov r13, rsi                # tr[64]
    mov r14, rdx                # msg
    mov r15, rcx                # mlen
    mov rbx, r8                 # ctx
    mov rbp, r9                 # ctxlen

    mov rdi, rsp
    call keccak_ctx_init

    # Absorb tr (64 B)
    mov rdi, rsp
    mov rsi, r13
    mov edx, 64
    mov ecx, 136
    call keccak_ctx_absorb

    # Absorb 0x00 || (uint8_t)ctxlen (2 B)
    mov byte ptr [rsp + 208], 0
    mov byte ptr [rsp + 209], bpl
    mov rdi, rsp
    lea rsi, [rsp + 208]
    mov edx, 2
    mov ecx, 136
    call keccak_ctx_absorb

    # Absorb ctx (ctxlen B, if > 0)
    test rbp, rbp
    jz .Lmu_msg
    mov rdi, rsp
    mov rsi, rbx
    mov rdx, rbp
    mov ecx, 136
    call keccak_ctx_absorb

.Lmu_msg:
    # Absorb msg (mlen B, if > 0)
    test r15, r15
    jz .Lmu_fin
    mov rdi, rsp
    mov rsi, r14
    mov rdx, r15
    mov ecx, 136
    call keccak_ctx_absorb

.Lmu_fin:
    mov rdi, rsp
    mov esi, 136
    mov edx, 0x1F
    call keccak_ctx_finalize

    mov rdi, rsp
    mov rsi, r12
    mov edx, 64
    mov ecx, 136
    call keccak_ctx_squeeze

    mov rdi, rsp
    mov esi, 208
    call ct_zeroize
    xor eax, eax
    add rsp, 232
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.Lmu_err:
    mov eax, -1
    add rsp, 232
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# ==============================================================================
# FIPS 204 Algorithm 6: ML-DSA-65.KeyGen_internal(xi[32])
# void mldsa65_keygen_derand(uint8_t pk[1952] /*rdi*/, uint8_t sk[4032] /*rsi*/,
#                            const uint8_t xi[32] /*rdx*/)
# ==============================================================================
.global mldsa65_keygen_derand
mldsa65_keygen_derand:
    test rdi, rdi
    jz .Lkg_null
    test rsi, rsi
    jz .Lkg_null
    test rdx, rdx
    jz .Lkg_null
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    # Allocate 18,696 B with 4 KiB stack probing (18696 = 16*1168 + 8 -> aligned!)
    mov eax, 18696
.Lkg_probe:
    cmp eax, 4096
    jbe .Lkg_probe_end
    sub rsp, 4096
    mov qword ptr [rsp], 0
    sub eax, 4096
    jmp .Lkg_probe
.Lkg_probe_end:
    sub rsp, rax
    # Stack frame layout:
    #   [rsp +     0 ..  5119]: s1[5]       (5120 B)
    #   [rsp +  5120 .. 11263]: s2[6]       (6144 B)
    #   [rsp + 11264 .. 16383]: A_row[5]    (5120 B)
    #   [rsp + 16384 .. 17407]: t_poly      (1024 B)
    #   [rsp + 17408 .. 18431]: t0_poly     (1024 B)
    #   [rsp + 18432 .. 18559]: seedbuf     ( 128 B: rho[0..31], rhop[32..95], K[96..127])
    #   [rsp + 18560 .. 18593]: xi_kl       (  34 B: xi || 6 || 5)

    mov r12, rdi                # pk[1952]
    mov r13, rsi                # sk[4032]

    # 1. (rho, rho', K) = SHAKE256(xi || 6 || 5, 128)  [Final FIPS 204!]
    lea rdi, [rsp + 18560]
    mov rsi, rdx
    mov ecx, 32
    rep movsb
    mov byte ptr [rsp + 18592], 6   # K = 6
    mov byte ptr [rsp + 18593], 5   # L = 5

    lea rdi, [rsp + 18432]      # out = 128B
    mov esi, 128
    lea rdx, [rsp + 18560]      # in = 34B
    mov ecx, 34
    call shake256_once

    # Copy rho -> pk[0..31] and sk[0..31], K -> sk[32..63]
    mov rdi, r12
    lea rsi, [rsp + 18432]
    mov ecx, 32
    rep movsb
    mov rdi, r13
    lea rsi, [rsp + 18432]
    mov ecx, 32
    rep movsb
    lea rdi, [r13 + 32]
    lea rsi, [rsp + 18528]      # K
    mov ecx, 32
    rep movsb

    # 2. Sample s1[0..4] (nonces 0..4), pack into sk[128 + j*128], then NTT(s1[j])
    xor ebx, ebx
.Lkg_s1:
    mov eax, ebx
    shl eax, 10
    lea r14, [rsp + rax]        # &s1[j]
    mov rdi, r14
    lea rsi, [rsp + 18464]      # rho' (64B)
    mov edx, ebx
    call poly_uniform_eta4

    mov eax, ebx
    shl eax, 7                  # j * 128
    lea rdi, [r13 + 128 + rax]  # sk.s1[j]
    mov rsi, r14
    call polyeta4_pack

    mov rdi, r14
    call poly_ntt

    inc ebx
    cmp ebx, 5
    jb .Lkg_s1

    # 3. Sample s2[0..5] (nonces 5..10), pack into sk[768 + i*128]
    xor ebx, ebx
.Lkg_s2:
    mov eax, ebx
    shl eax, 10
    lea r14, [rsp + 5120 + rax] # &s2[i]
    mov rdi, r14
    lea rsi, [rsp + 18464]
    lea edx, [ebx + 5]
    call poly_uniform_eta4

    mov eax, ebx
    shl eax, 7
    lea rdi, [r13 + 768 + rax]  # sk.s2[i]
    mov rsi, r14
    call polyeta4_pack

    inc ebx
    cmp ebx, 6
    jb .Lkg_s2

    # 4. For each row i = 0..5:
    #    Sample A_hat[i][0..4], t = InvNTT(A_hat[i] . s1_hat) + s2[i], freeze,
    #    (t1, t0) = Power2Round(t), pack t1 -> pk[32 + i*320], t0 -> sk[1536 + i*416]
    xor ebx, ebx                # i = 0..5
.Lkg_row:
    xor ebp, ebp                # j = 0..4
.Lkg_col:
    mov eax, ebp
    shl eax, 10
    lea rdi, [rsp + 11264 + rax]
    lea rsi, [rsp + 18432]      # rho
    mov edx, ebp                # col j
    mov ecx, ebx                # row i
    call poly_uniform_a
    inc ebp
    cmp ebp, 5
    jb .Lkg_col

    lea rdi, [rsp + 16384]      # t_poly
    lea rsi, [rsp + 11264]      # A_row[0..4]
    lea rdx, [rsp + 0]          # s1_hat[0..4]
    call polyvecl_pointwise_acc

    lea rdi, [rsp + 16384]
    call poly_invntt

    mov eax, ebx
    shl eax, 10
    lea rdx, [rsp + 5120 + rax] # s2[i]
    lea rdi, [rsp + 16384]
    lea rsi, [rsp + 16384]
    call poly_add

    lea rdi, [rsp + 16384]
    call poly_reduce32
    lea rdi, [rsp + 16384]
    call poly_caddq             # t_poly coeffs now canonical in [0, Q-1]

    # Power2Round across all 256 coeffs -> t1 in t_poly, t0 in t0_poly (batch leaf, 16B aligned)
    lea rdi, [rsp + 16384]
    lea rsi, [rsp + 17408]
    lea rdx, [rsp + 16384]
    call poly_power2round

.Lkg_pack_t:
    imul eax, ebx, 320
    lea rdi, [r12 + 32 + rax]   # pk.t1[i]
    lea rsi, [rsp + 16384]
    call polyt1_pack

    imul eax, ebx, 416
    lea rdi, [r13 + 1536 + rax] # sk.t0[i]
    lea rsi, [rsp + 17408]
    call polyt0_pack

    inc ebx
    cmp ebx, 6
    jb .Lkg_row

    # 5. tr = SHAKE256(pk, 64) -> sk[64..127]
    lea rdi, [r13 + 64]
    mov esi, 64
    mov rdx, r12
    mov ecx, 1952
    call shake256_once

    # 6. Zeroize secret stack & SIMD vector registers
    mov rdi, rsp
    mov esi, 18696
    call ct_zeroize
    call ct_zeroize_regs

    add rsp, 18696
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
.Lkg_null:
    ret

# int mldsa65_keygen(uint8_t pk[1952] /*rdi*/, uint8_t sk[4032] /*rsi*/)
.global mldsa65_keygen
mldsa65_keygen:
    test rdi, rdi
    jz .Lkgr_null
    test rsi, rsi
    jz .Lkgr_null
    push r12
    push r13
    sub rsp, 40                 # 32B xi + align (2 pushes + 40 -> rsp%16==0!)
    mov r12, rdi
    mov r13, rsi
    mov rdi, rsp
    mov esi, 32
    call getrandom_full
    test eax, eax
    jnz .Lkgr_err
    mov rdi, r12
    mov rsi, r13
    mov rdx, rsp
    call mldsa65_keygen_derand
    mov rdi, rsp
    mov esi, 32
    call ct_zeroize
    xor eax, eax
    add rsp, 40
    pop r13
    pop r12
    ret
.Lkgr_err:
    mov rdi, rsp
    mov esi, 32
    call ct_zeroize
    mov eax, -1
    add rsp, 40
    pop r13
    pop r12
    ret
.Lkgr_null:
    mov eax, -1
    ret

# ==============================================================================
# FIPS 204 Algorithm 7: ML-DSA-65.Sign_internal(sk, mu[64], rnd[32])
# int mldsa65_sign_internal(uint8_t sig[3309] /*rdi*/, const uint8_t mu[64] /*rsi*/,
#                           const uint8_t sk[4032] /*rdx*/, const uint8_t rnd[32] /*rcx*/)
# Returns 0 on success, -1 if sk has out-of-range eta nibbles or kappa exceeds 16-bit bound.
# ==============================================================================
.global mldsa65_sign_internal
mldsa65_sign_internal:
    test rdi, rdi
    jz .Lsg_null
    test rsi, rsi
    jz .Lsg_null
    test rdx, rdx
    jz .Lsg_null
    test rcx, rcx
    jz .Lsg_null
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    # Allocate 85,256 B with 4 KiB stack probing (85256 = 16*5328 + 8 -> aligned!)
    mov eax, 85256
.Lsg_probe:
    cmp eax, 4096
    jbe .Lsg_probe_end
    sub rsp, 4096
    mov qword ptr [rsp], 0
    sub eax, 4096
    jmp .Lsg_probe
.Lsg_probe_end:
    sub rsp, rax

    # Stack frame layout:
    #   [rsp +     0 .. 30719]: A_hat[6][5]  (30720 B — pre-expanded ONCE before rejection loop!)
    #   [rsp + 30720 .. 35839]: s1_hat[5]    ( 5120 B)
    #   [rsp + 35840 .. 41983]: s2_hat[6]    ( 6144 B)
    #   [rsp + 41984 .. 48127]: t0_hat[6]    ( 6144 B)
    #   [rsp + 48128 .. 53247]: y[5]         ( 5120 B)
    #   [rsp + 53248 .. 58367]: z[5]         ( 5120 B — also holds y_hat during A*y!)
    #   [rsp + 58368 .. 64511]: w[6]         ( 6144 B)
    #   [rsp + 64512 .. 70655]: w0[6]        ( 6144 B — holds w - cs2)
    #   [rsp + 70656 .. 76799]: h[6]         ( 6144 B — holds ct0, then hint bits)
    #   [rsp + 76800 .. 77823]: c_poly       ( 1024 B)
    #   [rsp + 77824 .. 78847]: w1_poly      ( 1024 B)
    #   [rsp + 78848 .. 79615]: w1_packed    (  768 B = 6*128)
    #   [rsp + 79616 .. 79679]: rhopp        (   64 B)
    #   [rsp + 79680 .. 79807]: k_rnd_mu     (  128 B = 32 K + 32 rnd + 64 mu)
    #   [rsp + 79808 .. 80639]: mu_w1        (  832 B = 64 mu + 768 w1_packed)
    #   [rsp + 80640 .. 80647]: kappa        (    8 B)
    #   [rsp + 80648 .. 80655]: saved_sig    (    8 B)
    #   [rsp + 80656 .. 80663]: saved_sk     (    8 B)
    #   [rsp + 80664 .. 80711]: ctilde_tmp   (   48 B — staged until acceptance)

    mov qword ptr [rsp + 80648], rdi    # sig[3309]
    mov qword ptr [rsp + 80656], rdx    # sk[4032]
    mov r12, rdx                        # r12 = sk

    # 1. Build K (sk[32..63]) || rnd (32) || mu (64) -> rhopp = SHAKE256(..., 64)
    #    Also copy mu into mu_w1[0..63]!
    push rsi
    push rcx
    lea rdi, [rsp + 79680 + 16]
    lea rsi, [r12 + 32]                 # K
    mov ecx, 32
    rep movsb
    pop rsi                             # rnd
    lea rdi, [rsp + 79712 + 8]
    mov ecx, 32
    rep movsb
    pop rsi                             # mu
    push rsi
    lea rdi, [rsp + 79744 + 8]
    mov ecx, 64
    rep movsb
    pop rsi                             # mu
    lea rdi, [rsp + 79808]
    mov ecx, 64
    rep movsb

    lea rdi, [rsp + 79616]              # rhopp[64]
    mov esi, 64
    lea rdx, [rsp + 79680]              # K || rnd || mu
    mov ecx, 128
    call shake256_once

    # 2. Unpack, constant-time validate (nibbles <= 2*ETA = 8), & NTT secret vectors s1, s2, t0
    xor r15d, r15d                      # sk_bad_accum
    xor ebx, ebx
.Lsg_s1:
    mov eax, ebx
    shl eax, 10
    lea r14, [rsp + 30720 + rax]
    mov eax, ebx
    shl eax, 7
    lea rsi, [r12 + 128 + rax]
    mov rdi, r14
    call polyeta4_unpack_checked
    or r15d, eax
    mov rdi, r14
    call poly_ntt
    inc ebx
    cmp ebx, 5
    jb .Lsg_s1

    xor ebx, ebx
.Lsg_s2:
    mov eax, ebx
    shl eax, 10
    lea r14, [rsp + 35840 + rax]
    mov eax, ebx
    shl eax, 7
    lea rsi, [r12 + 768 + rax]
    mov rdi, r14
    call polyeta4_unpack_checked
    or r15d, eax
    mov rdi, r14
    call poly_ntt
    inc ebx
    cmp ebx, 6
    jb .Lsg_s2

    test r15d, r15d
    jnz .Lsg_err

    xor ebx, ebx
.Lsg_t0:
    mov eax, ebx
    shl eax, 10
    lea r14, [rsp + 41984 + rax]
    imul eax, ebx, 416
    lea rsi, [r12 + 1536 + rax]
    mov rdi, r14
    call polyt0_unpack
    mov rdi, r14
    call poly_ntt
    inc ebx
    cmp ebx, 6
    jb .Lsg_t0

    # 3. Expand full 6x5 matrix A_hat[i][j] ONCE (rho = sk[0..31])
    xor ebx, ebx                        # i = 0..5
.Lsg_Ai:
    xor ebp, ebp                        # j = 0..4
.Lsg_Aj:
    imul eax, ebx, 5
    add eax, ebp
    shl eax, 10
    lea rdi, [rsp + rax]                # &A_hat[i][j]
    mov rsi, r12                        # rho
    mov edx, ebp                        # col j
    mov ecx, ebx                        # row i
    call poly_uniform_a
    inc ebp
    cmp ebp, 5
    jb .Lsg_Aj
    inc ebx
    cmp ebx, 6
    jb .Lsg_Ai

    # 4. Rejection Sampling Loop (kappa = 0, 5, 10, ...)
    mov qword ptr [rsp + 80640], 0      # kappa = 0

.Lsg_rej:
    mov r15, qword ptr [rsp + 80640]    # kappa
    cmp r15, 65530                      # prevent 16-bit nonce wraparound (kappa + L - 1 <= 65534)
    ja .Lsg_err
    add qword ptr [rsp + 80640], 5      # kappa += L (5)

    # 4a. Sample y[0..4] = ExpandMask(rhopp, kappa + j), copy to z[0..4] and NTT(z)
    xor ebx, ebx
.Lsg_y:
    mov eax, ebx
    shl eax, 10
    lea r14, [rsp + 48128 + rax]        # &y[j]
    mov rdi, r14
    lea rsi, [rsp + 79616]              # rhopp
    lea edx, [r15 + rbx]
    call poly_uniform_gamma1

    # Copy y[j] -> z[j] and NTT(z[j]) (used as y_hat!)
    mov eax, ebx
    shl eax, 10
    lea rdi, [rsp + 53248 + rax]
    mov rsi, r14
    mov ecx, 256
    rep movsd
    lea rdi, [rsp + 53248 + rax]
    call poly_ntt
    inc ebx
    cmp ebx, 5
    jb .Lsg_y

    # 4b. w[i] = InvNTT(A_hat[i] . y_hat), freeze -> HighBits -> pack w1 into mu_w1[64 + i*128]
    xor ebx, ebx                        # i = 0..5
.Lsg_w:
    mov eax, ebx
    shl eax, 10
    lea r14, [rsp + 58368 + rax]        # &w[i]
    imul eax, ebx, 5120                 # row i offset in A_hat (5 * 1024)
    lea rsi, [rsp + rax]
    lea rdx, [rsp + 53248]              # y_hat[0..4]
    mov rdi, r14
    call polyvecl_pointwise_acc

    mov rdi, r14
    call poly_invntt
    mov rdi, r14
    call poly_reduce32
    mov rdi, r14
    call poly_caddq                     # w[i] in [0, Q-1]

    # HighBits(w[i]) -> w1_poly, pack -> mu_w1[64 + i*128]
    lea rdi, [rsp + 77824]
    mov rsi, r14
    call poly_highbits
    mov eax, ebx
    shl eax, 7                          # i * 128
    lea rdi, [rsp + 79808 + 64 + rax]   # mu_w1[64 + i*128]
    lea rsi, [rsp + 77824]
    call polyw1_pack
    inc ebx
    cmp ebx, 6
    jb .Lsg_w

    # 4c. c_tilde = SHAKE256(mu || w1_packed, 48) into stack staging buffer until accepted!
    lea rdi, [rsp + 80664]              # ctilde_tmp[48]
    mov esi, 48
    lea rdx, [rsp + 79808]              # mu || w1_packed (832B)
    mov ecx, 832
    call shake256_once

    # 4d. c_hat = NTT(SampleInBall(c_tilde))
    lea rdi, [rsp + 76800]
    lea rsi, [rsp + 80664]
    call poly_challenge
    lea rdi, [rsp + 76800]
    call poly_ntt

    # 4e. z[j] = y[j] + InvNTT(c_hat * s1_hat[j]); constant-time norm check across ALL 5 polys
    xor ebp, ebp                        # fail_accum
    xor ebx, ebx
.Lsg_z:
    mov eax, ebx
    shl eax, 10
    lea r14, [rsp + 53248 + rax]        # &z[j]
    lea rdx, [rsp + 30720 + rax]        # &s1_hat[j]
    mov rdi, r14
    lea rsi, [rsp + 76800]              # c_hat
    call poly_pointwise_mont
    mov rdi, r14
    call poly_invntt
    mov eax, ebx
    shl eax, 10
    lea rdx, [rsp + 48128 + rax]        # y[j]
    mov rdi, r14
    mov rsi, r14
    call poly_add
    mov rdi, r14
    call poly_reduce32
    mov rdi, r14
    mov esi, 524092                     # GAMMA1 - BETA
    call poly_chknorm
    or ebp, eax
    inc ebx
    cmp ebx, 5
    jb .Lsg_z
    test ebp, ebp
    jnz .Lsg_rej

    # 4f. w0[i] = w[i] - InvNTT(c_hat * s2_hat[i]); constant-time LowBits check across ALL 6 polys
    xor ebp, ebp                        # fail_accum
    xor ebx, ebx
.Lsg_r0:
    mov eax, ebx
    shl eax, 10
    lea r14, [rsp + 64512 + rax]        # &w0[i] (stores w - cs2)
    lea rdx, [rsp + 35840 + rax]        # &s2_hat[i]
    mov rdi, r14
    lea rsi, [rsp + 76800]
    call poly_pointwise_mont
    mov rdi, r14
    call poly_invntt

    mov eax, ebx
    shl eax, 10
    lea rsi, [rsp + 58368 + rax]        # w[i]
    mov rdi, r14
    mov rdx, r14                        # cs2[i]
    call poly_sub                       # w0[i] = w[i] - cs2[i]
    mov rdi, r14
    call poly_reduce32

    mov rdi, r14
    mov esi, 261692                     # GAMMA2 - BETA
    call poly_lowbits_chknorm
    or ebp, eax
    inc ebx
    cmp ebx, 6
    jb .Lsg_r0
    test ebp, ebp
    jnz .Lsg_rej

    # 4g. h_poly[i] = InvNTT(c_hat * t0_hat[i]); constant-time norm check across ALL 6 polys
    xor ebp, ebp                        # fail_accum
    xor ebx, ebx                        # i = 0..5
.Lsg_ct0:
    mov eax, ebx
    shl eax, 10
    lea r14, [rsp + 70656 + rax]        # &h[i] (holds ct0[i])
    lea rdx, [rsp + 41984 + rax]        # &t0_hat[i]
    mov rdi, r14
    lea rsi, [rsp + 76800]
    call poly_pointwise_mont
    mov rdi, r14
    call poly_invntt
    mov rdi, r14
    call poly_reduce32
    mov rdi, r14
    mov esi, 261888                     # GAMMA2
    call poly_chknorm
    or ebp, eax
    inc ebx
    cmp ebx, 6
    jb .Lsg_ct0
    test ebp, ebp
    jnz .Lsg_rej

    # Compute exact FIPS 204 MakeHint(-ct0[i], w0[i] + ct0[i]) across ALL 6 polys, then check wt(h) <= 55
    xor ebp, ebp                        # total_hints = 0
    xor ebx, ebx
.Lsg_h:
    mov eax, ebx
    shl eax, 10
    lea rdi, [rsp + 70656 + rax]        # h[i] (in-place over ct0[i])
    mov rsi, rdi                        # ct0[i]
    lea rdx, [rsp + 64512 + rax]        # w0[i]
    call poly_make_hint
    add ebp, eax
    inc ebx
    cmp ebx, 6
    jb .Lsg_h
    cmp ebp, 55                         # wt(h) > OMEGA (55)?
    ja .Lsg_rej

    # 5. Accepted! Copy c_tilde -> sig[0..47], pack z[0..4] -> sig[48..3247] and h[0..5] -> sig[3248..3308]
    mov r12, qword ptr [rsp + 80648]    # sig[3309]
    mov rdi, r12
    lea rsi, [rsp + 80664]
    mov ecx, 48
    rep movsb
    xor ebx, ebx
.Lsg_pz:
    imul eax, ebx, 640
    lea rdi, [r12 + 48 + rax]
    mov eax, ebx
    shl eax, 10
    lea rsi, [rsp + 53248 + rax]
    call polyz20_pack
    inc ebx
    cmp ebx, 5
    jb .Lsg_pz

    lea rdi, [r12 + 3248]
    lea rsi, [rsp + 70656]
    call hint_pack

    # 6. Zeroize all 85 KiB of secret stack material & SIMD vector registers!
    mov rdi, rsp
    mov esi, 85256
    call ct_zeroize
    call ct_zeroize_regs

    xor eax, eax
    add rsp, 85256
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.Lsg_err:
    mov rdi, qword ptr [rsp + 80648]
    mov esi, 3309
    call ct_zeroize
    mov rdi, rsp
    mov esi, 85256
    call ct_zeroize
    call ct_zeroize_regs
    mov eax, -1
    add rsp, 85256
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.Lsg_null:
    mov eax, -1
    ret

# ==============================================================================
# FIPS 204 Algorithm 8: ML-DSA-65.Verify_internal(pk, mu[64], sig[3309])
# int mldsa65_verify_internal(const uint8_t sig[3309] /*rdi*/, const uint8_t mu[64] /*rsi*/,
#                             const uint8_t pk[1952] /*rdx*/)
# Returns 0 if signature is cryptographically valid, -1 otherwise!
# ==============================================================================
.global mldsa65_verify_internal
mldsa65_verify_internal:
    test rdi, rdi
    jz .Lv_null
    test rsi, rsi
    jz .Lv_null
    test rdx, rdx
    jz .Lv_null
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    # Allocate 21,640 B with 4 KiB stack probe (21640 = 16*1352 + 8 -> aligned!)
    mov eax, 21640
.Lv_probe:
    cmp eax, 4096
    jbe .Lv_probe_end
    sub rsp, 4096
    mov qword ptr [rsp], 0
    sub eax, 4096
    jmp .Lv_probe
.Lv_probe_end:
    sub rsp, rax
    # Stack frame layout:
    #   [rsp +     0 ..  5119]: z[5]        (5120 B)
    #   [rsp +  5120 .. 11263]: h[6]        (6144 B)
    #   [rsp + 11264 .. 16383]: A_row[5]    (5120 B)
    #   [rsp + 16384 .. 17407]: c_hat       (1024 B)
    #   [rsp + 17408 .. 18431]: t1_poly     (1024 B)
    #   [rsp + 18432 .. 19455]: w_poly      (1024 B)
    #   [rsp + 19456 .. 20287]: mu_w1       ( 832 B: 64 mu + 768 w1')
    #   [rsp + 20288 .. 20335]: ctilde_chk  (  48 B)

    mov r12, rdi                # sig[3309]
    mov r13, rdx                # pk[1952]

    # Copy mu[64] -> mu_w1[0..63]
    lea rdi, [rsp + 19456]
    # rsi = mu already set
    mov ecx, 64
    rep movsb

    # 1. Strictly decode hints h (rejects unsorted, duplicate, overflow, or non-zero padding!)
    lea rdi, [rsp + 5120]
    lea rsi, [r12 + 3248]
    call hint_unpack
    test eax, eax
    jnz .Lv_fail

    # 2. Unpack z[0..4], check ||z||_inf < GAMMA1 - BETA (524092), then NTT(z[j])
    xor ebx, ebx
.Lv_z:
    mov eax, ebx
    shl eax, 10
    lea r14, [rsp + rax]        # &z[j]
    imul eax, ebx, 640
    lea rsi, [r12 + 48 + rax]
    mov rdi, r14
    call polyz20_unpack
    mov rdi, r14
    mov esi, 524092
    call poly_chknorm
    test eax, eax
    jnz .Lv_fail
    mov rdi, r14
    call poly_ntt
    inc ebx
    cmp ebx, 5
    jb .Lv_z

    # 3. c_hat = NTT(SampleInBall(sig[0..47]))
    lea rdi, [rsp + 16384]
    mov rsi, r12
    call poly_challenge
    lea rdi, [rsp + 16384]
    call poly_ntt

    # 4. For each row i = 0..5:
    #    w_poly = InvNTT(A_hat[i] . z_hat - c_hat * NTT(t1[i] << 13))
    #    w1' = UseHint(h[i], w_poly) -> pack into mu_w1[64 + i*128]
    xor ebx, ebx
.Lv_row:
    xor ebp, ebp
.Lv_col:
    mov eax, ebp
    shl eax, 10
    lea rdi, [rsp + 11264 + rax]
    mov rsi, r13                # rho = pk[0..31]
    mov edx, ebp                # col j
    mov ecx, ebx                # row i
    call poly_uniform_a
    inc ebp
    cmp ebp, 5
    jb .Lv_col

    # w_poly = A_row . z_hat
    lea rdi, [rsp + 18432]
    lea rsi, [rsp + 11264]
    lea rdx, [rsp + 0]
    call polyvecl_pointwise_acc

    # t1_poly = c_hat * NTT(t1[i] << 13)
    imul eax, ebx, 320
    lea rsi, [r13 + 32 + rax]
    lea rdi, [rsp + 17408]
    call polyt1_unpack
    lea rdi, [rsp + 17408]
    call poly_shiftl13
    lea rdi, [rsp + 17408]
    call poly_ntt
    lea rdi, [rsp + 17408]
    lea rsi, [rsp + 16384]      # c_hat
    lea rdx, [rsp + 17408]
    call poly_pointwise_mont

    # w_poly = InvNTT(w_poly - t1_poly)
    lea rdi, [rsp + 18432]
    lea rsi, [rsp + 18432]
    lea rdx, [rsp + 17408]
    call poly_sub
    lea rdi, [rsp + 18432]
    call poly_reduce32
    lea rdi, [rsp + 18432]
    call poly_invntt

    # Apply UseHint(h[i], w_poly) across all 256 coeffs -> store in t1_poly, pack -> mu_w1
    mov eax, ebx
    shl eax, 10
    lea rdi, [rsp + 17408]
    lea rsi, [rsp + 18432]
    lea rdx, [rsp + 5120 + rax] # &h[i]
    call poly_use_hint

.Lv_pw1:
    mov eax, ebx
    shl eax, 7
    lea rdi, [rsp + 19456 + 64 + rax]
    lea rsi, [rsp + 17408]
    call polyw1_pack
    inc ebx
    cmp ebx, 6
    jb .Lv_row

    # 5. c_tilde' = SHAKE256(mu || w1'_packed, 48); constant-time compare with sig[0..47]
    lea rdi, [rsp + 20288]
    mov esi, 48
    lea rdx, [rsp + 19456]
    mov ecx, 832
    call shake256_once

    mov rdi, r12                # sig[0..47]
    lea rsi, [rsp + 20288]      # c_tilde'
    mov edx, 48
    call ct_mem_eq_mask
    cmp eax, 0xFF
    jne .Lv_fail

    xor eax, eax
    add rsp, 21640
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.Lv_fail:
    mov eax, -1
    add rsp, 21640
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.Lv_null:
    mov eax, -1
    ret

# ==============================================================================
# High-Level FIPS 204 Pure ML-DSA-65 Sign (Hedged or Deterministic) & Verify
# ==============================================================================

# int mldsa65_sign_hedged(sig[3309] /*rdi*/, msg /*rsi*/, mlen /*rdx*/,
#                         ctx /*rcx*/, ctxlen /*r8*/, sk[4032] /*r9*/)
.global mldsa65_sign_hedged
mldsa65_sign_hedged:
    test rdi, rdi
    jz .Lsh_null
    test r9, r9
    jz .Lsh_null
    push r12
    push r13
    push r14
    sub rsp, 104                # [rsp+0..63]=mu, [rsp+64..95]=rnd
    mov r12, rdi                # sig
    mov r13, r9                 # sk

    # Compute mu = SHAKE256(sk.tr || 0x00 || ctxlen || ctx || msg, 64)
    mov rdi, rsp                # mu
    mov r14, rsi                # msg
    lea rsi, [r13 + 64]         # tr = sk[64..127]
    mov r9, r8                  # ctxlen
    mov r8, rcx                 # ctx
    mov rcx, rdx                # mlen
    mov rdx, r14                # msg
    call mldsa65_compute_mu
    test eax, eax
    jnz .Lsh_err

    # Hedged randomness: 32 bytes from Linux SYS_getrandom(318)
    lea rdi, [rsp + 64]
    mov esi, 32
    call getrandom_full
    test eax, eax
    jnz .Lsh_err

    mov rdi, r12
    mov rsi, rsp                # mu
    mov rdx, r13                # sk
    lea rcx, [rsp + 64]         # rnd
    call mldsa65_sign_internal
    mov r14d, eax

    mov rdi, rsp
    mov esi, 96
    call ct_zeroize
    mov eax, r14d
    add rsp, 104
    pop r14
    pop r13
    pop r12
    ret
.Lsh_err:
    mov rdi, rsp
    mov esi, 96
    call ct_zeroize
    mov eax, -1
    add rsp, 104
    pop r14
    pop r13
    pop r12
    ret
.Lsh_null:
    mov eax, -1
    ret

# int mldsa65_sign_deterministic(sig[3309] /*rdi*/, msg /*rsi*/, mlen /*rdx*/,
#                                ctx /*rcx*/, ctxlen /*r8*/, sk[4032] /*r9*/)
.global mldsa65_sign_deterministic
mldsa65_sign_deterministic:
    test rdi, rdi
    jz .Lsd_null
    test r9, r9
    jz .Lsd_null
    push r12
    push r13
    push r14
    sub rsp, 104
    mov r12, rdi
    mov r13, r9

    mov rdi, rsp
    mov r14, rsi
    lea rsi, [r13 + 64]
    mov r9, r8
    mov r8, rcx
    mov rcx, rdx
    mov rdx, r14
    call mldsa65_compute_mu
    test eax, eax
    jnz .Lsd_err

    # Deterministic: rnd = 32 zero bytes
    lea rdi, [rsp + 64]
    mov esi, 32
    call ct_zeroize

    mov rdi, r12
    mov rsi, rsp
    mov rdx, r13
    lea rcx, [rsp + 64]
    call mldsa65_sign_internal
    mov r14d, eax

    mov rdi, rsp
    mov esi, 96
    call ct_zeroize
    mov eax, r14d
    add rsp, 104
    pop r14
    pop r13
    pop r12
    ret
.Lsd_err:
    mov rdi, rsp
    mov esi, 96
    call ct_zeroize
    mov eax, -1
    add rsp, 104
    pop r14
    pop r13
    pop r12
    ret
.Lsd_null:
    mov eax, -1
    ret

# int mldsa65_verify(sig[3309] /*rdi*/, msg /*rsi*/, mlen /*rdx*/,
#                    ctx /*rcx*/, ctxlen /*r8*/, pk[1952] /*r9*/)
.global mldsa65_verify
mldsa65_verify:
    test rdi, rdi
    jz .Lvf_null
    test r9, r9
    jz .Lvf_null
    push r12
    push r13
    push r14
    push r15
    sub rsp, 136                # [rsp+0..63]=tr, [rsp+64..127]=mu
    mov r12, rdi                # sig
    mov r13, r9                 # pk
    mov r14, rsi                # msg
    mov r15, rdx                # mlen
    push rcx                    # save ctx
    push r8                     # save ctxlen

    # tr = SHAKE256(pk, 64)
    lea rdi, [rsp + 16]         # +16 for 2 pushes
    mov esi, 64
    mov rdx, r13
    mov ecx, 1952
    call shake256_once

    pop r9                      # ctxlen
    pop r8                      # ctx
    lea rdi, [rsp + 64]         # mu
    lea rsi, [rsp + 0]          # tr
    mov rdx, r14                # msg
    mov rcx, r15                # mlen
    call mldsa65_compute_mu
    test eax, eax
    jnz .Lvf_err

    mov rdi, r12                # sig
    lea rsi, [rsp + 64]         # mu
    mov rdx, r13                # pk
    call mldsa65_verify_internal
    add rsp, 136
    pop r15
    pop r14
    pop r13
    pop r12
    ret
.Lvf_err:
    mov eax, -1
    add rsp, 136
    pop r15
    pop r14
    pop r13
    pop r12
    ret
.Lvf_null:
    mov eax, -1
    ret

.section .note.GNU-stack,"",@progbits
