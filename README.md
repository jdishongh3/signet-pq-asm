# SIGNET-PQ-ASM — 100% Pure x86-64 Assembly NIST FIPS 204 `ML-DSA-65` (Dilithium-3) + 256-Bit AVX2 32-Bit Montgomery NTT & `rdtsc` Dudect Auditor

[![CI](https://github.com/jdishongh3/signet-pq-asm/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/signet-pq-asm/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Language: 100% x86-64 Assembly](https://img.shields.io/badge/x86--64%20Assembly-100%25-22d3ee.svg)](src/mldsa.s)
[![Standard: NIST FIPS 204 ML-DSA-65](https://img.shields.io/badge/NIST-FIPS%20204%20ML--DSA--65-a78bfa.svg)](src/mldsa.s)
[![Binary: 32.9 KB Static 0-libc](https://img.shields.io/badge/Static%20ELF64-32.9%20KB%20(0%20libc)-22c55e.svg)](Makefile)

**Live Interactive Pages:**
- **Project Overview:** [https://jdishongh3.github.io/signet-pq-asm/](https://jdishongh3.github.io/signet-pq-asm/)
- **Interactive `ML-DSA-65`, 32-Bit AVX2 NTT & Malleability Studio:** [https://jdishongh3.github.io/signet-pq-asm/lab.html](https://jdishongh3.github.io/signet-pq-asm/lab.html)
- **Empirical OpenSSL 3.6.5 Interop, SIMD & Dudect Report:** [https://jdishongh3.github.io/signet-pq-asm/report.html](https://jdishongh3.github.io/signet-pq-asm/report.html)

---

## Executive Summary

**`signet-pq-asm`** is a **`33,648`-byte (`32.9 KB`)** stripped, zero-libc, statically linked Linux x86-64 implementation of **NIST FIPS 204 `ML-DSA-65`** (Dilithium-3 post-quantum digital signatures: `k=6, l=5, q=8,380,417, η=4, τ=49, γ₁=2¹⁹, γ₂=261,888, ω=55`) and streaming **NIST FIPS 202 `Keccak-f[1600]`** written **100.0% in hand-assembled Intel-syntax x86-64 assembly** (`5,683` LOC across 7 modules — **0 libc, 0 C/C++, 0 external dependencies, 0 RWX segments, NX stack, and 0 variable-time `div`/`idiv` instructions across the entire cryptographic core**).

It signs and verifies arbitrary files on disk (including **post-quantum self-signing its own `33.6 KB` static ELF64 binary**) and passes **live bilateral cryptographic interoperability with OpenSSL 3.6.5 `ML-DSA-65`** in both directions:

1. **100% Bit-Exact Final NIST FIPS 204 `ML-DSA-65` Compliance:** Implements final FIPS 204 `SHAKE256(xi || 6 || 5)` key-seed expansion, 64-byte `tr = SHAKE256(pk, 64)`, pure domain-separated `M' = 0x00 || len(ctx) || ctx || M` (supporting arbitrary context strings `0..255` B), 48-byte `c_tilde`, both **hedged (`SYS_getrandom(318)`)** and **deterministic** rejection signing, and strict canonical hint decoding rejecting unsorted indices, duplicates, `wt(h) > 55`, and non-zero trailing padding bytes.
2. **All-8-Layer 256-Bit AVX2 32-Bit Montgomery NTT (`q = 8,380,417`, `5.58×` Speedup, Bit-Exact Parity):** Uses `CPUID`+`XGETBV`-gated 8-lane `ymm` arithmetic (`vpmuldq` / `vpmulld` / `vpsubq` / `vpblendd 0xAA`) across **all 8 Cooley-Tukey & Gentleman-Sande layers (`len = 128..1`)** plus 256-bit AVX2 pointwise multiplication, delivering **`2,143 cycles/pair` (`1.77M pairs/sec`)** and **`203.9 µs` KeyGen · `341.0 µs` Sign · `201.1 µs` Verify (`0.54 ms` Sign+Verify)** — nearly `2×` faster than pure C++20 in a `32.9 KB` static binary.
3. **Zero-`div` Constant-Time Auxiliary Primitives & Built-In `rdtsc` Dudect Auditor:** Implements division-free `Power2Round`, `Decompose` (`((a+127)>>7)*1025`), `MakeHint`, branchless `UseHint`, constant-time `poly_chknorm`, and `ct_mem_eq_mask`, backed by CI `objdump` proof of **zero `div`/`idiv` instructions** across `keccak.o`, `ntt.o`, `poly.o`, and `mldsa.o`, plus an embedded hardware `rdtsc` Welch's `t`-test measuring **`|t| = 0.22–0.71` (`< 4.50` constant-time pass)**.
4. **Live Self-Signing & Bilateral OpenSSL 3.6.5 Verification:** `./signet` post-quantum signs its own binary with `ML-DSA-65` and OpenSSL 3.6.5 returns `Signature Verified Successfully`; OpenSSL 3.6.5 signs `./signet` and `./signet verify` returns `VERIFIED`.

---

## Verified Benchmarks & Telemetry (AMD Ryzen Threadripper 3960X, Linux x86-64)

| Benchmark / Metric | Measured Result | Notes |
|---|---|---|
| **Source Composition** | `5,683` LOC — **100.0% Pure x86-64 Assembly** (`7` `.s` files) | `as --64` + `ld -static -nostdlib` |
| **Stripped Binary Size** | **`33,648 bytes` (`32.9 KB`)** (`17,230 B` `.text`, `8,722 B` `.rodata`) | `0` libc, NX stack, `0` RWX |
| **Variable-Time `div`/`idiv`** | **`0` instructions** across `keccak.o`, `ntt.o`, `poly.o`, `mldsa.o` | Verified by `make audit-ct` |
| **32-Bit NTT+InvNTT (Scalar)** | `11,973 cyc/pair` · `316,759 pairs/sec` | Reference constant-time oracle |
| **32-Bit NTT+InvNTT (256-Bit AVX2)** | **`2,143 cyc/pair` · `1,768,908 pairs/sec` (`5.58×` speedup)** | All 8 layers vectorized, bit-exact |
| **`ML-DSA-65 KeyGen`** | **`203.93 µs/op` · `4,903 ops/sec`** (`773,429 cyc/op`) | `1,952 B` pk / `4,032 B` sk |
| **`ML-DSA-65 Sign` (det)** | **`340.99 µs/op` · `2,932 ops/sec`** (`1,293,307 cyc/op`) | Full rejection loop, `3,309 B` sig |
| **`ML-DSA-65 Verify`** | **`201.10 µs/op` · `4,972 ops/sec`** (`762,729 cyc/op`) | Strict canonical hints + norm bound |
| **Hardware `rdtsc` Dudect `\|t\|`** | **`0.22–0.71`** (`702,081` vs `700,573` cyc, `< 4.50` threshold) | Valid vs 1-bit `c_tilde` tamper |
| **Adversarial Verification Suite** | **`12 / 12 PASSED` (`SIG-01` .. `SIG-12`)** | `./signet chaos` |

---

## Live Bilateral OpenSSL 3.6.5 Interoperability Proof (`make interop-openssl`)

```text
$ make self-sign && make interop-openssl
PASS: ./signet self-signed & verified its own static ELF64 binary with ML-DSA-65!
==> Running live bilateral ML-DSA-65 (FIPS 204) interop with OpenSSL...
OK: ML-DSA-65 keypair generated (1952B pk, 4032B sk, mode 0600).
OK: ML-DSA-65 hedged signature written (3309B, NIST FIPS 204).
Signature Verified Successfully
PASS [Dir 1]: signet-pq-asm KeyGen & Sign(./signet) -> OpenSSL 3.6.5 Verify == VERIFIED!
VERIFIED: Valid NIST FIPS 204 ML-DSA-65 signature.
PASS [Dir 2]: OpenSSL 3.6.5 KeyGen & Sign(./signet) -> signet-pq-asm Verify == VERIFIED!
```

### Cross-Verified NIST FIPS 204 `ML-DSA-65` KAT (`./signet kat`)
Deterministic inputs `xi = 00..1f`, `msg = "SIGNET-PQ-ASM NIST FIPS 204 ML-DSA-65 KAT MESSAGE"` — verified bit-identical against **OpenSSL 3.6.5 (`ML-DSA-65`)**:

| Artifact | Verified 256-Bit SHA3-256 Digest |
|---|---|
| **`SHA3-256(pk)`** (`1,952 B`) | `1800725067e388d837d911fe4f66101cc1961b1bb755030dc574272cfb00013f` |
| **`SHA3-256(sig, ctx="")`** (`3,309 B`) | `1d67cf77ad5cfbcdd5befbacbb5083bd43f1e87c2f4f3ed9fb00361b3f07ad06` |
| **`SHA3-256(sig, ctx="signet-v1")`** (`3,309 B`) | `d0efc1f6c845dcb6d4359e5e34a217159ad9d2be31568491e6fb141cb3b8eadb` |

---

## Quick Start (Linux x86-64, Zero Dependencies Beyond `binutils`)

```bash
git clone https://github.com/jdishongh3/signet-pq-asm.git
cd signet-pq-asm
make signet           # Assembles 32.9 KB static zero-libc ./signet binary
make verify-elf       # Verifies 0 libc, NX stack, 0 RWX
make audit-ct         # Verifies 0 div/idiv instructions across all crypto objects
./signet kat          # Verifies OpenSSL 3.6.5 cross-checked FIPS 204 KATs
./signet chaos        # Runs all 12 live verification & forgery scenarios (SIG-01..12)
./signet dudect       # Runs hardware rdtsc Welch's t-test timing audit
./signet bench        # Benchmarks 32-bit Scalar vs AVX2 NTT & ML-DSA-65
make self-sign        # Self-signs & verifies the ./signet binary with ML-DSA-65
make interop-openssl  # Live bilateral OpenSSL >= 3.5 ML-DSA-65 interop test
```

### Real Post-Quantum File Signing CLI Usage
```bash
./signet keygen release.pk release.sk
./signet sign release.sk ./my_artifact.tar.gz release.sig "prod-release-v1"
./signet verify release.pk ./my_artifact.tar.gz release.sig "prod-release-v1"
```

---

## Repository Layout

| File | LOC | Responsibility |
|---|---:|---|
| [`src/sys.s`](src/sys.s) | `538` | Raw x86-64 Linux syscalls (`getrandom`, `openat`, `fstat`, `mmap`, `mlock`, `madvise`, `prctl`, `clock_gettime`), `ct_mem_eq_mask`/`ct_zeroize`, `CPUID`+`XGETBV`, serialized `rdtsc` |
| [`src/keccak.s`](src/keccak.s) | `396` | Incremental streaming constant-time NIST FIPS 202 `Keccak-f[1600]` sponge (`SHA3-256`, `SHAKE128`, `SHAKE256`) supporting arbitrary file sizes |
| [`src/ntt.s`](src/ntt.s) | `912` | Bit-exact Scalar & all-8-layer 256-bit AVX2 32-bit Montgomery NTT / InvNTT (`vpmuldq`/`vpblendd 0xAA`, `q=8380417`, `QINV=58728449`, `F_INV=41978`) + AVX2 PointwiseMul |
| [`src/poly.s`](src/poly.s) | `1,018` | Zero-`div` `Power2Round`, `Decompose`, `MakeHint`, branchless `UseHint`, `poly_chknorm`, `t1`/`t0`/`η=4`/`z20`/`w1` codecs, strict canonical `hint_pack`/`hint_unpack`, and `SampleInBall`/`ExpandMask` |
| [`src/mldsa.s`](src/mldsa.s) | `1,100` | Complete FIPS 204 `ML-DSA-65` KeyGen, hedged & deterministic rejection signing (with cached 6×5 `A_hat` & stack probing), domain-separated `compute_mu`, Verify, and secret zeroization |
| [`src/audit.s`](src/audit.s) | `1,379` | OpenSSL 3.6.5-verified FIPS 204 KATs, `12/12` live forgery/malleability/vault suite (`SIG-01`..`SIG-12`), `20k`-pair 32-bit Scalar vs AVX2 NTT + `ML-DSA-65` benchmark, and hardware `rdtsc` Dudect auditor |
| [`src/main.s`](src/main.s) | `340` | Zero-libc `_start` CLI (`keygen`, `sign`, `verify`, `kat`, `chaos`, `bench`, `dudect`, `cpuid`, `help`) |

---

## Author & Portfolio Context

Created by **Jacob William Dishongh** (`@jdishongh3`) — Principal AI Security Architect, Systems Security Engineer, and author of *The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security* (ISBN `979-8-1541-3749-9`).

Part of the **21-Layer Vertical Security Architecture** at [github.com/jdishongh3](https://github.com/jdishongh3) as **Layer 4: Bare-Metal Post-Quantum Digital Signatures (`ML-DSA-65` + 32-Bit AVX2 NTT)** — completing a 5-layer 100% pure x86-64 Assembly bare-metal silicon foundation alongside [`sigil-asm`](https://github.com/jdishongh3/sigil-asm) (Layer 0), [`anvil-asm`](https://github.com/jdishongh3/anvil-asm) (Layer 1), [`razor-asm`](https://github.com/jdishongh3/razor-asm) (Layer 2), and [`lattice-asm`](https://github.com/jdishongh3/lattice-asm) (Layer 3).
