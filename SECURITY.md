# Security Policy & Post-Quantum Signature Hardening Scope

`signet-pq-asm` (https://github.com/jdishongh3/signet-pq-asm) is a **100% pure x86-64 Assembly**, zero-libc reference implementation of **NIST FIPS 204 `ML-DSA-65`** (Dilithium-3) and **NIST FIPS 202 `Keccak-f[1600]`**, engineered with 256-bit AVX2 32-bit Montgomery NTT acceleration, zero variable-time `div`/`idiv` opcodes, strict canonical hint decoding against signature malleability, hedged signing via `SYS_getrandom(318)`, RAM secret vault zeroization (`mlock`/`MADV_DONTDUMP`/`PR_SET_DUMPABLE=0`), and continuous hardware `rdtsc` Dudect timing verification.

## Reporting a Vulnerability

If you discover a constant-time violation, signature-malleability edge case, arithmetic bug, or FIPS 204 compliance issue, please open a private GitHub Security Advisory at `https://github.com/jdishongh3/signet-pq-asm/security/advisories/new`.
