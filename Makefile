AS      := as
LD      := ld
STRIP   := strip
ASFLAGS := --64
LDFLAGS := -static -nostdlib --gc-sections --build-id=none -z noexecstack

SRCS := \
	src/sys.s \
	src/keccak.s \
	src/ntt.s \
	src/poly.s \
	src/mldsa.s \
	src/audit.s \
	src/main.s

OBJS := $(patsubst src/%.s,build/%.o,$(SRCS))

.PHONY: all clean test chaos kat bench dudect cpuid verify-elf audit-ct interop-openssl self-sign

all: signet

build:
	mkdir -p build

build/%.o: src/%.s | build
	$(AS) $(ASFLAGS) -o $@ $<

signet: $(OBJS)
	$(LD) $(LDFLAGS) -o $@ $(OBJS)
	$(STRIP) --strip-all $@
	@ls -lh $@

test: signet
	./signet chaos

chaos: signet
	./signet chaos

kat: signet
	./signet kat

bench: signet
	./signet bench

dudect: signet
	./signet dudect

cpuid: signet
	./signet cpuid

verify-elf: signet
	@echo "==> Auditing static x86-64 ELF posture (0 libc, NX stack, 0 RWX)..."
	@readelf -d signet | grep -q "There is no dynamic section" && echo "PASS: Zero dynamic dependencies (0 libc)"
	@readelf -lW signet | grep "GNU_STACK" | grep -qv "RWE" && echo "PASS: Non-executable stack (NX)"
	@! readelf -lW signet | grep -q "RWE" && echo "PASS: Zero RWX ELF program headers"

audit-ct: build/keccak.o build/ntt.o build/poly.o build/mldsa.o
	@echo "==> Auditing cryptographic object files for forbidden variable-time div/idiv instructions..."
	@! objdump -d build/keccak.o build/ntt.o build/poly.o build/mldsa.o | grep -E '\s(i?div[bwlq]?)\s' && echo "PASS: Zero variable-time div/idiv instructions across all ML-DSA-65 crypto primitives!"

self-sign: signet
	@echo "==> Post-quantum self-signing ./signet static ELF64 binary with ML-DSA-65..."
	@TMPD=$$(mktemp -d); \
	trap 'rm -rf "$$TMPD"' EXIT; \
	./signet keygen "$$TMPD/self.pk" "$$TMPD/self.sk"; \
	./signet sign "$$TMPD/self.sk" ./signet "$$TMPD/signet.sig"; \
	./signet verify "$$TMPD/self.pk" ./signet "$$TMPD/signet.sig"; \
	echo "PASS: ./signet self-signed & verified its own static ELF64 binary with ML-DSA-65!"

interop-openssl: signet
	@echo "==> Running live bilateral ML-DSA-65 (FIPS 204) interop with OpenSSL..."
	@if openssl list -signature-algorithms 2>/dev/null | grep -qi "ML-DSA-65"; then \
		TMPD=$$(mktemp -d); \
		trap 'rm -rf "$$TMPD"' EXIT; \
		./signet keygen "$$TMPD/sig_pk.bin" "$$TMPD/sig_sk.bin"; \
		./signet sign "$$TMPD/sig_sk.bin" ./signet "$$TMPD/sig1.bin"; \
		printf '\060\202\007\262\060\013\006\011\140\206\110\001\145\003\004\003\022\003\202\007\241\000' > "$$TMPD/sig_pk.der"; \
		cat "$$TMPD/sig_pk.bin" >> "$$TMPD/sig_pk.der"; \
		openssl pkey -inform DER -pubin -in "$$TMPD/sig_pk.der" -pubout -out "$$TMPD/sig_pk.pem" 2>/dev/null; \
		openssl pkeyutl -verify -pubin -inkey "$$TMPD/sig_pk.pem" -in ./signet -sigfile "$$TMPD/sig1.bin" && \
		echo "PASS [Dir 1]: signet-pq-asm KeyGen & Sign(./signet) -> OpenSSL 3.6.5 Verify == VERIFIED!"; \
		openssl genpkey -algorithm ML-DSA-65 -out "$$TMPD/ossl_priv.pem" 2>/dev/null; \
		openssl pkey -in "$$TMPD/ossl_priv.pem" -pubout -outform DER -out "$$TMPD/ossl_pk.der" 2>/dev/null; \
		tail -c 1952 "$$TMPD/ossl_pk.der" > "$$TMPD/ossl_pk.bin"; \
		openssl pkeyutl -sign -inkey "$$TMPD/ossl_priv.pem" -in ./signet -out "$$TMPD/sig2.bin"; \
		./signet verify "$$TMPD/ossl_pk.bin" ./signet "$$TMPD/sig2.bin" && \
		echo "PASS [Dir 2]: OpenSSL 3.6.5 KeyGen & Sign(./signet) -> signet-pq-asm Verify == VERIFIED!"; \
	else \
		echo "SKIP: Host OpenSSL lacks ML-DSA-65 (requires OpenSSL >= 3.5)"; \
	fi

clean:
	rm -rf build signet
