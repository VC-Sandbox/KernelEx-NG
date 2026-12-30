Mbed TLS 3.6.8 (LTS), Apache License 2.0 (see LICENSE in this folder), from the official release archive
https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.8/mbedtls-3.6.8.tar.bz2
SHA-256 bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b (matches mbedtls-3.6.8-sha256sum.txt of that
release).

Kept: library/, include/, LICENSE, README.md - unmodified. Left out: 3rdparty/ (Everest, p256-m; not used), tests,
programs, docs, build files of other systems.

Used by KEXSCHAN.DLL (new_stubs/schannel/kexschan.c), the TLS 1.2/1.3 security package of KernelEx-NG. The build
configuration is new_stubs/schannel/kexschan_config.h (TLS client only, no SSE / AES-NI / PadLock code, CRYPT32 / CryptoAPI
for trust anchors and entropy, CRITICAL_SECTION mutexes in threading_alt.h). Built by new_stubs/Makefile into
build/mbedtls/*.o.
