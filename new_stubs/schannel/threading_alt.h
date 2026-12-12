/* mbedTLS MBEDTLS_THREADING_ALT mutex for KEXSCHAN.DLL: a Win32 CRITICAL_SECTION (24 bytes on i386), kept opaque so
 * mbedTLS sources need not include windows.h. Functions are installed by kexschan.c (mbedtls_threading_set_alt). */
#ifndef KEXSCHAN_THREADING_ALT_H
#define KEXSCHAN_THREADING_ALT_H
typedef struct mbedtls_threading_mutex_t {
    void *cs[6];        /* CRITICAL_SECTION */
    int valid;
} mbedtls_threading_mutex_t;
#endif
