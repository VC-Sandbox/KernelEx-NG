/* KEXSCHAN.DLL internals shared by kexschan.c and revoke.c */
#ifndef KEXSCHAN_INT_H
#define KEXSCHAN_INT_H
#include <windows.h>
extern CRITICAL_SECTION ks_lock;
void ks_log(const char *fmt, ...);
long long kexschan_time(long long *t);
enum { KS_REV_GOOD, KS_REV_REVOKED, KS_REV_OFFLINE, KS_REV_NONE };
int ks_global_init(void);
int ks_revocation(unsigned char *const *ders, const size_t *lens, int n, int which);
#define KS_MAX_CHAIN 12
#endif
