/* neusage_ext.c - usage counts of Windows' 16-bit modules (2026-12-30)
 *
 * Windows 98's 32-bit system DLLs (SHELL32, COMCTL32, WINMM, VERSION, ...) load their 16-bit halves for each process. A process that ends
 * by itself gives them back; one that is ended with TerminateProcess does not, and that is how browsers end nearly all of theirs
 * (some 12 to 24 counts of GDI and USER each). KRNL386 counts up to 4000h; the next one makes it 8000h, LoadLibrary16 fails from then on, and no program
 * starts any more, not even one for Windows 98 ("The KEXBASEN.DLL file cannot start", "Failed to get unicows proc addr"), until Windows
 * is restarted. Measured with Chrome, Edge and Chromium opened and closed 43 times (some 1350 processes). Lowering the counts of USER, GDI, DDEML
 * and COMM in that Windows made every program start again.
 *
 * At the start of a modern program: once GDI's count has reached 3000h, 1000h are taken off every count from 2800h on (USER, DDEML and
 * COMM stay within some 50 of GDI). What stays (1800h or more) is above what living processes can hold (250 processes with 24 each
 * are 1770h), so no module is unloaded early. A count that stands at 8000h already comes down in steps. */
#include "kexnt_common.h"
#include <string.h>

#define NE_HIGH 0x3000                                    /* GDI: time to do it */
#define NE_LOW  0x2800                                    /* every module from here on */
#define NE_TAKE 0x1000

/* the module database of a 16-bit module: "NE", its count at +2, the resident names at +26h (the first is its own) */
static BOOL ne_header(const BYTE *h, const char *name)
{
    int n = lstrlenA(name); const BYTE *s;
    if ((DWORD)h < 0x80000000UL || (DWORD)h >= 0xC0000000UL || IsBadReadPtr(h, 0x40) || *(const WORD *)h != 0x454E) return FALSE;
    s = h + *(const WORD *)(h + 0x26);
    if (*(const WORD *)(h + 0x26) < 0x40 || IsBadReadPtr(s, 9) || !s[0] || s[0] > 8) return FALSE;
    return !n || (s[0] == n && !memcmp(s + 1, name, n));
}
/* name: that module's database; NULL: takes NE_TAKE off every count from NE_LOW on */
static BYTE *ne_scan(const char *name, int *lowered)
{
    LDT_ENTRY e; HANDLE me = GetCurrentThread(); DWORD i, last = 0; BYTE *h;
    for (i = 1; i < 8192; i++) {
        if (!GetThreadSelectorEntry(me, i << 3 | 7, &e) || !e.HighWord.Bits.Pres) continue;
        h = (BYTE *)(e.BaseLow | (DWORD)e.HighWord.Bytes.BaseMid << 16 | (DWORD)e.HighWord.Bytes.BaseHi << 24);
        if ((DWORD)h == last || !ne_header(h, name ? name : "")) continue;
        last = (DWORD)h;
        if (name) return h;
        if (*(volatile WORD *)(h + 2) >= NE_LOW && !IsBadWritePtr(h, 4)) {
            __asm__ volatile("lock; subw %1, %0" : "+m"(*(volatile WORD *)(h + 2)) : "ir"((WORD)NE_TAKE) : "cc"); (*lowered)++;
        }
    }
    return NULL;
}
void kex_ne_usage(void)
{
    void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
    static const char key[] = "Software\\KernelEx\\KexNG", val[] = "GdiModule";   /* where GDI's database is; checked before use, so an old one does no harm */
    DWORD le = GetLastError(), v = 0, n = sizeof(v), t, was; HKEY k; int low = 0;
    if (GetVersion() < 0x80000000UL || RegOpenKeyExA(HKEY_LOCAL_MACHINE, key, 0, KEY_ALL_ACCESS, &k) != ERROR_SUCCESS) { SetLastError(le); return; }
    if (RegQueryValueExA(k, val, NULL, &t, (BYTE *)&v, &n) != ERROR_SUCCESS || t != REG_DWORD) v = 0;
    if (!ne_header((BYTE *)v, "GDI")) { v = (DWORD)ne_scan("GDI", NULL); if (v) RegSetValueExA(k, val, 0, REG_DWORD, (BYTE *)&v, sizeof(v)); }
    RegCloseKey(k);
    if (v && (was = *(volatile WORD *)(v + 2)) >= NE_HIGH) {
        for (t = 0; t < 8 && *(volatile WORD *)(v + 2) >= NE_HIGH; t++) ne_scan(NULL, &low);
        kex_crashnote("usage counts of 16-bit modules lowered (GDI before, after, modules)", was, *(volatile WORD *)(v + 2), (DWORD)low, 0);
    }
    SetLastError(le);
}
