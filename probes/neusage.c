/* neusage.c - NEUSAGE.EXE out [hex]: usage counts of all 16-bit modules, from their databases ("NE" at a selector's base); with a number: sets those of
 * GDI, USER, DDEML and COMM to it (4000h is Windows' limit: the next one makes it 8000h, and no program starts any more). A Windows 98 program. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
int main(int c, char **v)
{
    FILE *o = fopen(v[1], "w"); DWORD i, last = 0, set = c > 2 ? strtoul(v[2], 0, 16) : 0; LDT_ENTRY e; int n = 0;
    for (i = 1; i < 8192; i++) {
        BYTE *h, *s; char m[9] = "";
        if (!GetThreadSelectorEntry(GetCurrentThread(), i << 3 | 7, &e) || !e.HighWord.Bits.Pres) continue;
        h = (BYTE *)(e.BaseLow | (DWORD)e.HighWord.Bytes.BaseMid << 16 | (DWORD)e.HighWord.Bytes.BaseHi << 24);
        if ((DWORD)h == last || (DWORD)h < 0x80000000UL || (DWORD)h >= 0xC0000000UL || IsBadReadPtr(h, 0x40) || *(WORD *)h != 0x454E) continue;
        s = h + *(WORD *)(h + 0x26); if (IsBadReadPtr(s, 9) || !s[0] || s[0] > 8) continue;
        last = (DWORD)h; memcpy(m, s + 1, s[0]); n++;
        if (*(WORD *)(h + 2) >= 20 || set) fprintf(o, "%s=%u ", m, *(WORD *)(h + 2));
        if (set && (!strcmp(m, "GDI") || !strcmp(m, "USER") || !strcmp(m, "DDEML") || !strcmp(m, "COMM"))) { *(WORD *)(h + 2) = (WORD)set; fprintf(o, "-> %lu ", set); }
    }
    fprintf(o, "\n%d modules\n", n); fclose(o); return 0;
}
