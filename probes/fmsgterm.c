/* fmsgterm.c - FMSGTERM <out>: is FormatMessageW's text terminated? System message 2 with ALLOCATE_BUFFER and with a
 * caller buffer, with and without IGNORE_INSERTS: return value, wcslen of the result, the bytes just after it. */
#include <windows.h>
#include <stdio.h>
static void one(FILE *o, const char *what, DWORD fl)
{
    WCHAR *p = NULL, b[512]; DWORD r; int i, n;
    for (i = 0; i < 512; i++) b[i] = 0xABCD;
    SetLastError(0);
    if (fl & FORMAT_MESSAGE_ALLOCATE_BUFFER) r = FormatMessageW(fl, NULL, 2, 0, (LPWSTR)&p, 0, NULL);
    else { r = FormatMessageW(fl, NULL, 2, 0, b, 512, NULL); p = b; }
    fprintf(o, "%s: return %lu err %lu", what, r, GetLastError());
    if (r && p) {
        n = 0; while (n < 600 && p[n]) n++;
        fprintf(o, " wcslen %d (stopped %s) after:", n, n >= 600 ? "NO" : "ok");
        for (i = r; i < (int)r + 4; i++) fprintf(o, " %04x", p[i]);
        fprintf(o, " LocalSize %lu", (fl & FORMAT_MESSAGE_ALLOCATE_BUFFER) ? (unsigned long)LocalSize(p) : 0UL);
    }
    fprintf(o, "\n");
}
int main(int argc, char **argv)
{
    FILE *o = fopen(argc > 1 ? argv[1] : "FMSGTERM.TXT", "w");
    one(o, "ALLOCATE|SYSTEM|IGNORE", FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS);
    one(o, "ALLOCATE|SYSTEM", FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM);
    one(o, "buffer|SYSTEM|IGNORE", FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS);
    one(o, "buffer|SYSTEM", FORMAT_MESSAGE_FROM_SYSTEM);
    fclose(o); return 0;
}
