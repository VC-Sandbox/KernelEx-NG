/* wordstream.c - WORDSTREAM.EXE > out: Word 2010's (WWLIB.DLL+0x9ee50d) way of taking a Unicode text into a stream: GlobalAlloc(
 * GMEM_FIXED, n) (not zeroed), CreateStreamOnHGlobal(h, TRUE), the n bytes written, Seek(0, STREAM_SEEK_END), a 2-byte
 * terminator written there. On Windows NT the stream's size is GlobalSize = n, so the text is followed by the terminator.
 * Windows 98 reports a rounded GlobalSize: the terminator lands after 0-3 bytes the program never wrote, and those bytes
 * became part of Outlook 2010's mail text ("POP3.@"). The block's unused bytes are made non-zero first (a reused heap
 * block) so junk shows. Build as 4.0 and 6.0. */
#define COBJMACROS
#include <windows.h>
#include <objidl.h>
#include <stdio.h>
int main(void)
{
    ULONG n, bad = 0; CoInitialize(NULL);
    for (n = 2; n <= 40; n += 2) {
        HGLOBAL pre = GlobalAlloc(GMEM_FIXED, n + 3), h; BYTE *p; IStream *st = NULL; ULONG w = 0, got = 0, k; LARGE_INTEGER z; STATSTG ss;
        BYTE back[96]; static const WCHAR term = 0;
        if (pre) { memset(pre, 0x40, n + 3); GlobalFree(pre); }   /* leave '@' bytes behind for the next block */
        h = GlobalAlloc(GMEM_FIXED, n);
        if (!h || FAILED(CreateStreamOnHGlobal(h, TRUE, &st))) { printf("%2lu: failed\n", n); continue; }
        for (k = 0; k < n; k++) { BYTE c = (BYTE)(k & 1 ? 0 : 'a' + k / 2 % 26); IStream_Write(st, &c, 1, &w); }
        z.QuadPart = 0; IStream_Seek(st, z, STREAM_SEEK_END, NULL); IStream_Write(st, &term, 2, &w);
        memset(&ss, 0, sizeof(ss)); IStream_Stat(st, &ss, STATFLAG_NONAME);
        IStream_Seek(st, z, STREAM_SEEK_SET, NULL); IStream_Read(st, back, sizeof(back), &got);
        p = (BYTE *)h;
        printf("%2lu: GlobalSize %3lu stream %3lu  text read: %lu bytes%s\n", n, (unsigned long)GlobalSize(h), ss.cbSize.LowPart, got,
               got != n + 2 ? "   <- junk before the terminator" : "");
        if (got != n + 2) bad++;
        (void)p; IStream_Release(st);
    }
    printf("junk in %lu of 20\n", bad);
    return 0;
}
