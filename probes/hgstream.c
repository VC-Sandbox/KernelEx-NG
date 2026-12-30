/* hgstream.c - HGSTREAM.EXE > out: Outlook 2010's way of handing a text over (OUTLOOK.EXE+0x107f8e): GlobalAlloc(GMEM_MOVEABLE |
 * GMEM_ZEROINIT, n), copy n bytes, CreateStreamOnHGlobal(h, TRUE), IStream::SetSize(n). Prints, for n = 85..100, GlobalSize,
 * the stream's Stat size after SetSize, how many bytes Read gives back from the start, and the bytes past n in the block.
 * Windows NT: Stat and Read say n. Build as 4.0 (Windows 98's own functions) and 6.0 (kexnt). */
#define COBJMACROS
#include <windows.h>
#include <objidl.h>
#include <stdio.h>
int main(void)
{
    SIZE_T n; BYTE src[128], back[160];
    CoInitialize(NULL);
    for (n = 0; n < sizeof(src); n++) src[n] = (BYTE)('a' + n % 26);
    printf("   n GlobalSize SetSize Stat  Read  bytes past n in the block\n");
    for (n = 85; n <= 100; n++) {
        HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, n); BYTE *p; IStream *st = NULL; STATSTG ss; ULARGE_INTEGER u;
        LARGE_INTEGER z; ULONG got = 0; HRESULT hs = E_FAIL; SIZE_T gs = GlobalSize(h), k;
        if (!h || !(p = (BYTE *)GlobalLock(h))) { printf("alloc failed\n"); continue; }
        memcpy(p, src, n);
        printf("%4lu %10lu ", (unsigned long)n, (unsigned long)gs);
        printf(" past:"); for (k = n; k < gs && k < n + 8; k++) printf(" %02x", p[k]);
        GlobalUnlock(h);
        if (FAILED(CreateStreamOnHGlobal(h, TRUE, &st))) { printf(" stream failed\n"); continue; }
        u.QuadPart = n; hs = IStream_SetSize(st, u);
        memset(&ss, 0, sizeof(ss)); IStream_Stat(st, &ss, STATFLAG_NONAME);
        z.QuadPart = 0; IStream_Seek(st, z, STREAM_SEEK_SET, NULL); IStream_Read(st, back, sizeof(back), &got);
        printf("  | SetSize %08lx Stat %lu Read %lu%s\n", (unsigned long)hs, (unsigned long)ss.cbSize.LowPart, got, got != n || ss.cbSize.LowPart != n ? "  <- not n" : "");
        IStream_Release(st);
    }
    return 0;
}
