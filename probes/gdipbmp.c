/* gdipbmp.c: BMP files through GDI+: rows stored top down, color masks, RLE, and damaged headers.
 * One process for each case, because LoadImage of Windows 98 ends the program at some of them.
 *   gdipbmp gdiplus.dll out.txt
 * Build: i686-w64-mingw32-gcc -O1 -o GDIPBMP.EXE gdipbmp.c -lole32 -luuid */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct { UINT32 ver; void *cb; BOOL a, b; } GSI;
#define G(n) ((int (WINAPI *)())GetProcAddress(g, #n))
#pragma pack(push, 1)
typedef struct { WORD bm; DWORD size, zero, at, head; LONG w, h; WORD planes, bits; DWORD how, bytes, x, y, used, imp; } HEAD;
#pragma pack(pop)
static const struct { const char *name; int h, bits, how, size, used; } c[] = {
    { "24 bit", 9, 24, 0, 0, 0 }, { "24 bit, top down", -9, 24, 0, 0, 0 }, { "8 bit, top down", -9, 8, 0, 0, 0 }, { "16 bit", 9, 16, 0, 0, 0 },
    { "16 bit, masks 565", 9, 16, 3, 0, 0 }, { "32 bit, masks", 9, 32, 3, 0, 0 }, { "8 bit, RLE", 9, 8, 1, 0, 0 },
    { "24 bit, height damaged", -1, 24, 0, 0, 0 }, { "8 bit, colors damaged", 9, 8, 0, 0, -1 }, { "24 bit, size damaged", 9, 24, 0, 0x7fffffff, 0 } };
int main(int argc, char **argv)
{
    char cmd[700]; int i, n; FILE *o;
    if (argc < 3) return printf("gdipbmp gdiplus.dll out.txt\n");
    if (argc < 4) {
        DeleteFileA(argv[2]);
        for (i = 0; i < (int)(sizeof(c) / sizeof(*c)); i++) {
            STARTUPINFOA si = { sizeof(si) }; PROCESS_INFORMATION pi; DWORD code = 0;
            sprintf(cmd, "\"%s\" \"%s\" \"%s\" %d", argv[0], argv[1], argv[2], i);
            if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
                if (WaitForSingleObject(pi.hProcess, 20000)) TerminateProcess(pi.hProcess, 99);
                GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
            }
            if (code) { o = fopen(argv[2], "a"); fprintf(o, " ENDED %08lx\n", code); fclose(o); }
        }
        return 0;
    }
    {
        static BYTE f[8000]; HEAD *h = (HEAD *)f; BYTE *p; IStream *st; ULONG got; LARGE_INTEGER z = {{0}}; GSI gs = { 1 }; ULONG_PTR tok; void *img = NULL;
        UINT w = 0, hh = 0, x, y; DWORD sum = 0, px; HMODULE g; int st0;
        SetErrorMode(0x8003); i = atoi(argv[3]); CoInitialize(NULL); g = LoadLibraryA(argv[1]); G(GdiplusStartup)(&tok, &gs, NULL);
        h->bm = 0x4D42; h->head = 40; h->w = 13; h->h = c[i].h; h->planes = 1; h->bits = (WORD)c[i].bits; h->how = c[i].how; h->used = c[i].used;
        p = f + 54;
        if (c[i].bits == 8) for (n = 0; n < 1024; n++) *p++ = (n & 3) == 3 ? 0 : (BYTE)(n * 7 + (n >> 3));
        if (c[i].how == 3) { DWORD m[3] = { 0xFF0000, 0xFF00, 0xFF }; if (c[i].bits == 16) { m[0] = 0xF800; m[1] = 0x7E0; m[2] = 0x1F; } memcpy(p, m, 12); p += 12; }
        h->at = (DWORD)(p - f);
        if (c[i].how == 1) for (n = 0; n < 9; n++) { *p++ = 8; *p++ = (BYTE)(n * 9); *p++ = 0; *p++ = 5; memcpy(p, "\1\2\3\4\5", 6); p += 6; *p++ = 0; *p++ = n == 8; }
        else for (n = (13 * c[i].bits + 31) / 32 * 4 * 9; n; n--) *p++ = (BYTE)(n * 37 + (n >> 4));
        h->size = (DWORD)(p - f); h->bytes = c[i].size ? (DWORD)c[i].size : h->size - h->at;
        o = fopen(argv[2], "a"); fprintf(o, "%-24s", c[i].name); fflush(o);
        CreateStreamOnHGlobal(NULL, TRUE, &st); IStream_Write(st, f, h->size, &got); IStream_Seek(st, z, 0, NULL);
        st0 = G(GdipLoadImageFromStream)(st, &img);
        if (!st0) { G(GdipGetImageWidth)(img, &w); G(GdipGetImageHeight)(img, &hh); }
        for (y = 0; y < hh; y++) for (x = 0; x < w; x++) { px = 0; G(GdipBitmapGetPixel)(img, x, y, &px); sum = (sum << 5 | sum >> 27) ^ px; }
        fprintf(o, " load %d %ux%u sum %08lx heap %s\n", st0, w, hh, sum, HeapValidate(GetProcessHeap(), 0, NULL) ? "ok" : "BAD"); fclose(o);
        ExitProcess(0);
    }
}
