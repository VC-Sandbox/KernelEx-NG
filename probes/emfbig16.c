/* emfbig16.c - EMFBIG16 <log>: a ready-made enhanced metafile with one comment of 12 to 100 MB: SetEnhMetaFileBits takes up to 16 MB,
 * GetEnhMetaFile from a file all of them; enumerated, played, deleted. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static DWORD got, sum; static int CALLBACK cb(HDC d, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM l) { if (r->iType == EMR_GDICOMMENT) { const EMRGDICOMMENT *c = (const void *)r; DWORD i; got = c->cbData; for (sum = i = 0; i < got; i += 4096) sum += c->Data[i]; } return 1; }
int main(int c, char **v)
{
    static DWORD n[] = { 12, 15, 16, 17, 20, 26, 48, 100 }; int i; FILE *f = fopen(v[1], "a");
    for (i = 0; i < 8; i++) {
        HDC d = CreateEnhMetaFileA(NULL, NULL, NULL, NULL); HENHMETAFILE e, e2; BYTE b[2000], *q; DWORD z, k, dl = n[i] * 1000000, sz = 12 + dl, o, w; ENHMETAHEADER *h; HANDLE g; HDC m = CreateCompatibleDC(NULL); RECT r = { 0, 0, 100, 100 }; int en, pl;
        Rectangle(d, 1, 1, 9, 9); GdiComment(d, 8, "MARKMARK"); Rectangle(d, 20, 20, 29, 29); e = CloseEnhMetaFile(d); z = GetEnhMetaFileBits(e, 2000, b); DeleteEnhMetaFile(e);
        q = malloc(z + sz); for (k = 0; *(DWORD *)(b + k) != EMR_GDICOMMENT; k += *(DWORD *)(b + k + 4)); memcpy(q, b, k); o = *(DWORD *)(b + k + 4); *(DWORD *)(q + k) = EMR_GDICOMMENT; *(DWORD *)(q + k + 4) = sz; *(DWORD *)(q + k + 8) = dl; memset(q + k + 12, 1, dl); memcpy(q + k + sz, b + k + o, z - k - o); z = z - o + sz; h = (void *)q; h->nBytes = z;
        SetLastError(0); e2 = SetEnhMetaFileBits(z, q); fprintf(f, "%lu MB: SetEnhMetaFileBits %p err %lu; ", n[i], e2, GetLastError()); if (e2) DeleteEnhMetaFile(e2); fflush(f);
        g = CreateFileA("C:\\GDC3.EMF", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0); WriteFile(g, q, z, &w, 0); CloseHandle(g); free(q); SetLastError(0); e2 = GetEnhMetaFileA("C:\\GDC3.EMF"); fprintf(f, "file %p err %lu; ", e2, GetLastError()); got = sum = 0; en = EnumEnhMetaFile(NULL, e2, cb, NULL, NULL); SelectObject(m, CreateCompatibleBitmap(GetDC(0), 100, 100)); pl = PlayEnhMetaFile(m, e2, &r);
        fprintf(f, "enum %d got %lu sum %lu play %d; ", en, got, sum, pl); k = DeleteFileA("C:\\GDC3.EMF"); w = DeleteEnhMetaFile(e2); fprintf(f, "delete file open %lu, handle %lu, after %d\n", k, w, DeleteFileA("C:\\GDC3.EMF")); fflush(f);
    }
    fclose(f); return 0;
}
