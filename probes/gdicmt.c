/* gdicmt.c - GDICMT <log>: GdiComment records in an enhanced metafile on Windows 98: from 65530 bytes on only the size modulo 65536 is kept, and
 * the answer is TRUE all the same. Screen and default printer. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static DWORD got, sum; static int CALLBACK cb(HDC d, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM l) { if (r->iType == EMR_GDICOMMENT) { const EMRGDICOMMENT *c = (const void *)r; DWORD i; got = c->cbData; for (sum = i = 0; i < got; i++) sum += c->Data[i]; } return 1; }
int main(int c, char **v)
{
    static int n[] = { 100, 1000, 4000, 8000, 8180, 8192, 8200, 9000, 12000, 16000, 16384, 20000, 32000, 32760, 33000, 60000, 65000, 65530, 66000, 100000, 1000000 }; int i, k; FILE *f = fopen(v[1], "a"); BYTE *b = malloc(1100000); char p[200]; char dev[100]; for (i = 0; i < 1100000; i++) b[i] = 1; GetProfileStringA("windows", "device", "", dev, 100); if (strchr(dev, ',')) *strchr(dev, ',') = 0;
    for (k = 0; k < 2; k++) for (i = 0; i < sizeof n / sizeof *n; i++) {
        HDC ref = k ? CreateDCA(NULL, dev, NULL, NULL) : NULL, d = CreateEnhMetaFileA(ref, NULL, NULL, NULL); HENHMETAFILE e; BOOL r; DWORD le, sz; ENHMETAHEADER h; SetLastError(0); r = GdiComment(d, n[i], b); le = GetLastError(); e = CloseEnhMetaFile(d); GetEnhMetaFileHeader(e, sizeof h, &h);
        got = sum = 0; EnumEnhMetaFile(NULL, e, cb, NULL, NULL); sz = GetEnhMetaFileBits(e, 0, NULL); fprintf(f, "%s comment %d: %d (%lu), file %lu bytes %lu records, bits %lu; found %lu, sum %lu\n", k ? "printer" : "screen", n[i], r, le, h.nBytes, h.nRecords, sz, got, sum); DeleteEnhMetaFile(e); if (ref) DeleteDC(ref);
    }
    fclose(f); return 0;
}
