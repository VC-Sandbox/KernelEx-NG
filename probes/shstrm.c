/* shstrm.c - SHSTRM.EXE out: SHLWAPI SHCreateStreamOnFileEx (looked up at run time, as a delay load does): create a
 * file stream, write, seek, read back, Stat, then open the existing file read-only and read again. */
#include <windows.h>
#include <objidl.h>
#include <stdio.h>
typedef HRESULT (WINAPI *T)(LPCWSTR, DWORD, DWORD, BOOL, IStream *, IStream **);
int main(int argc, char **argv)
{
    FILE *o; T f; IStream *s = NULL; HRESULT h; ULONG n = 0; char buf[32] = ""; LARGE_INTEGER z; STATSTG st; HMODULE m;
    if (argc < 2 || !(o = fopen(argv[1], "w"))) return 1;
    m = LoadLibraryA("SHLWAPI.DLL"); f = m ? (T)(void *)GetProcAddress(m, "SHCreateStreamOnFileEx") : NULL;
    fprintf(o, "SHCreateStreamOnFileEx %p\n", (void *)f);
    if (!f) { fclose(o); return 2; }
    h = f(L"C:\\SHSTRM.DAT", STGM_CREATE | STGM_READWRITE, FILE_ATTRIBUTE_NORMAL, TRUE, NULL, &s);
    fprintf(o, "create: %08lx\n", h);
    if (SUCCEEDED(h)) {
        h = s->lpVtbl->Write(s, "hello stream", 12, &n); fprintf(o, "write: %08lx %lu\n", h, n);
        z.QuadPart = 6; h = s->lpVtbl->Seek(s, z, STREAM_SEEK_SET, NULL);
        h = s->lpVtbl->Read(s, buf, 31, &n); buf[n] = 0; fprintf(o, "read after seek 6: %08lx %lu [%s]\n", h, n, buf);
        h = s->lpVtbl->Stat(s, &st, STATFLAG_NONAME); fprintf(o, "stat: %08lx size %lu type %lu\n", h, st.cbSize.LowPart, st.type);
        s->lpVtbl->Release(s);
    }
    h = f(L"C:\\SHSTRM.DAT", STGM_READ | STGM_SHARE_DENY_WRITE, 0, FALSE, NULL, &s);
    fprintf(o, "open existing: %08lx\n", h);
    if (SUCCEEDED(h)) { n = 0; h = s->lpVtbl->Read(s, buf, 31, &n); buf[n] = 0; fprintf(o, "read: %08lx %lu [%s]\n", h, n, buf); s->lpVtbl->Release(s); }
    h = f(L"C:\\NO_SUCH_FILE.DAT", STGM_READ, 0, FALSE, NULL, &s); fprintf(o, "missing file: %08lx\n", h);
    fclose(o); return 0;
}
