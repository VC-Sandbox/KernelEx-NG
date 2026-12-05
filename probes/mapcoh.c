/* mapcoh.c - MAPCOH.EXE: is a write through a writable file view, after FlushViewOfFile, seen by ReadFile?
 * (Java's MappedByteBuffer.force() then a FileInputStream read: on NT yes, one cache.) Prints what ReadFile sees:
 * right after the view write, after FlushViewOfFile, after UnmapViewOfFile, and with a new handle; then Java's order
 * (mapping and file handle closed while the view stays). Build it as a 4.0 (9x) and a 5.1 (kexnt) program.
 * MAPCOH.EXE [path [pre [seed]]]: pre = the file is first created empty and closed (Java's File.createTempFile);
 * lib = only LoadLibrary(RSABASE.DLL); seed = first open CryptoAPI container "J2SE" + CryptGenRandom, as Java's SecureRandom seeding. */
#include <windows.h>
#include <stdio.h>
#include <wincrypt.h>
static int rd(const char *what, HANDLE h)
{
    BYTE b = 0; DWORD got = 0;
    SetFilePointer(h, 5, NULL, FILE_BEGIN); ReadFile(h, &b, 1, &got, NULL);
    printf("%-34s byte 5 = %u\n", what, b); return b;
}
int main(int argc, char **argv)
{
    const char *path = argc > 1 ? argv[1] : "C:\\MAPCOH.DAT"; int pre = argc > 2;
    static BYTE d[65536]; DWORD w, i; HANDLE f, g, m; BYTE *v;
    for (i = 0; i < sizeof(d); i++) d[i] = (BYTE)i;
    if (argc > 4) printf("LoadLibrary %s %p\n", argv[4], (void *)LoadLibraryA(argv[4]));
    else if (argc > 3 && !lstrcmpA(argv[3], "lib")) printf("LoadLibrary RSABASE %p\n", (void *)LoadLibraryA("RSABASE.DLL"));
    else if (argc > 3) {   /* "seed": what Java 7's SecureRandom seeding does first (WinCAPISeedGenerator.c) */
        HCRYPTPROV p = 0; BYTE r[20]; BOOL ok = CryptAcquireContextA(&p, "J2SE", NULL, PROV_RSA_FULL, 0);
        if (!ok && GetLastError() == (DWORD)NTE_BAD_KEYSET) ok = CryptAcquireContextA(&p, "J2SE", NULL, PROV_RSA_FULL, CRYPT_NEWKEYSET);
        printf("CryptAcquireContext J2SE %d, CryptGenRandom %d\n", ok, ok && CryptGenRandom(p, sizeof(r), r));
        if (ok) CryptReleaseContext(p, 0);
    }
    if (pre) {   /* as Java 7's File.createTempFile (createFileExclusively): NT access bits, FILE_SHARE_DELETE, reparse flag */
        DeleteFileA(path);
        f = CreateFileA(path, 1 | 2 /* FILE_READ_DATA | FILE_WRITE_DATA */, 7, NULL, CREATE_NEW, 0x80 | 0x00200000, NULL);
        printf("pre-create: %p error %lu\n", (void *)f, GetLastError()); CloseHandle(f);
    }
    f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, pre ? OPEN_ALWAYS : CREATE_ALWAYS, 0, NULL);
    WriteFile(f, d, sizeof(d), &w, NULL);
    g = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    rd("before (expect 5):", g);
    m = CreateFileMappingA(f, NULL, PAGE_READWRITE, 0, 0, NULL);
    v = (BYTE *)MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
    if (!v) { printf("map failed %lu\n", GetLastError()); return 1; }
    v[5] = 77;
    rd("after view write (NT: 77):", g);
    printf("FlushViewOfFile %d\n", FlushViewOfFile(v, sizeof(d)));
    rd("after FlushViewOfFile (NT: 77):", g);
    rd("same, through the writing handle:", f);
    v[6] = 88; FlushViewOfFile(v, sizeof(d));
    CloseHandle(m); CloseHandle(f);                     /* Java: channel and file closed, the view stays mapped */
    f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    { BYTE b = 0; DWORD got = 0; SetFilePointer(f, 6, NULL, FILE_BEGIN); ReadFile(f, &b, 1, &got, NULL);
      printf("%-34s byte 6 = %u\n", "Java order: new handle (NT: 88):", b); }
    CloseHandle(f); f = NULL;
    UnmapViewOfFile(v);
    rd("after UnmapViewOfFile (NT: 77):", g);
    CloseHandle(g);
    g = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    rd("new handle after close (NT: 77):", g);
    CloseHandle(g); DeleteFileA(path);
    return 0;
}
