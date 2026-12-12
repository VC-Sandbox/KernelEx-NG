/* ufw.c: the Windows calls Chromium's updater metainstaller (ChromeStandaloneSetup.exe) makes to unpack itself
 * (chrome/updater/win/installer/installer.cc, pe_resource.cc, chrome/installer/util/lzma_util.cc,
 * unbuffered_file_writer.cc, third_party/lzma_sdk/google/seven_zip_reader.cc), one step at a time, each result
 * logged. Used to find which step fails on Windows 98 ("Setup error: UNPACKING_FAILED"). Subsystem 6.0 (kexnt).
 * usage: UFW <log> <setup.exe> [MB for the extend mapping = 160] */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

static FILE *lg;
#define R(fmt, ...) do { fprintf(lg, fmt "\n", ##__VA_ARGS__); fflush(lg); } while (0)

typedef struct { BYTE del; } DISP;
static BOOL (WINAPI *pSFIBH)(HANDLE, int, LPVOID, DWORD);

static WCHAR g_res[64]; static int g_found;
static BOOL CALLBACK onres(HMODULE m, LPCWSTR type, LPWSTR name, LONG_PTR ctx)
{
    if (IS_INTRESOURCE(name)) { R("  resource id %u", (unsigned)(ULONG_PTR)name); return TRUE; }
    R("  resource name %ls", name);
    if (!g_found) { lstrcpynW(g_res, name, 64); g_found = 1; }
    return TRUE;
}

int main(int argc, char **argv)
{
    WCHAR tmp[MAX_PATH], dir[MAX_PATH], arc[MAX_PATH], out[MAX_PATH], tf[MAX_PATH], setup[MAX_PATH];
    HMODULE m; HRSRC r; HGLOBAL g; const BYTE *data; DWORD size, w, i; HANDLE h, h2, map; BYTE *view;
    DWORD mb = argc > 3 ? atoi(argv[3]) : 160;
    if (argc < 3 || !(lg = fopen(argv[1], "w"))) return 1;
    MultiByteToWideChar(CP_ACP, 0, argv[2], -1, setup, MAX_PATH);
    pSFIBH = (void *)GetProcAddress(GetModuleHandleA("kernel32"), "SetFileInformationByHandle");
    R("SetFileInformationByHandle %p", pSFIBH);

    /* 1. CreateSecureTempDir ~ a new folder under %TEMP% */
    GetTempPathW(MAX_PATH, tmp); wsprintfW(dir, L"%lsufw%lu", tmp, GetTickCount());
    R("1 CreateDirectoryW %ls -> %d err %lu", dir, CreateDirectoryW(dir, NULL), GetLastError());

    /* 2. the B7 resource, as pe_resource.cc */
    m = LoadLibraryExW(setup, NULL, LOAD_LIBRARY_AS_DATAFILE);
    R("2 LoadLibraryExW datafile -> %p err %lu", m, GetLastError());
    if (!m) return 2;
    R("  EnumResourceNamesW B7 -> %d err %lu", EnumResourceNamesW(m, L"B7", onres, 0), GetLastError());
    if (!g_found) return 3;
    r = FindResourceW(m, g_res, L"B7"); size = r ? SizeofResource(m, r) : 0;
    g = r ? LoadResource(m, r) : NULL; data = g ? LockResource(g) : NULL;
    R("  FindResourceW %p size %lu LoadResource %p Lock %p err %lu", r, size, g, data, GetLastError());
    if (!data) return 4;
    wsprintfW(arc, L"%ls\\%ls", dir, g_res);
    h = CreateFileW(arc, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    R("  CreateFileW %ls -> %p err %lu", arc, h, GetLastError());
    for (i = 0; h != INVALID_HANDLE_VALUE && i < size; i += 8 << 20) {
        DWORD n = size - i < (8u << 20) ? size - i : 8u << 20;
        if (!WriteFile(h, data + i, n, &w, NULL) || w != n) { R("  WriteFile at %lu n %lu -> wrote %lu err %lu", i, n, w, GetLastError()); break; }
    }
    R("  wrote %lu of %lu; CloseHandle %d", i < size ? i : size, size, CloseHandle(h));

    /* 3. OpenArchive: FLAG_OPEN|READ|WIN_EXCLUSIVE_WRITE|WIN_SHARE_DELETE, then Duplicate */
    h = CreateFileW(arc, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    R("3 open archive -> %p err %lu size %lu", h, GetLastError(), GetFileSize(h, NULL));
    h2 = NULL; R("  DuplicateHandle %d err %lu", DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &h2, 0, FALSE, DUPLICATE_SAME_ACCESS), GetLastError());
    map = CreateFileMappingW(h2, NULL, PAGE_READONLY, 0, 0, NULL);
    view = map ? MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0) : NULL;
    R("  read-only mapping %p view %p err %lu first %02x%02x", map, view, GetLastError(), view ? view[0] : 0, view ? view[1] : 0);
    if (view) UnmapViewOfFile(view); if (map) CloseHandle(map);

    /* 4. OnTempFileRequest: CreateTemporaryFileInDir + CREATE_ALWAYS|READ|WRITE|excl|TEMPORARY|DELETE_ON_CLOSE|SHARE_DELETE */
    R("4 GetTempFileNameW %u err %lu", GetTempFileNameW(dir, L"", 0, tf), GetLastError());
    h = CreateFileW(tf, GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_DELETE, NULL, CREATE_ALWAYS,
                    FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    R("  temp file %ls -> %p err %lu", tf, h, GetLastError());
    /* ExtractIntoTempFile: MemoryMappedFile READ_WRITE_EXTEND of a Duplicate()d handle */
    h2 = NULL; DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &h2, 0, FALSE, DUPLICATE_SAME_ACCESS);
    {   LARGE_INTEGER sz; sz.QuadPart = (LONGLONG)mb << 20;
        /* base::MemoryMappedFile::MapFileRegionToMemory READ_WRITE_EXTEND: file.SetLength? no - CreateFileMapping with the size */
        map = CreateFileMappingW(h2, NULL, PAGE_READWRITE, sz.HighPart, sz.LowPart, NULL);
        R("  extend mapping %lu MB -> %p err %lu", mb, map, GetLastError());
        view = map ? MapViewOfFile(map, FILE_MAP_WRITE, 0, 0, (SIZE_T)sz.QuadPart) : NULL;
        R("  MapViewOfFile write -> %p err %lu", view, GetLastError());
        if (view) { view[0] = 1; view[sz.QuadPart - 1] = 2; R("  touched first/last byte"); UnmapViewOfFile(view); }
        if (map) CloseHandle(map);
    }
    CloseHandle(h2); CloseHandle(h);
    R("  temp file after close: attrs %lx (expect gone)", GetFileAttributesW(tf));

    /* 5. UnbufferedFileWriter::Create + Commit */
    wsprintfW(out, L"%ls\\updater.7z", dir);
    h = CreateFileW(out, GENERIC_WRITE | DELETE, FILE_SHARE_DELETE, NULL, CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH, NULL);
    R("5 unbuffered CreateFileW -> %p err %lu", h, GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        DISP d = { 1 }; BYTE *buf; DWORD fsz = 3 * 4096 + 100;
        if (pSFIBH) R("  DeleteOnClose(true) -> %d err %lu", pSFIBH(h, 4 /*FileDispositionInfo*/, &d, sizeof(d)), GetLastError());
        {   HANDLE v = CreateFileW(L"\\\\.\\C:", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            R("  volume handle (drive info) -> %p err %lu", v, GetLastError()); if (v != INVALID_HANDLE_VALUE) CloseHandle(v); }
        buf = VirtualAlloc(NULL, 4 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        memset(buf, 'x', 4 * 4096);
        R("  WriteFile 16 KB unbuffered -> %d wrote %lu err %lu", WriteFile(h, buf, 4 * 4096, &w, NULL), w, GetLastError());
        {   LARGE_INTEGER eof; eof.QuadPart = fsz;
            if (pSFIBH) R("  EndOfFile %lu -> %d err %lu", fsz, pSFIBH(h, 6 /*FileEndOfFileInfo*/, &eof, sizeof(eof)), GetLastError()); }
        d.del = 0;
        if (pSFIBH) R("  DeleteOnClose(false) -> %d err %lu", pSFIBH(h, 4, &d, sizeof(d)), GetLastError());
        {   FILETIME ft; GetSystemTimeAsFileTime(&ft); R("  SetFileTime -> %d err %lu", SetFileTime(h, NULL, NULL, &ft), GetLastError()); }
        R("  CloseHandle %d", CloseHandle(h));
        {   WIN32_FILE_ATTRIBUTE_DATA a; BOOL ok = GetFileAttributesExW(out, GetFileExInfoStandard, &a);
            R("  file after commit: exists %d size %lu (expect %lu)", ok, ok ? a.nFileSizeLow : 0, fsz); }
    }
    R("done");
    return 0;
}
