/* sdmove: MoveFileW of a file that is still open with FILE_SHARE_DELETE - NT renames it. Mypal 78's atomic-write
   helper (KexNG\FileTrace, 2026-12-19): CreateFileW(X.tmp, GENERIC_WRITE, share 7, CREATE_ALWAYS, 0x80000080), write,
   MoveFileW(X.tmp -> X) with the handle open, then CloseHandle. Case 2: the .NET ngen pattern (read+write access).
   Checks: MoveFileW TRUE, X holds the data, X.tmp is gone after the close. Output: sdmove.txt */
#include <windows.h>
#include <stdio.h>
static FILE *o; static int fails;
static void ck(int ok, const char *what) { fprintf(o, "%s %s\n", ok ? "PASS" : "FAIL", what); if (!ok) fails++; }
static void one(const char *label, DWORD access, DWORD share, DWORD flags)
{
    WCHAR tmp[MAX_PATH], dst[MAX_PATH]; char data[3000], back[4000]; HANDLE h, r; DWORD n, i; BOOL mv;
    GetCurrentDirectoryW(MAX_PATH - 20, tmp); if (tmp[lstrlenW(tmp) - 1] != L'\\') lstrcatW(tmp, L"\\");
    lstrcpyW(dst, tmp); lstrcatW(tmp, L"sdm.json.tmp"); lstrcatW(dst, L"sdm.json");
    DeleteFileW(dst); DeleteFileW(tmp);
    for (i = 0; i < sizeof data; i++) data[i] = (char)('a' + i % 26);
    fprintf(o, "-- %s: access %08lx share %lu flags %08lx\n", label, access, share, flags);
    h = CreateFileW(tmp, access, share, NULL, CREATE_ALWAYS, flags, NULL);
    ck(h != INVALID_HANDLE_VALUE, "create tmp");
    if (h == INVALID_HANDLE_VALUE) return;
    ck(WriteFile(h, data, sizeof data, &n, NULL) && n == sizeof data, "write 3000 bytes");
    mv = MoveFileW(tmp, dst);
    fprintf(o, "     MoveFileW -> %d err %lu\n", mv, mv ? 0 : GetLastError());
    ck(mv, "MoveFileW while open");
    ck(CloseHandle(h), "close");
    r = CreateFileW(dst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    ck(r != INVALID_HANDLE_VALUE, "target exists");
    if (r != INVALID_HANDLE_VALUE) {
        n = 0; ReadFile(r, back, sizeof back, &n, NULL); CloseHandle(r);
        ck(n == sizeof data && !memcmp(back, data, sizeof data), "target holds the data");
    }
    ck(GetFileAttributesW(tmp) == INVALID_FILE_ATTRIBUTES, "tmp gone after close");
    DeleteFileW(dst); DeleteFileW(tmp);
}
int main(void)
{
    o = fopen("sdmove.txt", "w"); if (!o) return 1;
    fprintf(o, "kexnt.dll in this process: %s\n", GetModuleHandleA("KEXNT.DLL") ? "yes" : "NO (not run as a modern program)");
    one("Mypal 78 atomic write", GENERIC_WRITE, 7, 0x80000080);
    one(".NET ngen (read+write)", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_DELETE, FILE_ATTRIBUTE_NORMAL);
    fprintf(o, "%s: %d failed\n", fails ? "FAILED" : "ALL PASS", fails);
    fclose(o); return fails;
}
