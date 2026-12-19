/* ospkey.c - KernelEx-NG probe (Office 2010 licensing): install the product key of an Office setup folder into the
 * Office Software Protection Platform (OSPPSVC), the way Office setup's CAInstallLicenses does, and report the result.
 * OSPKEY.EXE <setup.xml> [out]: the key is read from the PIDKEY element of setup.xml at run time; it is never printed
 * or stored (only its last group). Output: C:\OSPKEY.TXT
 * OSPKEY.EXE lic <out> <license file>...: SLInstallLicense of each file (XrML .xrm-ms), result per file.
 * OSPKEY.EXE start <out>: StartService("osppsvc") the way Office setup's ServiceControl does. */
#include <windows.h>
#include <stdio.h>
typedef HRESULT (WINAPI *T_OPEN)(void **);
typedef HRESULT (WINAPI *T_CLOSE)(void *);
typedef HRESULT (WINAPI *T_LIC)(void *, UINT, const BYTE *, GUID *);
typedef HRESULT (WINAPI *T_POP)(void *, LPCWSTR, LPCWSTR, UINT, BYTE *, GUID *);
static FILE *o;
int main(int argc, char **argv)
{
    char buf[200000], key[64] = "", *p; DWORD n = 0; HANDLE f; HMODULE m; T_OPEN op; T_CLOSE cl; T_POP pop;
    void *h = NULL; HRESULT hr; WCHAR wk[64]; GUID id; int i;
    if (argc > 2 && !lstrcmpiA(argv[1], "start")) {
        SC_HANDLE sc = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT), sv = sc ? OpenServiceA(sc, "osppsvc", SERVICE_START) : NULL;
        BOOL ok = sv && StartServiceA(sv, 0, NULL); DWORD e = GetLastError();
        o = fopen(argv[2], "w"); if (!o) return 1;
        fprintf(o, "scm %p service %p StartService %d error %lu\n", (void *)sc, (void *)sv, ok, ok ? 0 : e); fclose(o);
        return ok ? 0 : 3;
    }
    if (argc > 3 && !lstrcmpiA(argv[1], "lic")) {
        int a; o = fopen(argv[2], "w"); if (!o) return 1;
        m = LoadLibraryA("C:\\Program Files\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPC.DLL");
        if (!m) { fprintf(o, "no OSPPC.DLL\n"); return 2; }
        op = (T_OPEN)GetProcAddress(m, "SLOpen"); cl = (T_CLOSE)GetProcAddress(m, "SLClose");
        hr = op(&h); fprintf(o, "SLOpen %08lx\n", hr); if (FAILED(hr)) return 3;
        for (a = 3; a < argc; a++) {
            static BYTE lb[800000]; DWORD got = 0; T_LIC li = (T_LIC)GetProcAddress(m, "SLInstallLicense");
            f = CreateFileA(argv[a], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            if (f == INVALID_HANDLE_VALUE) { fprintf(o, "%s: cannot open (%lu)\n", argv[a], GetLastError()); continue; }
            ReadFile(f, lb, sizeof lb, &got, NULL); CloseHandle(f);
            memset(&id, 0, sizeof id); hr = li(h, got, lb, &id);
            fprintf(o, "%s: %lu bytes -> %08lx  id %08lx-%04x\n", argv[a], got, hr, id.Data1, id.Data2); fflush(o);
        }
        cl(h); fclose(o); return 0;
    }
    o = fopen(argc > 2 ? argv[2] : "C:\\OSPKEY.TXT", "w"); if (!o) return 1;
    f = CreateFileA(argc > 1 ? argv[1] : "C:\\OFF10\\ProPlus.WW\\setup.xml", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) { ReadFile(f, buf, sizeof buf - 1, &n, NULL); CloseHandle(f); }
    buf[n] = 0;
    if ((p = strstr(buf, "<PIDKEY Value=\"")) != NULL) { p += 15; for (i = 0; i < 40 && p[i] && p[i] != '"'; i++) key[i] = p[i]; key[i] = 0; }
    fprintf(o, "setup.xml %lu bytes, key length %d, last group %s\n", n, lstrlenA(key), lstrlenA(key) >= 5 ? key + lstrlenA(key) - 5 : "?");
    m = LoadLibraryA("C:\\Program Files\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPC.DLL");
    fprintf(o, "OSPPC.DLL %p (error %lu)\n", m, GetLastError()); if (!m) return 2;
    op = (T_OPEN)GetProcAddress(m, "SLOpen"); cl = (T_CLOSE)GetProcAddress(m, "SLClose"); pop = (T_POP)GetProcAddress(m, "SLInstallProofOfPurchase");
    hr = op(&h); fprintf(o, "SLOpen %08lx handle %p\n", hr, h); fflush(o);
    if (FAILED(hr)) return 3;
    MultiByteToWideChar(CP_ACP, 0, key, -1, wk, 64);
    memset(&id, 0, sizeof id);
    hr = pop(h, L"msft:rm/algorithm/pkey/2005", wk, 0, NULL, &id);
    fprintf(o, "SLInstallProofOfPurchase %08lx pkey id %08lx-%04x\n", hr, id.Data1, id.Data2);
    SecureZeroMemory(wk, sizeof wk); SecureZeroMemory(key, sizeof key); SecureZeroMemory(buf, sizeof buf);
    cl(h); fclose(o);
    return 0;
}
