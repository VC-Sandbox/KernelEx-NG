/* kxtlsole.c - a Windows 98 program (subsystem 4.0) for kextest's [TLS DLL via OLE32] check (build 197).
 * Like Windows Media Player playing an MP4 with K-Lite: a modern DLL loads first (LAV's runtime pulls in an api-ms
 * shell, which switches on kexnt's DLL-entry hook), then OLE32 loads another DLL with static TLS through Windows'
 * own LoadLibrary (VSFILTER.DLL; here a copy of kextls.dll registered as a COM server). Its TLS must be set up
 * before its DllMain (tls_ext.c kex_tls_foreign) - before build 197 its thread-safe statics read another slot.
 * Exit code: 0 ok, 20 kextls.dll missing, 21 copy failed, 22 registry, 23 CoGetClassObject failed,
 * 24 module not loaded, 25 export missing, 26 TLS not ready inside DllMain, 27 TLS wrong after the load,
 * 28 TLS wrong on a new thread, 29 the api-ms shell did not load. */
#include <windows.h>
#include <objbase.h>
#include <string.h>
#include <stdio.h>

typedef int (*T_GT)(void); typedef void (*T_ST)(int);
static T_GT g_gt; static T_ST g_st; static DWORD g_i0 = 0xFFFFFFFF; static int g_attach = -1;
static DWORD WINAPI th(LPVOID p) { (void)p; return g_gt() == 42 ? 0 : 1; }

int main(void)
{
    static const GUID clsid = { 0x6b6e6578, 0x7473, 0x4c6f, { 0x84, 0x45, 0x4b, 0x45, 0x58, 0x4e, 0x47, 0x01 } };
    static const GUID iid_cf = { 1, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    const char *cls = "CLSID\\{6B6E6578-7473-4C6F-8445-4B45584E4701}";
    char path[MAX_PATH], cp[MAX_PATH], key[128], *bs; HKEY k; void *cf = NULL; HRESULT hr; HMODULE h; HANDLE t;
    DWORD c = 1;
    GetModuleFileNameA(NULL, path, MAX_PATH);
    if (!(bs = strrchr(path, '\\'))) return 20;
    bs[1] = 0; strcat(path, "kextls.dll");
    if (GetFileAttributesA(path) == 0xFFFFFFFF) return 20;
    if (!LoadLibraryA("api-ms-win-core-fibers-l1-1-1.dll")) return 29;
    {   /* a DLL whose TLS nobody set up keeps index 0 and reads slot 0: make slot 0 hold zeros, as it did for VSFilter
         * (the slot belonged to another module) - otherwise a free slot 0 handed to the DLL itself hides the bug */
        static DWORD zeros[64]; DWORD i0 = TlsAlloc(); g_i0 = i0;
        if (i0 == 0) TlsSetValue(0, zeros); else if (i0 != TLS_OUT_OF_INDEXES) TlsFree(i0);
    }
    GetTempPathA(MAX_PATH, cp); strcat(cp, "kxtlsole.dll");
    SetFileAttributesA(cp, FILE_ATTRIBUTE_NORMAL); DeleteFileA(cp);
    if (!CopyFileA(path, cp, FALSE)) return 21;
    SetFileAttributesA(cp, FILE_ATTRIBUTE_NORMAL);
    sprintf(key, "%s\\InprocServer32", cls);
    if (RegCreateKeyA(HKEY_CLASSES_ROOT, key, &k)) return 22;
    RegSetValueExA(k, NULL, 0, REG_SZ, (BYTE *)cp, (DWORD)strlen(cp) + 1);
    RegSetValueExA(k, "ThreadingModel", 0, REG_SZ, (BYTE *)"Both", 5);
    RegCloseKey(k);
    CoInitialize(NULL);
    hr = CoGetClassObject(&clsid, CLSCTX_INPROC_SERVER, NULL, &iid_cf, &cf);
    RegDeleteKeyA(HKEY_CLASSES_ROOT, key); RegDeleteKeyA(HKEY_CLASSES_ROOT, cls);
    if (FAILED(hr)) return 23;
    if (!(h = GetModuleHandleA(cp))) return 24;
    /* the native-TLS variable (kextls.c native_value): GCC's __thread is emulated and would not show the bug */
    g_gt = (T_GT)(void *)GetProcAddress(h, "get_native"); g_st = (T_ST)(void *)GetProcAddress(h, "set_native");
    {   T_GT gan = (T_GT)(void *)GetProcAddress(h, "get_attach_native");
        if (!gan || !g_gt || !g_st) return 25;
        g_attach = gan();
    }
    {   /* diagnostics: %TEMP%\\kxtlsole.txt = the DLL's TLS index and what DllMain saw */
        IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)((BYTE *)h + ((IMAGE_DOS_HEADER *)h)->e_lfanew);
        IMAGE_TLS_DIRECTORY32 *td = (IMAGE_TLS_DIRECTORY32 *)((BYTE *)h + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress);
        char f[MAX_PATH]; FILE *o; GetTempPathA(MAX_PATH, f); strcat(f, "kxtlsole.txt");
        if ((o = fopen(f, "w"))) { fprintf(o, "index %lu attach_native %d get_native %d (TlsAlloc gave %lu)\n", *(DWORD *)(ULONG_PTR)td->AddressOfIndex, g_attach, g_gt(), g_i0); fclose(o); }
    }
    if (g_attach != 42) return 26;
    if (g_gt() != 42) return 27;
    g_st(5);
    t = CreateThread(NULL, 0, th, NULL, 0, NULL);
    WaitForSingleObject(t, 120000); GetExitCodeThread(t, &c); CloseHandle(t);
    return c ? 28 : 0;
}
