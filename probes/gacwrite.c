/* gacwrite.c - probe: write an assembly into .NET's cache as Windows Installer does (IAssemblyCacheItem::CreateStream, 32 KB pieces that
 * start at any offset), many times; reports every failing call. Nothing is committed. GACWRITE.EXE file.dll [rounds] [hold] > out.txt
 * Run with a KernelEx Windows XP mode and .NET 2.0 or later. */
#define COBJMACROS
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
typedef struct AC AC; typedef struct ACI ACI;
typedef struct { HRESULT (WINAPI *QI)(AC *, REFIID, void **); ULONG (WINAPI *AddRef)(AC *); ULONG (WINAPI *Release)(AC *);
  HRESULT (WINAPI *Uninstall)(AC *, DWORD, LPCWSTR, void *, ULONG *); HRESULT (WINAPI *Query)(AC *, DWORD, LPCWSTR, void *);
  HRESULT (WINAPI *CreateItem)(AC *, DWORD, void *, ACI **, LPCWSTR); HRESULT (WINAPI *Scav)(AC *, IUnknown **); HRESULT (WINAPI *Install)(AC *, DWORD, LPCWSTR, void *); } ACV;
struct AC { ACV *v; };
typedef struct { HRESULT (WINAPI *QI)(ACI *, REFIID, void **); ULONG (WINAPI *AddRef)(ACI *); ULONG (WINAPI *Release)(ACI *);
  HRESULT (WINAPI *CreateStream)(ACI *, DWORD, LPCWSTR, DWORD, DWORD, IStream **, ULARGE_INTEGER *); HRESULT (WINAPI *Commit)(ACI *, DWORD, ULONG *); HRESULT (WINAPI *Abort)(ACI *); } ACIV;
struct ACI { ACIV *v; };
int main(int c, char **v)
{
    typedef HRESULT (WINAPI *T_SHIM)(LPCWSTR, LPCWSTR, LPVOID, HMODULE *); typedef HRESULT (WINAPI *T_CAC)(AC **, DWORD);
    HMODULE m = LoadLibraryA("mscoree.dll"), fu = NULL; T_SHIM sh = m ? (T_SHIM)(void *)GetProcAddress(m, "LoadLibraryShim") : NULL; T_CAC cac; AC *ac = NULL; HRESULT hr; BYTE *b, *raw; DWORD n, k; HANDLE f;
    int r, rounds = c > 2 ? atoi(v[2]) : 100, bad = 0, hold = c > 3; const char *s; WCHAR name[80]; 
    if (c < 2 || !sh) { printf("usage: gacwrite file.dll [rounds] (mscoree %p)\n", (void *)m); return 1; }
    hr = CoInitialize(NULL); hr = sh(L"fusion.dll", NULL, NULL, &fu); cac = fu ? (T_CAC)(void *)GetProcAddress(fu, "CreateAssemblyCache") : NULL;
    if (!cac || (hr = cac(&ac, 0))) { printf("CreateAssemblyCache %lx\n", hr); return 1; }
    f = CreateFileA(v[1], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL); if (f == INVALID_HANDLE_VALUE) { printf("open %lu\n", GetLastError()); return 1; }
    n = GetFileSize(f, NULL); raw = VirtualAlloc(NULL, n + 0x2000, MEM_COMMIT, PAGE_READWRITE); b = raw; ReadFile(f, b, n, &k, NULL); CloseHandle(f);
    for (s = v[1] + lstrlenA(v[1]); s > v[1] && s[-1] != '\\'; s--) ;
    MultiByteToWideChar(CP_ACP, 0, s, -1, name, 80); srand(1); printf("%s, %lu bytes, %d rounds\n", s, n, rounds);
    for (r = 0; r < rounds; r++) {
        ACI *it = NULL; IStream *st = NULL; DWORD at = 0, piece, got; int calls = 0; static BYTE blk[0x8000]; DWORD t = GetTickCount();
        if ((hr = ac->v->CreateItem(ac, 0, NULL, &it, NULL))) { printf("round %d CreateItem %lx\n", r, hr); bad++; break; }
        if ((hr = it->v->CreateStream(it, 0, name, 0, 0, &st, NULL))) { printf("round %d CreateStream %lx\n", r, hr); bad++; it->v->Release(it); break; }
        if (!r) { MEMORY_BASIC_INFORMATION mi; char mn[260]; void *w = (void *)st->lpVtbl->Write; VirtualQuery(w, &mi, sizeof mi); GetModuleFileNameA(mi.AllocationBase, mn, 260); printf("IStream::Write %p in %s at %p\n", w, mn, mi.AllocationBase); }
        piece = 1 + rand() % 0x8000;
        while (at < n) {
            if (piece > n - at) piece = n - at;
            memcpy(blk, b + at, piece); got = 0; SetLastError(0);
            hr = IStream_Write(st, blk, piece, &got); calls++;
            if (hr || got != piece) { printf("round %d: Write no. %d at %lu, %lu bytes -> %lx, written %lu, last error %lu\n", r, calls, at, piece, hr, got, GetLastError()); bad++; break; }
            at += piece; piece = 0x8000;
        }
        if (at >= n && (hr = IStream_Commit(st, 0))) { printf("round %d: stream Commit %lx last error %lu\n", r, hr, GetLastError()); bad++; }
        IStream_Release(st); if (!hold) { it->v->Abort(it); it->v->Release(it); }                /* Windows Installer keeps all items until the end */
        if (GetTickCount() - t > 3000) printf("round %d took %lu ms\n", r, GetTickCount() - t);
        fflush(stdout); if (bad > 12) break;
    }
    printf("done: %d rounds, %d failures\n", r, bad); return 0;
}
