/* wstr98.c - WSTR98.EXE out: lstr*W as a program sees them. Through KernelEx they work; KERNEL32.DLL itself (and so kexnt) has stubs
 * for lstrcmpW, lstrcmpiW and lstrcpynW (same "xor eax,eax" entry bytes). */
#include <windows.h>
#include <stdio.h>
int main(int c, char **v)
{
    HMODULE k = GetModuleHandleA("KERNEL32.DLL"); FILE *t = fopen(v[1], "w"); WCHAR b[16] = { 'z', 0 };
    int (WINAPI *cmp)(LPCWSTR, LPCWSTR) = (void *)GetProcAddress(k, "lstrcmpW"), (WINAPI *cmpi)(LPCWSTR, LPCWSTR) = (void *)GetProcAddress(k, "lstrcmpiW");
    LPWSTR (WINAPI *cpy)(LPWSTR, LPCWSTR) = (void *)GetProcAddress(k, "lstrcpyW"), (WINAPI *cat)(LPWSTR, LPCWSTR) = (void *)GetProcAddress(k, "lstrcatW");
    LPWSTR (WINAPI *cpyn)(LPWSTR, LPCWSTR, int) = (void *)GetProcAddress(k, "lstrcpynW");
    fprintf(t, "lstrcmpW(a,b)=%d lstrcmpiW(a,b)=%d\n", cmp(L"a", L"b"), cmpi(L"a", L"b"));
    cpy(b, L"ab"); fprintf(t, "lstrcpyW ok=%d\n", b[0] == 'a' && b[1] == 'b' && !b[2]);
    cat(b, L"cd"); fprintf(t, "lstrcatW ok=%d\n", b[2] == 'c' && b[3] == 'd' && !b[4]);
    b[0] = 'z'; cpyn(b, L"wxyz", 3); fprintf(t, "lstrcpynW ok=%d\n", b[0] == 'w' && b[1] == 'x' && !b[2]); fclose(t); return 0;
}
