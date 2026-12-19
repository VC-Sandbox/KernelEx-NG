/* rndname: what Gecko's mozilla::RandomUint64 gets on this system (ADVAPI32 SystemFunction036 = RtlGenRandom),
   which Gecko uses to name its freezeable shared memory "MozSharedMem_<4 x 64-bit hex>". Output: rndname.txt */
#include <windows.h>
#include <stdio.h>
typedef BOOLEAN (WINAPI *RGR)(PVOID, ULONG);
int main(void)
{
    char p[MAX_PATH], *s; FILE *o; HMODULE a = LoadLibraryA("advapi32.dll"); RGR f = a ? (RGR)GetProcAddress(a, "SystemFunction036") : NULL; int i;
    GetModuleFileNameA(NULL, p, MAX_PATH); s = strrchr(p, '\\'); lstrcpyA(s ? s + 1 : p, "rndname.txt");
    if (!(o = fopen(p, "w"))) return 1;
    fprintf(o, "SystemFunction036 %p\n", (void *)f);
    for (i = 0; f && i < 6; i++) { unsigned __int64 v = 0; BOOLEAN r = f(&v, sizeof v); fprintf(o, "call %d: ret %d value %016llx err %lu\n", i, r, v, GetLastError()); }
    fclose(o); return 0;
}
