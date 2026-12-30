/* ldtfull.c leave seconds [log] - uses up Windows' 8192 selectors with waiting threads until only <leave> more threads can be made, and holds that.
 * What do other programs do then? Plain Windows program; link with -Wl,--stack,65536 (else its own 2 GB run out first). */
#include <windows.h>
#include <stdio.h>
static HANDLE go[8000];
static DWORD WINAPI w(LPVOID p) { WaitForSingleObject((HANDLE)p, INFINITE); return 0; }
int main(int argc, char **argv)
{
    int leave = argc > 1 ? atoi(argv[1]) : 50, n = 0, i; DWORD id, e; HANDLE t; FILE *f;
    for (; n < 8000; n++) { if (!(go[n] = CreateEventA(NULL, TRUE, FALSE, NULL)) || !(t = CreateThread(NULL, 0, w, go[n], 0, &id))) break; CloseHandle(t); }
    e = GetLastError(); for (i = 0; i < leave && i < n; i++) SetEvent(go[n - 1 - i]);
    Sleep(1000); f = fopen(argc > 3 ? argv[3] : "C:\\LDTFULL.LOG", "a"); fprintf(f, "%d threads made, error %lu; %d given back\n", n, e, i); fclose(f);
    Sleep((argc > 2 ? atoi(argv[2]) : 60) * 1000); for (i = 0; i < n; i++) SetEvent(go[i]);
    Sleep(2000); return 0;
}
