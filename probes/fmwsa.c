/* fmwsa.c - FormatMessageW(ALLOCATE_BUFFER | FROM_SYSTEM) for Winsock / getaddrinfo error codes, as Chromium's network
 * service formats a failed host lookup (net/dns/host_resolver_system_task.cc; it builds a string_view from the buffer
 * without a NULL check - a failure aborts the network service). Linked as an NT 6.0 program (kexnt active).
 * usage: FMWSA <log> */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    static const DWORD codes[] = { 2, 5, 8, 87, 10022, 10035, 10047, 10051, 10054, 10060, 10061, 10065, 10109, 11001, 11002, 11003, 11004 };
    FILE *o; unsigned i;
    if (argc < 2 || !(o = fopen(argv[1], "w"))) return 1;
    for (i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
        WCHAR *p = NULL; DWORD n; char a[200] = "";
        SetLastError(0);
        n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM, NULL, codes[i], 0, (LPWSTR)&p, 0, NULL);
        if (p) WideCharToMultiByte(CP_ACP, 0, p, -1, a, sizeof(a), NULL, NULL);
        fprintf(o, "%5lu -> %lu chars, buffer %p, error %lu  \"%s\"\n", codes[i], n, p, GetLastError(), a);
        if (p) LocalFree(p);
    }
    fclose(o); return 0;
}
