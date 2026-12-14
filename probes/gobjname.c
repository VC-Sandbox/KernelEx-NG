/* gobjname.c - GOBJNAME <out>: named kernel objects with the NT "Global\" / "Local\" namespace prefixes
 * (Office 2007 setup: Global\OfficeSourceEngineRunning, Global\OfficeSourceEngineMutex). Create + open, A and W. */
#include <windows.h>
#include <stdio.h>
static FILE *o;
#define T(expr, name) do { HANDLE h; SetLastError(0); h = (expr); fprintf(o, "%-40s %-34s h=%p err=%lu\n", #expr, name, h, GetLastError()); fflush(o); } while (0)
int main(int argc, char **argv)
{
    o = argc > 1 ? fopen(argv[1], "w") : stdout;
    T(CreateEventW(NULL, TRUE, FALSE, L"Global\\KexTestEv"), "Global\\KexTestEv");
    T(OpenEventW(SYNCHRONIZE, FALSE, L"Global\\KexTestEv"), "Global\\KexTestEv");
    T(OpenEventW(SYNCHRONIZE, FALSE, L"KexTestEv"), "KexTestEv (bare, same object?)");
    T(CreateEventA(NULL, TRUE, FALSE, "Local\\KexTestEvA"), "Local\\KexTestEvA");
    T(OpenEventA(SYNCHRONIZE, FALSE, "Local\\KexTestEvA"), "Local\\KexTestEvA");
    T(CreateMutexW(NULL, FALSE, L"Global\\KexTestMx"), "Global\\KexTestMx");
    T(OpenMutexW(SYNCHRONIZE, FALSE, L"Global\\KexTestMx"), "Global\\KexTestMx");
    T(CreateMutexA(NULL, FALSE, "Global\\KexTestMxA"), "Global\\KexTestMxA");
    T(CreateSemaphoreW(NULL, 0, 1, L"Global\\KexTestSem"), "Global\\KexTestSem");
    T(OpenSemaphoreW(SYNCHRONIZE, FALSE, L"Global\\KexTestSem"), "Global\\KexTestSem");
    T(CreateWaitableTimerW(NULL, TRUE, L"Global\\KexTestTm"), "Global\\KexTestTm");
    T(OpenEventW(SYNCHRONIZE, FALSE, L"Global\\KexNoSuch"), "Global\\KexNoSuch (expect 2)");
    T(CreateEventW(NULL, TRUE, FALSE, L"Bad\\Name"), "Bad\\Name (other prefix)");
    /* names that do not exist: NT says ERROR_FILE_NOT_FOUND (2) */
    T(OpenEventA(SYNCHRONIZE, FALSE, "KexNoSuchA"), "KexNoSuchA (expect 2)");
    T(OpenEventW(SYNCHRONIZE, FALSE, L"KexNoSuchW"), "KexNoSuchW (expect 2)");
    T(OpenMutexA(SYNCHRONIZE, FALSE, "KexNoSuchA"), "KexNoSuchA (expect 2)");
    T(OpenMutexW(SYNCHRONIZE, FALSE, L"KexNoSuchW"), "KexNoSuchW (expect 2)");
    T(OpenSemaphoreA(SYNCHRONIZE, FALSE, "KexNoSuchA"), "KexNoSuchA (expect 2)");
    T(OpenSemaphoreW(SYNCHRONIZE, FALSE, L"KexNoSuchW"), "KexNoSuchW (expect 2)");
    T(OpenWaitableTimerW(SYNCHRONIZE, FALSE, L"KexNoSuchW"), "KexNoSuchW (expect 2)");
    T(OpenFileMappingA(FILE_MAP_READ, FALSE, "KexNoSuchA"), "KexNoSuchA (expect 2)");
    T(OpenFileMappingW(FILE_MAP_READ, FALSE, L"KexNoSuchW"), "KexNoSuchW (expect 2)");
    T(OpenFileMappingW(FILE_MAP_READ, FALSE, L"Global\\KexNoSuchW"), "Global\\KexNoSuchW (expect 2)");
    T(OpenEventW(SYNCHRONIZE, FALSE, L""), "empty (NT: 123)");
    T(OpenEventW(SYNCHRONIZE, FALSE, NULL), "NULL (NT: 87)");
    return 0;
}
