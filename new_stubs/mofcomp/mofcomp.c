/*
 * mofcomp.c - KernelEx-NG stand-in for the WMI MOF compiler (build 208), installed by KEXSETUP as
 * %WINDIR%\SYSTEM\WBEM\MOFCOMP.EXE only where that file does not exist (Windows 98 without WMI) and removed by
 * KEXSETUP /u only if it is still exactly this program.
 *
 * Why: Office 2010's setup registers its licensing WMI provider as a commit custom action,
 * CAQuietExec "[SystemFolder]\WBEM\mofcomp.exe" "OSPPWMI.MOF" (MOFCOMP_PATH found by AppSearch). On Windows 98 there is
 * no WMI: the search finds nothing, the command line starts with "", the action fails, and Windows Installer 2.0 rolls
 * back part of the registry (the Office Software Protection Platform key) while the files stay - every Office program
 * then says it cannot verify its license. Microsoft's WMI Core 1.5 for Windows 9x does not help: it refuses Office's
 * MOF ("'HostingModel' was not found", a property of Windows XP's WMI). Measured in the test VM.
 *
 * What it does: for each MOF file named on the command line it checks that the file can be read and says that Windows
 * 98 has no WMI to store it in; switches (-N:, -class:, -autorecover, ...) are accepted and ignored. Exit code 0 when
 * every named file was found, 2 when one is missing or none was named (Microsoft's compiler also fails on those).
 * Nothing is registered: WMI clients (Office's OSPP.VBS script) still find no WMI, as on any Windows 98.
 */
#include <windows.h>

static HANDLE g_out;
static void say(const char *s) { DWORD w; WriteFile(g_out, s, lstrlenA(s), &w, NULL); }

/* the next argument of a Windows command line (quotes removed); NULL at the end */
static char *next_arg(char **p, char *buf, int cb)
{
    char *s = *p; int n = 0, q = 0;
    while (*s == ' ' || *s == '\t') s++;
    if (!*s) return NULL;
    while (*s && (q || (*s != ' ' && *s != '\t'))) {
        if (*s == '"') { q = !q; s++; continue; }
        if (n < cb - 1) buf[n++] = *s;
        s++;
    }
    buf[n] = 0; *p = s;
    return buf;
}

void __cdecl start(void)
{
    char *cl = GetCommandLineA(), arg[MAX_PATH + 16]; int files = 0, missing = 0;
    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    next_arg(&cl, arg, sizeof arg);                       /* the program name */
    say("KernelEx-NG MOF compiler stand-in (Windows 98 has no WMI).\r\n");
    while (next_arg(&cl, arg, sizeof arg)) {
        HANDLE f;
        if (arg[0] == '-' || arg[0] == '/') continue;   /* -N:<namespace>, -class:..., -autorecover, -check ... */
        files++;
        f = CreateFileA(arg, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (f == INVALID_HANDLE_VALUE) { missing++; say("File not found: "); say(arg); say("\r\n"); continue; }
        CloseHandle(f);
        say("Parsing MOF file: "); say(arg); say("\r\n");
        say("Not stored: there is no WMI repository on this system.\r\n");
    }
    if (!files) say("Usage: mofcomp [switches] <MOF file>\r\n");
    ExitProcess(files && !missing ? 0 : 2);
}
