/*
 * kexcmd.c - KEXCMD.EXE: runs a .cmd file, the batch language of Windows NT's command interpreter, on Windows 98.
 *
 * Windows 98 has COMMAND.COM, which knows neither the .cmd ending nor NT's additions (%~dp0, EXIT /B 3, START /W with a title,
 * IF %ERRORLEVEL% == n on the one hand and a program's 32-bit exit code on the other). Steam installs the Visual C++ runtime of
 * a game with such a file. kexnt starts this program where a modern program starts a .cmd file (procspawn_ext.c):
 *     KEXCMD.EXE "<file.cmd>" [arguments]
 * The exit code is the file's. Written from Microsoft's public command reference; a subset: ECHO, REM, SET, IF (ERRORLEVEL, EXIST,
 * DEFINED, ==, EQU ..., NOT, /I, one line, ELSE in brackets not), GOTO, CALL, EXIT, START, CD, PUSHD, POPD, SETLOCAL, SHIFT,
 * && || &, redirections are left out, %0-%9 with ~fdpnx, %*, %NAME%. DEL, COPY, MD and other commands of COMMAND.COM go there.
 * What it does not know ends the file with code 9009 and a line in KEXCMD.LOG in the Windows folder: nothing is half understood.
 * There is no window. A plain Windows 9x program: kernel32 and user32 of 1998 only.
 */
#include <windows.h>
#define LMAX 4096
static DWORD g_err; static int g_exit, g_depth; static char g_push[16][MAX_PATH]; static int g_npush;
typedef struct { char file[MAX_PATH]; char *text, *at; char *arg[64]; int narg, first, left; } CTX;

static void note(const char *what, const char *line)
{
    char p[MAX_PATH]; DWORD n; HANDLE f; GetWindowsDirectoryA(p, MAX_PATH - 12); lstrcatA(p, "\\KEXCMD.LOG");
    f = CreateFileA(p, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_ALWAYS, 0, NULL); if (f == INVALID_HANDLE_VALUE) return;
    if (SetFilePointer(f, 0, NULL, FILE_END) > 0x40000) { SetFilePointer(f, 0, NULL, FILE_BEGIN); SetEndOfFile(f); }
    WriteFile(f, what, lstrlenA(what), &n, NULL); WriteFile(f, line, lstrlenA(line), &n, NULL); WriteFile(f, "\r\n", 2, &n, NULL); CloseHandle(f);
}
static char lo(char c) { return c >= 'A' && c <= 'Z' ? (char)(c + 32) : c; }
static int white(char c) { return c == ' ' || c == '\t'; }
static char *skip(char *p) { while (white(*p) || *p == ',' || *p == ';') p++; return p; }
/* p starts with word w (any case) and the word ends there: the rest, else NULL */
static char *word(char *p, const char *w)
{
    while (*w) { if (lo(*p) != *w) return NULL; p++; w++; }
    return !*p || white(*p) || *p == '/' || *p == '(' || *p == '=' || *p == ':' || *p == '.' || *p == '"' || *p == '\\' ? p : NULL;
}
static int number(const char *s, long *v)
{
    int neg = 0; long n = 0; if (*s == '-') { neg = 1; s++; } if (*s < '0' || *s > '9') return 0;
    while (*s >= '0' && *s <= '9') n = n * 10 + (*s++ - '0');
    *v = neg ? -n : n; return !*s;
}
/* one argument, quotes kept; returns the place behind it */
static char *token(char *p, char *out, int cap)
{
    int q = 0, n = 0; p = skip(p);
    while (*p && (q || !(white(*p) || *p == ',' || *p == ';'))) { if (*p == '"') q = !q; if (n < cap - 1) out[n++] = *p; p++; }
    out[n] = 0; return p;
}
static void unquote(char *s) { char *d = s; for (; *s; s++) if (*s != '"') *d++ = *s; *d = 0; }

/* %~dpnxf of an argument */
static void modify(const char *a, const char *mod, int nm, char *out)
{
    char t[MAX_PATH], full[MAX_PATH], *name = NULL, *ext, *s; int i, d = 0, p = 0, n = 0, x = 0;
    for (i = 0; i < nm; i++) switch (lo(mod[i])) { case 'd': d = 1; break; case 'p': p = 1; break; case 'n': n = 1; break; case 'x': x = 1; break; case 'f': d = p = n = x = 1; break; }
    lstrcpynA(t, a, MAX_PATH); unquote(t);
    if (!nm) { lstrcpyA(out, t); return; }
    if (!GetFullPathNameA(t, MAX_PATH, full, &name)) { *out = 0; return; }
    if (!name) name = full + lstrlenA(full);
    for (ext = NULL, s = name; *s; s++) if (*s == '.') ext = s;
    if (!ext) ext = s;
    *out = 0;
    if (d) lstrcpynA(out, full, 3);
    if (p) { i = lstrlenA(out); lstrcpynA(out + i, full + 2, (int)(name - full) - 2 + 1); }
    if (n) { i = lstrlenA(out); lstrcpynA(out + i, name, (int)(ext - name) + 1); }
    if (x) lstrcatA(out, ext);
}
static const char *arg(CTX *c, int i) { i += i ? c->first : 0; return i < c->narg ? c->arg[i] : ""; }
/* %...% of one line; FALSE: too long */
static BOOL expand(CTX *c, const char *s, char *o, int cap)
{
    char v[LMAX]; int n = 0, i;
    while (*s) {
        *v = 0;
        if (*s != '%') { if (n >= cap - 1) return FALSE; o[n++] = *s++; continue; }
        s++;
        if (*s == '%') { s++; lstrcpyA(v, "%"); }
        else if (*s == '*') { s++; for (i = 1; *arg(c, i); i++) { if (lstrlenA(v) + lstrlenA(arg(c, i)) > LMAX - 3) return FALSE; if (i > 1) lstrcatA(v, " "); lstrcatA(v, arg(c, i)); } }
        else if (*s >= '0' && *s <= '9') lstrcpynA(v, arg(c, *s++ - '0'), LMAX);
        else if (*s == '~') {
            const char *m = ++s; while ((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z')) s++;
            if (*s < '0' || *s > '9') return FALSE;
            modify(*s == '0' ? c->file : arg(c, *s - '0'), m, (int)(s - m), v); s++;
        } else {
            char nm[128]; const char *e = s; while (*e && *e != '%') e++;
            if (*e != '%') continue;                                    /* a lone % is dropped */
            if (e - s >= (int)sizeof nm) return FALSE;
            lstrcpynA(nm, s, (int)(e - s) + 1); s = e + 1;
            for (i = 0; nm[i]; i++) if (nm[i] == ':') { note("not supported, %name:...%: ", nm); return FALSE; }
            if (GetEnvironmentVariableA(nm, v, LMAX)) ;
            else if (!lstrcmpiA(nm, "ERRORLEVEL")) wsprintfA(v, "%ld", (long)g_err);
            else if (!lstrcmpiA(nm, "CD")) GetCurrentDirectoryA(MAX_PATH, v);
            else *v = 0;
        }
        if (n + lstrlenA(v) >= cap) return FALSE;
        lstrcpyA(o + n, v); n += lstrlenA(v);
    }
    o[n] = 0; return TRUE;
}
static int run_file(const char *file, char **av, int ac);
/* starts a program; wait: its exit code becomes ERRORLEVEL */
static void start(char *line, int wait, int show, const char *dir)
{
    STARTUPINFOA si; PROCESS_INFORMATION pi; char prog[MAX_PATH], full[MAX_PATH + 4], *rest, *f; char cmd[LMAX + MAX_PATH]; int i;
    static const char *const ext[] = { ".COM", ".EXE", ".BAT", ".CMD" };
    rest = token(line, prog, MAX_PATH); unquote(prog);
    if (!*prog) return;
    for (i = 0; prog[i] && prog[i] != '\\'; i++) ;
    if (prog[i] && GetFullPathNameA(prog, MAX_PATH, full, &f)) lstrcpynA(prog, full, MAX_PATH);      /* "%~dp0\\x.exe" has a double backslash */
    *full = 0;
    if (!SearchPathA(NULL, prog, NULL, MAX_PATH, full, &f) || (GetFileAttributesA(full) & FILE_ATTRIBUTE_DIRECTORY)) for (*full = 0, i = 0; i < 4 && !*full; i++) if (!SearchPathA(NULL, prog, ext[i], MAX_PATH, full, &f)) *full = 0;
    if (!*full) { note("program not found: ", prog); g_err = 9009; return; }
    i = lstrlenA(full);
    if (i > 4 && !lstrcmpiA(full + i - 4, ".cmd")) {
        char *av[64], *b = (char *)HeapAlloc(GetProcessHeap(), 0, LMAX * 2), *q = b; int n = 1; av[0] = full;
        if (!b) { g_err = 8; return; }
        while (*(rest = skip(rest)) && n < 64) { rest = token(rest, q, LMAX); av[n++] = q; q += lstrlenA(q) + 1; }
        run_file(full, av, n); HeapFree(GetProcessHeap(), 0, b); return;
    }
    memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = (WORD)show;
    wsprintfA(cmd, "\"%s\"", full); while (white(*rest)) rest++;
    if (*rest) { lstrcatA(cmd, " "); lstrcatA(cmd, rest); }
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, dir, &si, &pi)) { g_err = GetLastError(); note("program does not start: ", cmd); return; }
    CloseHandle(pi.hThread);
    if (wait) { WaitForSingleObject(pi.hProcess, INFINITE); GetExitCodeProcess(pi.hProcess, &g_err); }
    CloseHandle(pi.hProcess);
}
static void do_start(char *p)
{
    char t[MAX_PATH], dir[MAX_PATH]; int wait = 0, show = SW_SHOWNORMAL; *dir = 0; p = skip(p);
    if (*p == '"') p = skip(token(p, t, MAX_PATH));                     /* the title */
    while (*p == '/') {
        p = skip(token(p, t, MAX_PATH));
        if (!lstrcmpiA(t, "/w") || !lstrcmpiA(t, "/wait")) wait = 1;
        else if (!lstrcmpiA(t, "/min")) show = SW_SHOWMINNOACTIVE;
        else if (!lstrcmpiA(t, "/max")) show = SW_SHOWMAXIMIZED;
        else if (lo(t[1]) == 'd') { if (t[2]) lstrcpyA(dir, t + 2); else p = skip(token(p, dir, MAX_PATH)); unquote(dir); }
        if (*p == '"' && wait >= 0 && t[1]) { char *r = skip(token(p, t, MAX_PATH)); if (!t[1] || t[1] == '"') p = r; }   /* START /W "" program */
    }
    if (*p == '"') { char *r = skip(token(p, t, MAX_PATH)); if (t[1] == '"') p = r; }
    start(p, wait, show, *dir ? dir : NULL);
}
static void do_line(CTX *c, char *p);
static int compare(const char *a, const char *op, const char *b, int nocase, int *ok)
{
    long x, y; int r = number(a, &x) && number(b, &y) ? (x > y) - (x < y) : nocase ? lstrcmpiA(a, b) : lstrcmpA(a, b); *ok = 1;
    if (!lstrcmpiA(op, "equ")) return r == 0;
    if (!lstrcmpiA(op, "neq")) return r != 0;
    if (!lstrcmpiA(op, "lss")) return r < 0;
    if (!lstrcmpiA(op, "leq")) return r <= 0;
    if (!lstrcmpiA(op, "gtr")) return r > 0;
    if (!lstrcmpiA(op, "geq")) return r >= 0;
    *ok = 0; return 0;
}
static void bad(const char *line) { note("not supported, the file ends here: ", line); g_err = 9009; g_exit = 1; }
static void do_if(CTX *c, char *p, const char *line)
{
    char a[LMAX], b[LMAX], op[16], *r; int not = 0, nocase = 0, yes = 0, ok; long v; WIN32_FIND_DATAA d; HANDLE h;
    for (;;) {
        p = skip(p);
        if ((r = word(p, "/i")) != NULL) { nocase = 1; p = r; } else if ((r = word(p, "not")) != NULL) { not = !not; p = r; } else break;
    }
    if ((r = word(p, "errorlevel")) != NULL) { p = token(r, a, LMAX); if (!number(a, &v)) { bad(line); return; } yes = (long)g_err >= v; }
    else if ((r = word(p, "exist")) != NULL) {
        p = token(r, a, LMAX); unquote(a); ok = lstrlenA(a); if (ok > 3 && a[ok - 1] == '\\') a[ok - 1] = 0;
        yes = (h = FindFirstFileA(a, &d)) != INVALID_HANDLE_VALUE; if (yes) FindClose(h); else yes = GetFileAttributesA(a) != 0xFFFFFFFF;
    } else if ((r = word(p, "defined")) != NULL) { p = token(r, a, LMAX); yes = GetEnvironmentVariableA(a, b, LMAX) != 0 || GetLastError() == 0; }
    else {
        int q = 0, n = 0; p = skip(p);
        while (*p && (q || !(white(*p) || (*p == '=' && p[1] == '=')))) { if (*p == '"') q = !q; if (n < LMAX - 1) a[n++] = *p; p++; }
        a[n] = 0; p = skip(p);
        if (*p == '=' && p[1] == '=') { p = token(p + 2, b, LMAX); yes = nocase ? !lstrcmpiA(a, b) : !lstrcmpA(a, b); }
        else { p = token(p, op, sizeof op); p = token(p, b, LMAX); yes = compare(a, op, b, nocase, &ok); if (!ok) { bad(line); return; } }
    }
    p = skip(p); if (*p == '(' || !*p) { bad(line); return; }
    if (yes != not) do_line(c, p);
}
static BOOL jump(CTX *c, const char *label)
{
    char *p = c->text; int n = lstrlenA(label), i;
    while (*p) {
        char *q = p; while (white(*q)) q++;
        if (*q == ':') { q++; while (white(*q)) q++; for (i = 0; i < n && lo(q[i]) == lo(label[i]); i++) ; if (i == n && (!q[n] || q[n] == '\r' || q[n] == '\n' || white(q[n]))) { c->at = p; return TRUE; } }
        while (*p && *p != '\n') p++;
        if (*p) p++;
    }
    return FALSE;
}
static void command_com(char *p)
{
    char b[LMAX + 24], s[MAX_PATH]; GetWindowsDirectoryA(s, MAX_PATH - 14); wsprintfA(b, "\"%s\\COMMAND.COM\" /C ", s);
    if (lstrlenA(p) > 110) { bad(p); return; }                          /* COMMAND.COM's limit */
    lstrcatA(b, p); start(b, 1, SW_HIDE, NULL);
}
/* one command, already expanded */
static void do_command(CTX *c, char *p)
{
    char t[LMAX], *r; int i; long v; const char *line = p;
    static const char *const nop[] = { "echo", "rem", "setlocal", "endlocal", "title", "cls", "color", "prompt", "pause", "verify", NULL };
    static const char *const old[] = { "del", "erase", "copy", "ren", "rename", "move", "md", "mkdir", "rd", "rmdir", "attrib", "deltree", "xcopy", NULL };
    while (*p == '@' || white(*p)) p++;
    if (!*p || *p == ':') return;
    for (i = 0; nop[i]; i++) if (word(p, nop[i])) return;
    if ((r = word(p, "if"))) { do_if(c, r, line); return; }
    if ((r = word(p, "exit"))) {
        r = skip(r); i = 0; if ((*r == '/') && lo(r[1]) == 'b') { i = 1; r = skip(r + 2); }
        token(r, t, LMAX); if (number(t, &v)) g_err = (DWORD)v;
        if (i) { c->at = c->text + lstrlenA(c->text); c->left = 1; } else g_exit = 1;
        return;
    }
    if ((r = word(p, "goto"))) {
        r = skip(r); if (*r == ':') r++; token(r, t, LMAX); c->left = 1;
        if (!lstrcmpiA(t, "eof")) c->at = c->text + lstrlenA(c->text); else if (!jump(c, t)) bad(line);
        return;
    }
    if ((r = word(p, "set"))) {
        r = skip(r); if (*r == '/' || !*r) { bad(line); return; }
        if (*r == '"') { r++; i = lstrlenA(r); while (i && r[i - 1] != '"') i--; if (i) r[i - 1] = 0; }
        for (i = 0; r[i] && r[i] != '='; i++) ;
        if (!r[i]) { bad(line); return; }
        r[i] = 0; SetEnvironmentVariableA(r, r[i + 1] ? r + i + 1 : NULL); return;
    }
    if ((r = word(p, "start"))) { do_start(r); return; }
    if ((r = word(p, "call"))) { r = skip(r); if (*r == ':') { bad(line); return; } start(r, 1, SW_SHOWNORMAL, NULL); return; }
    if ((r = word(p, "shift"))) { c->first++; return; }
    if ((r = word(p, "cd")) || (r = word(p, "chdir")) || (r = word(p, "pushd"))) {
        if (lo(*p) == 'p') { if (g_npush == 16) { bad(line); return; } GetCurrentDirectoryA(MAX_PATH, g_push[g_npush++]); }
        r = skip(r); if (*r == '/' && lo(r[1]) == 'd') r = skip(r + 2);
        lstrcpynA(t, r, LMAX); unquote(t); for (i = lstrlenA(t); i && white(t[i - 1]); ) t[--i] = 0;
        if (*t) g_err = SetCurrentDirectoryA(t) ? 0 : 1;
        return;
    }
    if (word(p, "popd")) { if (g_npush) SetCurrentDirectoryA(g_push[--g_npush]); return; }
    if (word(p, "for") || *p == '(' || *p == ')') { bad(line); return; }
    for (i = 0; old[i]; i++) if (word(p, old[i])) { command_com(p); return; }
    start(p, 1, SW_SHOWNORMAL, NULL);
}
/* a line: redirections out, then the commands between & && || */
static void do_line(CTX *c, char *p)
{
    char b[LMAX]; int n = 0, q = 0, run = 1;
    char *t = skip(p); while (*t == '@' || white(*t)) t++;
    if (word(t, "rem") || *t == ':') return;
    if (word(t, "if")) { do_command(c, p); return; }                     /* the condition holds for the whole rest of the line */
    for (;; p++) {
        if (*p == '"') q = !q;
        if (!q && *p == '^' && p[1]) { p++; if (n < LMAX - 1) b[n++] = *p; continue; }
        if (!q && (*p == '>' || *p == '<')) {
            if (n && b[n - 1] >= '0' && b[n - 1] <= '9' && (n == 1 || white(b[n - 2]))) n--;
            while (*p == '>' || *p == '<') p++;
            if (*p == '&') p++;
            while (white(*p)) p++;
            { int k = 0; while (*p && (k || !(white(*p) || *p == '&' || *p == '|' || *p == '>' || *p == '<'))) { if (*p == '"') k = !k; p++; } }
            p--; continue;
        }
        if (!*p || (!q && (*p == '&' || *p == '|'))) {
            char op = *p; int two = op && p[1] == op;
            if (op == '|' && !two) { bad(p); return; }                   /* pipes */
            b[n] = 0; n = 0; if (run) do_command(c, b);
            if (!op || g_exit || c->left) return;                        /* the end, or EXIT /B or GOTO left the line */
            run = op == '&' ? (two ? g_err == 0 : 1) : g_err != 0; if (two) p++;
            continue;
        }
        if (n < LMAX - 1) b[n++] = *p;
    }
}
static int run_file(const char *file, char **av, int ac)
{
    CTX *c; HANDLE f; DWORD n, got = 0; char raw[LMAX], line[LMAX]; int i;
    if (g_depth == 8 || !(c = (CTX *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(CTX)))) { g_err = 8; return 0; }
    if (!GetFullPathNameA(file, MAX_PATH, c->file, NULL)) lstrcpynA(c->file, file, MAX_PATH);
    f = CreateFileA(c->file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) { g_err = GetLastError(); note("cannot open: ", c->file); HeapFree(GetProcessHeap(), 0, c); return 0; }
    n = GetFileSize(f, NULL); if (n > 0x100000) n = 0x100000;
    c->text = (char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n + 1); if (c->text) ReadFile(f, c->text, n, &got, NULL);
    CloseHandle(f); c->narg = ac; for (i = 0; i < ac && i < 64; i++) c->arg[i] = av[i];
    g_depth++; c->at = c->text;
    if (c->at && (BYTE)c->at[0] == 0xEF && (BYTE)c->at[1] == 0xBB && (BYTE)c->at[2] == 0xBF) c->at += 3;
    while (c->at && *c->at && !g_exit) {
        for (i = 0; *c->at && *c->at != '\n'; c->at++) if (*c->at != '\r' && i < LMAX - 1) raw[i++] = *c->at;
        raw[i] = 0; if (*c->at) c->at++;
        { char *t = raw; while (white(*t) || *t == '@') t++; if (*t == ':' || word(t, "rem")) continue; }
        if (!expand(c, raw, line, LMAX)) { bad(raw); break; }
        c->left = 0; do_line(c, line);
    }
    g_depth--; if (c->text) HeapFree(GetProcessHeap(), 0, c->text);
    HeapFree(GetProcessHeap(), 0, c); return 1;
}
int WINAPI WinMain(HINSTANCE hi, HINSTANCE hp, LPSTR cl, int sh)
{
    char *p = GetCommandLineA(), *b = (char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, lstrlenA(GetCommandLineA()) * 2 + 64), *q = b, *av[64], file[MAX_PATH]; int n = 0;
    (void)hi; (void)hp; (void)cl; (void)sh; if (!b) return 8;
    p = token(p, file, MAX_PATH);                                         /* own name */
    while (*(p = skip(p)) && n < 64) { p = token(p, q, LMAX); av[n++] = q; q += lstrlenA(q) + 1; }
    if (!n) { MessageBoxA(NULL, "KEXCMD.EXE runs .cmd files for modern programs:\nKEXCMD.EXE \"file.cmd\" [arguments]", "KernelEx-NG", MB_OK); return 1; }
    lstrcpynA(file, av[0], MAX_PATH); unquote(file);
    run_file(file, av, n); return (int)g_err;
}
