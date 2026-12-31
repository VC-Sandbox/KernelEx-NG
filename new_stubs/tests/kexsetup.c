#include "../kexng_build.h"
/*
 * kexsetup.c - installs KernelEx-NG's kexnt.dll into an existing KernelEx installation.
 *
 *   kexsetup        install / update   (run from the folder that holds kexnt.dll + api-ms-win-*.dll)
 *   kexsetup /u     uninstall
 *   kexsetup /finish  (set up automatically in RunOnce) copies files that were in use and have long names
 *
 * Install:
 *   1. copies kexnt.dll to <KernelEx dir>\KEXNT.DLL (if it is in use: scheduled via WININIT.INI)
 *   2. core.ini: backup to CORE.KNG once, then appends ",KEXNT" to every "contents=" line, so the
 *      KernelEx resolver loads kexnt.dll as an api library (last in the list = its names win)
 *   3. HKLM\Software\KernelEx\KnownDLLs  KEXNT = KEXNT.DLL  (so "kexnt.dll" imports from the
 *      api-ms forwarders find the same file in the KernelEx dir)
 *   4. copies api-ms-win-*.dll to the SYSTEM dir; the list goes to <KernelEx dir>\KEXNG.LST
 *   5. copies the stub DLLs of stub_dlls.txt (winhttp, dbghelp, ...) to SYSTEM where Windows has none
 *   6. KernelEx 4.5.2 core: shared heap 1 MB -> 8 MB (backup KERNELEX.KNG)
 * Uninstall reverses 2-4 and deletes KEXNT.DLL. A restart is needed either way (KernelEx reads
 * core.ini at boot). Log: kexsetup.log next to this program.
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include "cpu486.h"   /* build 153: CPUID only where the CPU has it (486) */

static FILE *g_log;
static int g_err;
#define LOG(...) do { printf(__VA_ARGS__); if (g_log) { fprintf(g_log, __VA_ARGS__); fflush(g_log); } } while (0)
#define ERR(...) do { g_err++; LOG("ERROR: " __VA_ARGS__); } while (0)

static char g_kexdir[MAX_PATH], g_srcdir[MAX_PATH], g_sysdir[MAX_PATH];

static void join(char *out, const char *dir, const char *file)
{
    size_t n = strlen(dir);
    snprintf(out, MAX_PATH, "%s%s%s", dir, (n && dir[n - 1] == '\\') ? "" : "\\", file);
}
/* build 150: the CD keeps its files in folders (SYSTEM, APISETS, STUBS, WIN10, TOOLS, TESTS). A file is looked for
 * in those folders first, then next to kexsetup.exe (an older flat CD; also old files left in C:\KEXTEST when the new
 * CD was copied over it without DELTREE must not win). out = the found path, else next to kexsetup. */
static const char *const g_subdirs[] = { "SYSTEM", "APISETS", "STUBS", "WIN10", "TOOLS", "TESTS", NULL };
static BOOL srcfile(char *out, const char *name)
{
    char dir[MAX_PATH]; int i;
    for (i = 0; g_subdirs[i]; i++) {
        join(dir, g_srcdir, g_subdirs[i]); join(out, dir, name);
        if (GetFileAttributesA(out) != 0xFFFFFFFF) return TRUE;
    }
    join(out, g_srcdir, name);
    return GetFileAttributesA(out) != 0xFFFFFFFF;
}

/* Add "key=value" right after [rename] in WININIT.INI (processed by Windows on next boot, before
 * any DLL is loaded). WININIT runs in real mode: both paths must be short 8.3 paths. */
static BOOL wininit_add(const char *key, const char *value)
{
    char path[MAX_PATH], *buf = NULL, *pos;
    long size = 0;
    FILE *f;
    GetWindowsDirectoryA(path, sizeof(path));
    join(path, path, "WININIT.INI");
    if ((f = fopen(path, "rb"))) {
        fseek(f, 0, SEEK_END); size = ftell(f); fseek(f, 0, SEEK_SET);
        buf = (char *)calloc(1, size + 1);
        if (buf && fread(buf, 1, size, f) != (size_t)size) size = 0;
        fclose(f);
    }
    if (!(f = fopen(path, "wb"))) { free(buf); return FALSE; }
    pos = buf ? strstr(buf, "[rename]") : NULL;
    if (!pos && buf) pos = strstr(buf, "[Rename]");
    if (pos) {
        pos += 8;
        while (*pos == '\r' || *pos == '\n') pos++;
        fwrite(buf, 1, pos - buf, f);
        fprintf(f, "%s=%s\r\n", key, value);
        fwrite(pos, 1, size - (pos - buf), f);
    } else {
        if (buf) fwrite(buf, 1, size, f);
        fprintf(f, "\r\n[rename]\r\n%s=%s\r\n", key, value);
    }
    fclose(f);
    free(buf);
    return TRUE;
}

static BOOL short_path(const char *in, char *out)
{
    DWORD n = GetShortPathNameA(in, out, MAX_PATH);
    return n && n < MAX_PATH;
}

/* build 180: drop a pending "NUL=<file>" (delete at next boot) or "<file>=<staged copy>" (replace at next boot) for a
 * file this install puts in place - /u also schedules KernelEx's own KERNELEX.DLL back (KERNEL~1.NEW). /u schedules
 * in-use files (KEXNT.DLL, KEXVER.DLL, ...) for deletion; a reinstall before the restart found the same files and
 * skipped them, and the next boot deleted them - every modern program then failed with CreateProcess error 31
 * (found by the KEXMSI session, build 176). Returns TRUE when a line was removed. */
static BOOL wininit_cancel_delete(const char *file)
{
    char path[MAX_PATH], sf[MAX_PATH], *buf, *line, *next, *out; long size; FILE *f; int removed = 0;
    if (!short_path(file, sf)) return FALSE;
    GetWindowsDirectoryA(path, sizeof(path));
    join(path, path, "WININIT.INI");
    if (!(f = fopen(path, "rb"))) return FALSE;
    fseek(f, 0, SEEK_END); size = ftell(f); fseek(f, 0, SEEK_SET);
    buf = (char *)calloc(1, size + 1); out = (char *)calloc(1, size + 1);
    if (!buf || !out || fread(buf, 1, size, f) != (size_t)size) { fclose(f); free(buf); free(out); return FALSE; }
    fclose(f);
    for (line = buf; *line; line = next) {
        size_t len, ll;
        for (next = line; *next && *next != '\n'; next++) ;
        if (*next) next++;
        len = (size_t)(next - line); ll = len;
        while (ll && (line[ll - 1] == '\n' || line[ll - 1] == '\r')) ll--;
        if (ll == 4 + strlen(sf) && !_strnicmp(line, "NUL=", 4) && !_strnicmp(line + 4, sf, strlen(sf))) { removed++; continue; }
        if (ll > strlen(sf) && line[strlen(sf)] == '=' && !_strnicmp(line, sf, strlen(sf))) { removed++; continue; }   /* a pending replacement too */
        strncat(out, line, len);
    }
    if (removed && (f = fopen(path, "wb"))) { fwrite(out, 1, strlen(out), f); fclose(f); }
    free(buf); free(out);
    if (removed) LOG("  kept     %s (a deletion/replacement at restart, left by an uninstall, was cancelled)\n", file);
    return removed != 0;
}

/* Copy src -> dst; if dst is locked (DLL loaded somewhere) stage it and replace at next boot. */
/* 8.3 base name? WININIT.INI runs in real-mode DOS before Windows and only knows short names: a long
 * name replaced through it loses its long name (bcryptprimitives.dll became just BCRYPT~1.DLL). */
static BOOL is_83(const char *path)
{
    const char *b = strrchr(path, '\\'), *dot; int n, e;
    b = b ? b + 1 : path;
    dot = strchr(b, '.');
    n = dot ? (int)(dot - b) : (int)strlen(b);
    e = dot ? (int)strlen(dot + 1) : 0;
    if (n < 1 || n > 8 || e > 3 || (dot && strchr(dot + 1, '.'))) return FALSE;
    /* build 217: small letters are no long name (only the way the name is shown). Our stubs are in small letters: one in use
     * (DNSAPI.DLL, held by Office's licensing service) waited for the logon, after the KernelEx core had read its export table -
     * programs then called the old addresses in the new file until the next restart (OSPPSVC crashed in DNSAPI.DLL). */
    for (; *b; b++) if (*b == ' ') return FALSE;
    return TRUE;
}

/* Long names in use: finished by "KEXSETUP /finish" from RunOnce at the next logon (inside Windows,
 * so long names survive). Pairs go to <KernelEx dir>\KEXNG.PND as "destination|staged copy". */
static BOOL pending_add(const char *dst, const char *stage)
{
    char pnd[MAX_PATH], exe[MAX_PATH], sexe[MAX_PATH], cmd[MAX_PATH + 16]; FILE *f; HKEY k;
    join(pnd, g_kexdir, "KEXNG.PND");
    if (!(f = fopen(pnd, "a"))) return FALSE;
    fprintf(f, "%s|%s\n", dst, stage);
    fclose(f);
    GetModuleFileNameA(NULL, exe, sizeof(exe));
    if (!short_path(exe, sexe)) lstrcpyA(sexe, exe);
    snprintf(cmd, sizeof(cmd), "%s /finish", sexe);
    if (RegCreateKeyA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", &k) != ERROR_SUCCESS)
        return FALSE;
    RegSetValueExA(k, "KexNgFinish", 0, REG_SZ, (const BYTE *)cmd, (DWORD)strlen(cmd) + 1);
    RegCloseKey(k);
    return TRUE;
}

/* Files copied from the CD keep the CD's read-only attribute, and CopyFile cannot overwrite a read-only
 * file (error 5, the same code as "in use"). Clear it on every destination we write. */
/* build 39: KEXAUDIO.DLL (Core Audio over waveOut) in SYSTEM, registered as the in-process server of
 * CLSID_MMDeviceEnumerator - what Chromium and other Vista+ programs CoCreateInstance for sound. */
#define MMDEV_KEY "CLSID\\{BCDE0395-E52F-467C-8E3D-C4579291692E}"
static void audio_register(BOOL add, const char *dll)
{
    HKEY k; char old[MAX_PATH]; DWORD sz = sizeof(old), type;
    if (add) {
        if (RegOpenKeyExA(HKEY_CLASSES_ROOT, MMDEV_KEY "\\InprocServer32", 0, KEY_READ, &k) == ERROR_SUCCESS) {
            if (RegQueryValueExA(k, NULL, NULL, &type, (BYTE *)old, &sz) == ERROR_SUCCESS && !strstr(old, "KEXAUDIO") && !strstr(old, "kexaudio")) {
                RegCloseKey(k); LOG("  MMDeviceEnumerator already registered to %s - left alone\n", old); return;
            }
            RegCloseKey(k);
        }
        if (RegCreateKeyExA(HKEY_CLASSES_ROOT, MMDEV_KEY, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL) == ERROR_SUCCESS) {
            RegSetValueExA(k, NULL, 0, REG_SZ, (const BYTE *)"MMDeviceEnumerator class (KernelEx-NG)", 39); RegCloseKey(k);
        }
        if (RegCreateKeyExA(HKEY_CLASSES_ROOT, MMDEV_KEY "\\InprocServer32", 0, NULL, 0, KEY_WRITE, NULL, &k, NULL) == ERROR_SUCCESS) {
            RegSetValueExA(k, NULL, 0, REG_SZ, (const BYTE *)dll, (DWORD)strlen(dll) + 1);
            RegSetValueExA(k, "ThreadingModel", 0, REG_SZ, (const BYTE *)"Both", 5);
            RegCloseKey(k);
            LOG("  registry: MMDeviceEnumerator (Core Audio) -> %s\n", dll);
        } else ERR("cannot register MMDeviceEnumerator (error %lu)\n", GetLastError());
    } else {
        if (RegOpenKeyExA(HKEY_CLASSES_ROOT, MMDEV_KEY "\\InprocServer32", 0, KEY_READ, &k) == ERROR_SUCCESS) {
            BOOL ours = RegQueryValueExA(k, NULL, NULL, &type, (BYTE *)old, &sz) == ERROR_SUCCESS && (strstr(old, "KEXAUDIO") || strstr(old, "kexaudio"));
            RegCloseKey(k);
            if (!ours) return;
        }
        RegDeleteKeyA(HKEY_CLASSES_ROOT, MMDEV_KEY "\\InprocServer32");
        RegDeleteKeyA(HKEY_CLASSES_ROOT, MMDEV_KEY);
        LOG("  registry: MMDeviceEnumerator registration removed\n");
    }
}

/* build 217: what KEXSETUP made itself in keys that may belong to somebody else: a DWORD of bits per key under our own CLSID.
 * Written once, when something is added; a second installation finds its own entries there and keeps the record. */
#define MADE_KEY 1      /* the key was not there */
#define MADE_VALUE 2    /* the value beside ours (name of an interface, Locale) was not there */
static DWORD made_get(const char *clsid, const char *what)
{
    char key[64]; HKEY k; DWORD v = 0, t, n = 4;
    sprintf(key, "CLSID\\%s\\Made", clsid);
    if (RegOpenKeyExA(HKEY_CLASSES_ROOT, key, 0, KEY_READ, &k) != ERROR_SUCCESS) return 0;
    if (RegQueryValueExA(k, what, NULL, &t, (BYTE *)&v, &n) != ERROR_SUCCESS || t != REG_DWORD) v = 0;
    RegCloseKey(k); return v;
}
static void made_set(const char *clsid, const char *what, DWORD v)
{
    char key[64]; HKEY k;
    sprintf(key, "CLSID\\%s\\Made", clsid);
    if (RegCreateKeyExA(HKEY_CLASSES_ROOT, key, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL) != ERROR_SUCCESS) return;
    RegSetValueExA(k, what, 0, REG_DWORD, (const BYTE *)&v, 4); RegCloseKey(k);
}
/* removes a key only when nothing is in it any more (RegDeleteKey on Windows 98 takes subkeys along). An empty default value is no value */
static BOOL key_drop_empty(HKEY root, const char *key)
{
    HKEY k; DWORD n = 1, v = 1, z = 0;
    if (RegOpenKeyExA(root, key, 0, KEY_READ, &k) != ERROR_SUCCESS) return FALSE;
    if (RegQueryInfoKeyA(k, NULL, NULL, NULL, &n, NULL, NULL, &v, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) n = 1;
    if (v == 1 && RegQueryValueExA(k, NULL, NULL, NULL, NULL, &z) == ERROR_SUCCESS && z <= 1) v = 0;
    RegCloseKey(k);
    return !n && !v && RegDeleteKeyA(root, key) == ERROR_SUCCESS;
}

/* build 217: KEXWBRK.DLL (wordbrk/kexwbrk.c), the language-neutral word breaker, under the key of the Indexing Service of
 * Windows 2000 / XP. An entry for locale 0 that somebody else made is left alone; /u removes only what was added. */
#define WBRK_CLSID "{694F9B41-DDBD-47CD-91C9-2E1F0B5A8736}"
#define WBRK_KEY "SYSTEM\\CurrentControlSet\\Control\\ContentIndex"
static void wbrk_register(BOOL add, const char *dll)
{
    static const char *const path[3] = { WBRK_KEY, WBRK_KEY "\\Language", WBRK_KEY "\\Language\\Neutral" }, *const tag[3] = { "ContentIndex", "Language", "Neutral" };
    HKEY k; char cur[64] = ""; DWORD sz = sizeof(cur), type, loc = 0, zero = 0, made[3], disp; BOOL has = FALSE, ours, hasloc = FALSE; int i;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, path[2], 0, KEY_READ, &k) == ERROR_SUCCESS) {
        has = RegQueryValueExA(k, "WBreakerClass", NULL, &type, (BYTE *)cur, &sz) == ERROR_SUCCESS && type == REG_SZ && cur[0];
        sz = 4; hasloc = RegQueryValueExA(k, "Locale", NULL, &type, (BYTE *)&loc, &sz) == ERROR_SUCCESS; RegCloseKey(k);
    }
    ours = has && !_stricmp(cur, WBRK_CLSID);
    if (!add) {
        if (ours && RegOpenKeyExA(HKEY_LOCAL_MACHINE, path[2], 0, KEY_WRITE, &k) == ERROR_SUCCESS) {
            RegDeleteValueA(k, "WBreakerClass");
            if (made_get(WBRK_CLSID, tag[2]) & MADE_VALUE) RegDeleteValueA(k, "Locale");
            RegCloseKey(k);
        }
        for (i = 2; i >= 0; i--) if (!(made_get(WBRK_CLSID, tag[i]) & MADE_KEY) || !key_drop_empty(HKEY_LOCAL_MACHINE, path[i])) break;
        RegDeleteKeyA(HKEY_CLASSES_ROOT, "CLSID\\" WBRK_CLSID "\\InprocServer32"); RegDeleteKeyA(HKEY_CLASSES_ROOT, "CLSID\\" WBRK_CLSID "\\Made"); RegDeleteKeyA(HKEY_CLASSES_ROOT, "CLSID\\" WBRK_CLSID);
        return;
    }
    if (RegCreateKeyExA(HKEY_CLASSES_ROOT, "CLSID\\" WBRK_CLSID, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL) == ERROR_SUCCESS) {
        RegSetValueExA(k, NULL, 0, REG_SZ, (const BYTE *)"Neutral word breaker (KernelEx-NG)", 35); RegCloseKey(k);
    }
    if (RegCreateKeyExA(HKEY_CLASSES_ROOT, "CLSID\\" WBRK_CLSID "\\InprocServer32", 0, NULL, 0, KEY_WRITE, NULL, &k, NULL) != ERROR_SUCCESS) { ERR("cannot register KEXWBRK.DLL (error %lu)\n", GetLastError()); return; }
    RegSetValueExA(k, NULL, 0, REG_SZ, (const BYTE *)dll, (DWORD)strlen(dll) + 1);
    RegSetValueExA(k, "ThreadingModel", 0, REG_SZ, (const BYTE *)"Both", 5);
    RegCloseKey(k);
    if (!has && hasloc && loc) { LOG("  registry: Language\\Neutral is an entry for another language - word breaker not entered\n"); return; }
    if (!has) {
        for (i = 0; i < 3; i++) {
            made[i] = 0;
            if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, path[i], 0, NULL, 0, KEY_WRITE, NULL, &k, &disp) != ERROR_SUCCESS) { ERR("cannot create %s (error %lu)\n", path[i], GetLastError()); return; }
            if (disp == REG_CREATED_NEW_KEY) made[i] = MADE_KEY;
            if (i == 2) {
                if (!hasloc) { RegSetValueExA(k, "Locale", 0, REG_DWORD, (const BYTE *)&zero, 4); made[i] |= MADE_VALUE; }
                RegSetValueExA(k, "WBreakerClass", 0, REG_SZ, (const BYTE *)WBRK_CLSID, 39);
            }
            RegCloseKey(k); made_set(WBRK_CLSID, tag[i], made[i]);
        }
    }
    LOG("  registry: neutral word breaker -> %s\n", has && !ours ? cur : "KEXWBRK.DLL");
}

/* build 217: KEXOLEDB.DLL (oledb/kexoledb.c), the proxies for the OLE DB 2.5 interfaces. An interface somebody else handles
 * already (a newer MDAC) is left alone; /u removes only what was added. */
#define OLEDBPS_CLSID "{933F0829-CD6F-41E9-9690-4B37BE6627FF}"
static void oledbps_register(BOOL add, const char *dll)
{
    static const struct { const char *id, *name; } itf[] = { { "B0", "IScopedOperations" }, { "B1", "IBindResource" }, { "B2", "ICreateRow" },
        { "B4", "IRow" }, { "B5", "IRowChange" }, { "AE", "IRowSchemaChange" }, { "BA", "IGetSession" } };
    HKEY k; char key[128], ps[160], cur[64]; DWORD sz, type, disp, made; int i, done = 0; BOOL has, ours;
    if (add) {
        if (RegCreateKeyExA(HKEY_CLASSES_ROOT, "CLSID\\" OLEDBPS_CLSID, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL) == ERROR_SUCCESS) {
            RegSetValueExA(k, NULL, 0, REG_SZ, (const BYTE *)"OLE DB 2.5 proxies (KernelEx-NG)", 33); RegCloseKey(k);
        }
        if (RegCreateKeyExA(HKEY_CLASSES_ROOT, "CLSID\\" OLEDBPS_CLSID "\\InprocServer32", 0, NULL, 0, KEY_WRITE, NULL, &k, NULL) != ERROR_SUCCESS) { ERR("cannot register KEXOLEDB.DLL (error %lu)\n", GetLastError()); return; }
        RegSetValueExA(k, NULL, 0, REG_SZ, (const BYTE *)dll, (DWORD)strlen(dll) + 1);
        RegSetValueExA(k, "ThreadingModel", 0, REG_SZ, (const BYTE *)"Both", 5);
        RegCloseKey(k);
    }
    for (i = 0; i < (int)(sizeof itf / sizeof itf[0]); i++) {
        sprintf(key, "Interface\\{0C733A%s-2A1C-11CE-ADE5-00AA0044773D}", itf[i].id); sprintf(ps, "%s\\ProxyStubClsid32", key);
        has = ours = FALSE; sz = sizeof(cur);
        if (RegOpenKeyExA(HKEY_CLASSES_ROOT, ps, 0, KEY_READ, &k) == ERROR_SUCCESS) {
            has = RegQueryValueExA(k, NULL, NULL, &type, (BYTE *)cur, &sz) == ERROR_SUCCESS && type == REG_SZ && cur[0];
            ours = has && !_stricmp(cur, OLEDBPS_CLSID); RegCloseKey(k);
        }
        if (add && !has) {
            made = 0;
            if (RegCreateKeyExA(HKEY_CLASSES_ROOT, key, 0, NULL, 0, KEY_READ | KEY_WRITE, NULL, &k, &disp) == ERROR_SUCCESS) {
                if (disp == REG_CREATED_NEW_KEY) made |= MADE_KEY;
                sz = 0;
                if (RegQueryValueExA(k, NULL, NULL, NULL, NULL, &sz) != ERROR_SUCCESS || sz <= 1) {   /* Windows 98: an unset default value reads as "" */
                    RegSetValueExA(k, NULL, 0, REG_SZ, (const BYTE *)itf[i].name, (DWORD)strlen(itf[i].name) + 1); made |= MADE_VALUE;
                }
                RegCloseKey(k);
            }
            if (RegCreateKeyExA(HKEY_CLASSES_ROOT, ps, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL) == ERROR_SUCCESS) {
                RegSetValueExA(k, NULL, 0, REG_SZ, (const BYTE *)OLEDBPS_CLSID, 39); RegCloseKey(k); done++;
            }
            made_set(OLEDBPS_CLSID, itf[i].name, made);
        }
        if (!add && ours) {
            RegDeleteKeyA(HKEY_CLASSES_ROOT, ps); made = made_get(OLEDBPS_CLSID, itf[i].name); done++;
            if ((made & MADE_VALUE) && RegOpenKeyExA(HKEY_CLASSES_ROOT, key, 0, KEY_WRITE, &k) == ERROR_SUCCESS) { RegDeleteValueA(k, ""); RegDeleteValueA(k, NULL); RegCloseKey(k); }
            if (made & MADE_KEY) key_drop_empty(HKEY_CLASSES_ROOT, key);
        }
    }
    if (!add) { RegDeleteKeyA(HKEY_CLASSES_ROOT, "CLSID\\" OLEDBPS_CLSID "\\InprocServer32"); RegDeleteKeyA(HKEY_CLASSES_ROOT, "CLSID\\" OLEDBPS_CLSID "\\Made"); RegDeleteKeyA(HKEY_CLASSES_ROOT, "CLSID\\" OLEDBPS_CLSID); }
    LOG("  registry: %d OLE DB 2.5 interface(s) %s KEXOLEDB.DLL\n", done, add ? "->" : "no longer handled by");
}

/* build 174: the .msi Open verb (double-click) -> KEXMSI.EXE, which sends every package Windows 98's Windows Installer 2.0
 * handles to the original command unchanged and installs only the others itself (tests/kexmsi.c). The original command
 * is kept in HKLM\Software\KernelEx\KexNG MsiOpenCmd and put back by /u (only while the verb still points at KEXMSI). */
static void msi_open_verb(BOOL add, const char *exe)
{
    char prog[128] = "Msi.Package", key[256], cur[MAX_PATH + 64], saved[MAX_PATH + 64]; DWORD n = sizeof(prog), t; HKEY k, ng;
    if (RegOpenKeyExA(HKEY_CLASSES_ROOT, ".msi", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        if (RegQueryValueExA(k, NULL, NULL, &t, (BYTE *)prog, &n) != ERROR_SUCCESS || t != REG_SZ || !prog[0]) lstrcpyA(prog, "Msi.Package");
        RegCloseKey(k);
    }
    sprintf(key, "%s\\shell\\Open\\command", prog);
    cur[0] = 0; n = sizeof(cur);
    if (RegOpenKeyExA(HKEY_CLASSES_ROOT, key, 0, KEY_READ, &k) == ERROR_SUCCESS) {
        if (RegQueryValueExA(k, NULL, NULL, &t, (BYTE *)cur, &n) != ERROR_SUCCESS) cur[0] = 0;
        RegCloseKey(k);
    }
    if (RegCreateKeyA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", &ng) != ERROR_SUCCESS) return;
    if (add) {
        char cmd[MAX_PATH + 16];
        if (!cur[0] && GetFileAttributesA(exe) == 0xFFFFFFFF) { RegCloseKey(ng); return; }
        if (!strstr(cur, "KEXMSI") && !strstr(cur, "kexmsi")) {
            if (cur[0]) RegSetValueExA(ng, "MsiOpenCmd", 0, REG_SZ, (const BYTE *)cur, (DWORD)strlen(cur) + 1);
            LOG("  .msi Open verb was: %s\n", cur[0] ? cur : "(none)");
        }
        sprintf(cmd, "\"%s\" \"%%1\"", exe);
        if (RegCreateKeyA(HKEY_CLASSES_ROOT, key, &k) == ERROR_SUCCESS) {
            RegSetValueExA(k, NULL, 0, REG_SZ, (const BYTE *)cmd, (DWORD)strlen(cmd) + 1); RegCloseKey(k);
            LOG("  .msi Open verb -> %s (packages Windows Installer 2.0 handles still go to the command above)\n", cmd);
        }
    } else if (strstr(cur, "KEXMSI") || strstr(cur, "kexmsi")) {
        n = sizeof(saved);
        if (RegQueryValueExA(ng, "MsiOpenCmd", NULL, &t, (BYTE *)saved, &n) != ERROR_SUCCESS || t != REG_SZ || !saved[0])
            lstrcpyA(saved, "msiexec.exe /i \"%1\"");
        if (RegCreateKeyA(HKEY_CLASSES_ROOT, key, &k) == ERROR_SUCCESS) {
            RegSetValueExA(k, NULL, 0, REG_SZ, (const BYTE *)saved, (DWORD)strlen(saved) + 1); RegCloseKey(k);
            LOG("  .msi Open verb restored: %s\n", saved);
        }
        RegDeleteValueA(ng, "MsiOpenCmd");
    }
    RegCloseKey(ng);
}

static void make_writable(const char *path)
{
    DWORD a = GetFileAttributesA(path);
    if (a != 0xFFFFFFFF && (a & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)))
        SetFileAttributesA(path, a & ~(FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM));
}

/* build 54: same content already installed? (a file Windows keeps loaded - e.g. a .cpl while Explorer or the
 * Control Panel shows it - cannot be replaced, and need not be) */
static BOOL same_content(const char *a, const char *b)
{
    HANDLE fa = CreateFileA(a, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL), fb;
    static char ba[65536], bb[65536]; DWORD na, nb; BOOL same = FALSE;
    if (fa == INVALID_HANDLE_VALUE) return FALSE;
    fb = CreateFileA(b, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (fb == INVALID_HANDLE_VALUE) { CloseHandle(fa); return FALSE; }
    if (GetFileSize(fa, NULL) == GetFileSize(fb, NULL)) {
        same = TRUE;
        for (;;) {
            if (!ReadFile(fa, ba, sizeof(ba), &na, NULL) || !ReadFile(fb, bb, sizeof(bb), &nb, NULL) || na != nb) { same = FALSE; break; }
            if (!na) break;
            if (memcmp(ba, bb, na)) { same = FALSE; break; }
        }
    }
    CloseHandle(fa); CloseHandle(fb);
    return same;
}
/* CopyFile with a few retries (Explorer or an antivirus may hold the file for a moment) */
static BOOL copy_retry(const char *src, const char *dst)
{
    int i;
    for (i = 0; i < 4; i++) { if (CopyFileA(src, dst, FALSE)) return TRUE; Sleep(400); }
    return FALSE;
}

static void install_file(const char *src, const char *dst)
{
    char stage[MAX_PATH], sdst[MAX_PATH], sstage[MAX_PATH];
    wininit_cancel_delete(dst);                                 /* build 180: an uninstall's pending delete */
    if (same_content(src, dst)) { LOG("  same     %s (already installed)\n", dst); return; }
    make_writable(dst);
    if (copy_retry(src, dst)) { make_writable(dst); LOG("  copied   %s\n", dst); return; }
    /* destination is in use (error 5 = ACCESS_DENIED) */
    snprintf(stage, sizeof(stage), "%s.NEW", dst);
    make_writable(stage);
    DeleteFileA(stage);                                         /* remove stale .NEW from a previous run */
    if (!copy_retry(src, stage)) { ERR("cannot copy %s -> %s (error %lu) - close Control Panel / Explorer windows showing it and run KEXSETUP again\n", src, stage, GetLastError()); return; }
    make_writable(stage);
    if (is_83(dst)) {
        if (short_path(dst, sdst) && short_path(stage, sstage) && wininit_add(sdst, sstage)) {
            LOG("  in use   %s -> will be replaced at restart (WININIT)\n", dst);
            return;
        }
    } else if (pending_add(dst, stage)) {
        LOG("  in use   %s -> will be replaced after restart (KEXSETUP /finish at logon)\n", dst);
        return;
    }
    ERR("cannot copy %s -> %s (error %lu)\n", src, dst, GetLastError());
}

/* KEXSETUP /finish (from RunOnce): copy the staged files whose destinations were in use. */
static void finish_pending(void)
{
    char pnd[MAX_PATH], line[2 * MAX_PATH + 4], *bar, *nl; FILE *f; int n = 0;
    join(pnd, g_kexdir, "KEXNG.PND");
    if (!(f = fopen(pnd, "r"))) { LOG("  nothing pending\n"); return; }
    while (fgets(line, sizeof(line), f)) {
        if ((nl = strpbrk(line, "\r\n"))) *nl = 0;
        if (!(bar = strchr(line, '|'))) continue;
        *bar++ = 0;
        make_writable(line); make_writable(bar);
        if (CopyFileA(bar, line, FALSE)) { make_writable(line); DeleteFileA(bar); LOG("  replaced %s\n", line); n++; }
        else ERR("cannot replace %s (error %lu) - run KEXSETUP again\n", line, GetLastError());
    }
    fclose(f);
    DeleteFileA(pnd);
    LOG("  %d pending file(s) replaced\n", n);
}

static void remove_file(const char *path)
{
    char s[MAX_PATH];
    if (GetFileAttributesA(path) == 0xFFFFFFFF) return;
    make_writable(path);
    if (DeleteFileA(path)) { LOG("  deleted  %s\n", path); return; }
    if (short_path(path, s) && wininit_add("NUL", s)) { LOG("  in use   %s -> deleted at restart\n", path); return; }
    ERR("cannot delete %s (error %lu)\n", path, GetLastError());
}

/* Add or remove ",KEXNT" on every "contents=" line of core.ini (text edit keeps comments/order). */
static void edit_core_ini(BOOL add)
{
    char ini[MAX_PATH], bak[MAX_PATH], tmp[MAX_PATH], line[1024];
    FILE *in, *out;
    int changed = 0, in_dcfg1 = 0;
    join(ini, g_kexdir, "core.ini");
    join(bak, g_kexdir, "CORE.KNG");
    join(tmp, g_kexdir, "CORE.TMP");
    if (add && GetFileAttributesA(bak) == 0xFFFFFFFF && !CopyFileA(ini, bak, TRUE))
        { ERR("cannot back up %s (error %lu)\n", ini, GetLastError()); return; }
    if (!(in = fopen(ini, "r"))) { ERR("cannot read %s\n", ini); return; }
    if (!(out = fopen(tmp, "w"))) { fclose(in); ERR("cannot write %s\n", tmp); return; }
    while (fgets(line, sizeof(line) - 16, in)) {
        char *nl = strpbrk(line, "\r\n"), *val;
        if (nl) *nl = 0;
        if (line[0] == '[') in_dcfg1 = !strnicmp(line, "[DCFG1]", 7);
        /* SHELL32.SHParseDisplayName in [WINXP.names] stays KernelEx's own "=kexbasen.0". Earlier builds changed it
         * (16:28: ";KEXNG " comment - KernelEx cannot parse it and dropped every XP+ profile; 16:38: "=KEXNT.0") for
         * Mypal's xul.dll; the real cause was KernelEx's app rule *\XUL.DLL = NT2K (see xul_rule). Both are put back. */
        {
            static const char kb[] = "SHELL32.SHParseDisplayName=kexbasen.0", kn[] = "SHELL32.SHParseDisplayName=KEXNT.0";
            char *l = line;
            if (!strnicmp(l, ";KEXNG ", 7)) { l += 7; changed++; }
            if (!stricmp(l, kn)) { fprintf(out, "%s\n", kb); changed++; continue; }
            if (l != line) { fprintf(out, "%s\n", l); continue; }
        }
        /* KERNEL32.CreateIoCompletionPort is pinned to KernelEx's queue-only ports in [NT40.names] (inherited by every
         * NT profile): programs created KernelEx ports while Get/PostQueuedCompletionStatus went to kexnt (build 20-22).
         * Point the pin at kexnt's ports (iocp_ext.c); uninstall puts KernelEx's line back. */
        {
            static const char pk[] = "KERNEL32.CreateIoCompletionPort=kexbases.0", pn[] = "KERNEL32.CreateIoCompletionPort=KEXNT.0";
            if (add && !stricmp(line, pk)) { fprintf(out, "%s\n", pn); changed++; continue; }
            if (!add && !stricmp(line, pn)) { fprintf(out, "%s\n", pk); changed++; continue; }
        }
        /* build 166: GDI32.SetWorldTransform in [NT40.names] (KernelEx's mapping-mode emulation, refuses rotations) is
         * routed to kexnt, which keeps that emulation and accepts rotated matrices without the rotation (gdiguard_ext.c
         * swt_call): cairo dropped whole paints after one refused rotation. Uninstall puts KernelEx's line back. */
        {
            static const char wk[] = "GDI32.SetWorldTransform=kexbases.1", wn[] = "GDI32.SetWorldTransform=KEXNT.0";
            if (add && !stricmp(line, wk)) { fprintf(out, "%s\n", wn); changed++; continue; }
            if (!add && !stricmp(line, wn)) { fprintf(out, "%s\n", wk); changed++; continue; }
        }
        {   /* build 167: ModifyWorldTransform too (kexnt forgets a remembered rotation, then calls KernelEx's) */
            static const char mk[] = "GDI32.ModifyWorldTransform=kexbases.0", mn[] = "GDI32.ModifyWorldTransform=KEXNT.0";
            if (add && !stricmp(line, mk)) { fprintf(out, "%s\n", mn); changed++; continue; }
            if (!add && !stricmp(line, mn)) { fprintf(out, "%s\n", mk); changed++; continue; }
        }
        {   /* build 217: and GetWorldTransform (KernelEx's reports the viewport origin as a transform) */
            static const char gk[] = "GDI32.GetWorldTransform=kexbases.0", gn[] = "GDI32.GetWorldTransform=KEXNT.0";
            if (add && !stricmp(line, gk)) { fprintf(out, "%s\n", gn); changed++; continue; }
            if (!add && !stricmp(line, gn)) { fprintf(out, "%s\n", gk); changed++; continue; }
        }
        {   /* build 225: and GetRandomRgn (KernelEx's moves the clip region by the window's place on the screen, NT only the system region) */
            static const char rk[] = "GDI32.GetRandomRgn=kexbases.0", rn[] = "GDI32.GetRandomRgn=KEXNT.0";
            if (add && !stricmp(line, rk)) { fprintf(out, "%s\n", rn); changed++; continue; }
            if (!add && !stricmp(line, rn)) { fprintf(out, "%s\n", rk); changed++; continue; }
        }
        if (!strnicmp(line, "contents=", 9)) {
            val = line + 9;
            char up[1024];
            strcpy(up, val); strupr(up);
            if (add && stricmp(val, "none") && !strstr(up, "KEXNT")) { strcat(line, ",KEXNT"); changed++; }
            /* build 149: a ",KEXVER" an earlier test build put into Default mode is taken out */
            if (strstr(up, ",KEXVER") && in_dcfg1) {
                char *p = strstr(up, ",KEXVER");
                memmove(val + (p - up), val + (p - up) + 7, strlen(val + (p - up) + 7) + 1); strcpy(up, val); strupr(up); changed++;
            }
            if (!add) {
                char *p = strstr(up, ",KEXVER");
                if (p) { memmove(val + (p - up), val + (p - up) + 7, strlen(val + (p - up) + 7) + 1); strcpy(up, val); strupr(up); changed++; }
                p = strstr(up, ",KEXNT");
                if (p) { memmove(val + (p - up), val + (p - up) + 6, strlen(val + (p - up) + 6) + 1); changed++; }
            }
        }
        fprintf(out, "%s\n", line);
    }
    fclose(in); fclose(out);
    /* CopyFile over the original (no MoveFileEx on 9x): core.ini is never missing, even on failure. */
    if (!CopyFileA(tmp, ini, FALSE)) { ERR("cannot replace %s (error %lu)\n", ini, GetLastError()); return; }
    DeleteFileA(tmp);
    LOG("  core.ini: %d line(s) changed (%s)\n", changed, add ? "contents= include KEXNT" : "KEXNT removed, original lines restored");
    if (add && !changed) LOG("  (kexnt was already listed)\n");
}

/* KernelEx ships the app rule  *\XUL.DLL = NT2K  (for Firefox 3/4, HKLM\Software\KernelEx\AppSettings\Configs).
 * A module's own rule beats the program's setting, so Mypal / Firefox 52 / Pale Moon's xul.dll was resolved as
 * Windows 2000 whatever mypal.exe was set to - and Windows 2000 mode hides SHParseDisplayName, which those
 * xul.dlls import statically (2026-11-01). The first fix pinned the rule to WINXP, which then pinned the Windows
 * version the browser reports, whatever the user picked on the KernelEx tab (2026-11-02).
 * Now: the xul.dll rule is REMOVED, so xul.dll follows its program's setting (KernelEx falls back to the
 * process exe's settings for a module without an entry), and the known Gecko browsers get a default of
 * Windows XP through wildcard program rules (*\MYPAL.EXE = WINXP, ...). The KernelEx tab writes an exact path,
 * which beats a wildcard - so the tab now decides. Old values are kept under HKLM\Software\KernelEx\KexNG
 * (XulRule, and ExeRules = the wildcard rules we added); uninstall puts everything back. Effective after restart. */
/* Build 124: the same Windows XP default for the Visual C++ redistributable setups. Their setup code needs
 * VerifyVersionInfoW, which KernelEx's Default mode hides on purpose (core.ini DCFG1.names: none):
 *   VCREDIST_X86.EXE   Visual C++ 2005-2013 redistributable (2013: WiX Burn, which re-runs itself from %TEMP%)
 *   VC_REDIST.X86.EXE  Visual C++ 2015-2022 redistributable (WiX Burn)
 *   SETUPENGINE.DLL    Visual Studio 2010 setup engine (Visual C++ 2010, .NET 4.0): a module rule, because its
 *                      Setup.exe runs from a randomly named folder and "SETUP.EXE" would catch every setup */
/* build 168: Java 9+ launchers and tools (see g_gecko_exes); java.exe / javaw.exe have KernelEx's own rules (kx_def) */
#define JDK_TOOLS "*\\BIN\\JAR.EXE", "*\\BIN\\JARSIGNER.EXE", "*\\BIN\\JAVAC.EXE", "*\\BIN\\JAVADOC.EXE", "*\\BIN\\JAVAP.EXE", \
    "*\\BIN\\JCMD.EXE", "*\\BIN\\JCONSOLE.EXE", "*\\BIN\\JDB.EXE", "*\\BIN\\JDEPRSCAN.EXE", "*\\BIN\\JDEPS.EXE", \
    "*\\BIN\\JFR.EXE", "*\\BIN\\JHSDB.EXE", "*\\BIN\\JIMAGE.EXE", "*\\BIN\\JINFO.EXE", "*\\BIN\\JLINK.EXE", \
    "*\\BIN\\JMAP.EXE", "*\\BIN\\JMOD.EXE", "*\\BIN\\JPACKAGE.EXE", "*\\BIN\\JPS.EXE", "*\\BIN\\JRUNSCRIPT.EXE", \
    "*\\BIN\\JSHELL.EXE", "*\\BIN\\JSTACK.EXE", "*\\BIN\\JSTAT.EXE", "*\\BIN\\JSTATD.EXE", "*\\BIN\\JWEBSERVER.EXE", \
    "*\\BIN\\JAOTC.EXE", "*\\BIN\\JJS.EXE", "*\\BIN\\JABSWITCH.EXE", "*\\BIN\\JACCESS*.EXE", "*\\BIN\\KEYTOOL.EXE", \
    "*\\BIN\\RMIREGISTRY.EXE", "*\\BIN\\RMIC.EXE", "*\\BIN\\RMID.EXE", "*\\BIN\\SERIALVER.EXE"
static const char *const g_jdk_tools[] = { JDK_TOOLS };
static int is_jdk_tool(const char *exe)
{
    int i;
    for (i = 0; i < (int)(sizeof(g_jdk_tools) / sizeof(g_jdk_tools[0])); i++) if (!strcmp(exe, g_jdk_tools[i])) return 1;
    return 0;
}
static const char *g_gecko_exes[] = { "*\\MYPAL.EXE", "*\\PALEMOON.EXE", "*\\BASILISK.EXE", "*\\SERPENT.EXE",
                                      "*\\FIREFOX.EXE", "*\\SEAMONKEY.EXE", "*\\K-MELEON.EXE",
                                      "*\\VCREDIST_X86.EXE", "*\\VC_REDIST.X86.EXE",
                                      /* build 131: browser installers (7-Zip SFX + NSIS setup.exe in %TEMP%: the setup
                                       * inherits the SFX's setting - KernelEx core/resolver.cpp takes the parent's) */
                                      "*\\PALEMOON-*.EXE", "*\\FIREFOX?SETUP*.EXE", "*\\FIREFOX?INSTALLER*.EXE",
                                      /* build 132: Basilisk's installer ("requires Windows 7 or newer", same NSIS check) */
                                      "*\\BASILISK-*.EXE",
                                      /* build 131: K-Lite Codec Pack (Inno Setup 6.4: Windows 7+, MinVersion checked) */
                                      "*\\K-LITE_CODEC_PACK_*.EXE",
                                      /* build 131: Google Chrome setups (Omaha: Chrome 110+ needs Windows 10) */
                                      "*\\CHROMESTANDALONESETUP*.EXE", "*\\CHROMESETUP*.EXE",
                                      /* build 206: Google Chrome as its installer puts it (system level: Program Files\Google;
                                       * per user: Local Settings\Application Data\Google). Started from the desktop or Start menu
                                       * there is no setup parent to inherit from: chrome.exe in Default/XP mode makes its crash
                                       * handler's pipe inheritable only on Vista+ (measured 2026-12-12). Its uninstaller
                                       * (Add/Remove Programs: <version>\Installer\setup.exe --uninstall), the PWA launcher, and the
                                       * Google updater when it is started on its own need the same profile as at install. */
                                      "*\\GOOGLE\\CHROME\\APPLICATION\\CHROME.EXE", "*\\GOOGLE\\CHROME\\APPLICATION\\CHROME_PROXY.EXE",
                                      "*\\GOOGLE\\CHROME\\APPLICATION\\*\\INSTALLER\\SETUP.EXE",
                                      /* build 216: Active Setup runs it at the first logon after an install, started by Explorer; without a
                                       * Windows 10 version crashpad does not make its first pipe inheritable and the crash handler dies */
                                      "*\\GOOGLE\\CHROME\\APPLICATION\\*\\INSTALLER\\CHRMSTP.EXE",
                                      "*\\GOOGLE\\GOOGLEUPDATER\\*\\UPDATER.EXE",
                                      /* build 216: Microsoft Edge (its setup's version checks: Windows 10), like Google Chrome */
                                      "*\\MICROSOFT\\EDGE\\APPLICATION\\MSEDGE.EXE", "*\\MICROSOFT\\EDGE\\APPLICATION\\MSEDGE_PROXY.EXE",
                                      "*\\MICROSOFT\\EDGE\\APPLICATION\\*\\INSTALLER\\SETUP.EXE",
                                      "*\\MICROSOFT\\EDGEUPDATE\\MICROSOFTEDGEUPDATE.EXE", "*\\MICROSOFTEDGESETUP*.EXE",
                                      "*\\MICROSOFTEDGE_X86_*.EXE",
                                      /* Supermium (Chromium for older Windows): its setup is a 7-Zip package that stops with "Unsupported Windows version" on
                                       * Windows 98, then the browser and uninstaller in the folder the setup offers. Like Google Chrome */
                                      "*\\SUPERMIUM_*SETUP*.EXE", "*\\SUPERMIUM\\CHROME.EXE", "*\\SUPERMIUM\\CHROME_PROXY.EXE", "*\\SUPERMIUM\\UNINSTALL.EXE",
                                      /* Steam (Valve's last client for 32-bit Windows): in Default mode it has no completion ports and stops
                                       * with "no longer supported on your operating system version". Its own programs only - see g_noinherit */
                                      "*\\STEAMSETUP*.EXE", "*\\STEAM.EXE", "*\\STEAMSERVICE.EXE", "*\\STEAMWEBHELPER.EXE",
                                      "*\\STEAMERRORREPORTER.EXE", "*\\STEAMSYSINFO.EXE", "*\\GAMEOVERLAYUI.EXE",
                                      "*\\GLDRIVERQUERY.EXE", "*\\VULKANDRIVERQUERY.EXE", "*\\STEAMCMD.EXE",
                                      /* the DLLs Steam puts into the games it starts, also into Windows 98 games: the same functions as in Steam itself
                                       * (completion ports, ...); the game's own rule stays as it is. gate_ext.c decides by the caller there. */
                                      "*\\GAMEOVERLAYRENDERER.DLL", "*\\STEAMCLIENT.DLL", "*\\TIER0_S.DLL", "*\\VSTDLIB_S.DLL", "*\\CRASHHANDLER.DLL",
                                      "*\\STEAM\\STEAM.DLL",
                                      /* build 132: .NET Framework 4.0 (its SFX; Setup.exe itself is covered by SETUPENGINE.DLL) */
                                      "*\\DOTNETFX40*.EXE",
                                      /* build 152: .NET Framework 3.5 SP1 full package (dotnetfx35.exe). Its extractor is a
                                       * subsystem 4.0 EXE but creates its folder with an NT ACL (OpenProcessToken,
                                       * AllocateAndInitializeSid, InitializeAcl): in Default mode those are Windows 98's stubs
                                       * -> "Unable to find a volume for file extraction" on every drive. Its setup.exe and
                                       * DLLs follow the program that started them. (The VM had this rule only by hand.) */
                                      "*\\DOTNETFX35*.EXE",
                                      /* build 152: the Windows Imaging Component package (WIC_x86_enu.exe: an XP hotfix
                                       * SFX that runs update.exe 6.3). Inside the .NET 3.5 setup it follows the setup's rule;
                                       * started alone (needed for WPF with .NET 4.x) it needs the same Windows XP SP3 profile,
                                       * or its SFX stops at once (exit 0x20000008, measured). */
                                      "*\\WIC_X86*.EXE",
                                      /* build 132: the .NET Framework's own native DLLs (clr.dll, clrjit.dll, mscoreei.dll, ...)
                                       * and its loader shim SYSTEM\mscoree.dll import XP API (clr.dll: VerifyVersionInfoW,
                                       * hidden by KernelEx's Default mode) - KernelEx picks the configuration per module, and
                                       * a .NET program's EXE is a Windows 4.0 image, so these modules need their own rule */
                                      "*\\MICROSOFT.NET\\FRAMEWORK\\*", "*\\MSCOREE.DLL",
                                      /* build 144: .NET 4 keeps its global assembly cache in WINDOWS\Microsoft.NET\assembly;
                                       * its mixed-mode assemblies (System.Data.dll: VerifyVersionInfoA, VerSetConditionMask)
                                       * are loaded from there and failed with error 31 under the program's Default mode */
                                      "*\\MICROSOFT.NET\\ASSEMBLY\\*",
                                      /* build 144: .NET Framework 4.8 offline/web installers (NDP48-x86-x64-AllOS-ENU.exe,
                                       * ndp48-web.exe): their Setup.exe blocks anything older than Windows 7 SP1 */
                                      "*\\NDP48*.EXE",
                                      /* build 149: Java's deployment parts (Web Start, control panel, browser plug-in, quick
                                       * starter, the deploy.dll the JRE setup registers: "RegisterDeploy returned: 2" =
                                       * LoadLibrary(deploy.dll) failed, "linked to missing export KERNEL32.DLL:VerifyVersionInfoW")
                                       * import VerifyVersionInfoA/W + VerSetConditionMask, hidden by KernelEx's Default mode.
                                       * Module rules only: the JVM itself (java.exe, jvm.dll, java.dll, awt.dll) does not use
                                       * them and keeps seeing Windows 98. Covers jre*\bin and jdk*\jre\bin. */
                                      "*\\JAVA\\*\\BIN\\DEPLOY.DLL", "*\\JAVA\\*\\BIN\\JAVAWS.EXE", "*\\JAVA\\*\\BIN\\JAVACPL.EXE",
                                      "*\\JAVA\\*\\BIN\\JP2*", "*\\JAVA\\*\\BIN\\SSV*", "*\\JAVA\\*\\BIN\\JQS.EXE",
                                      "*\\JAVA\\*\\BIN\\NP*.DLL", "*\\JAVA\\*\\BIN\\JPI*.DLL", "*\\JAVA\\*\\BIN\\AXBRIDGE.DLL",
                                      "*\\JAVA\\*\\BIN\\DTPLUGIN\\*",
                                      /* Java 8's net.dll imports VerifyVersionInfoW/VerSetConditionMask (IPv6 stack check); without
                                       * it java.net, NIO and (through NIO) AWT's fonts fail - "A device attached to the system is
                                       * not functioning" */
                                      "*\\JAVA\\*\\BIN\\NET.DLL",
                                      /* Java 8u513 ships the Universal CRT in bin (ucrtbase.dll + api-ms-win-*.dll), whose
                                       * api-ms-win-core-sysinfo-l1-2-0 imports VerSetConditionMask: "UCRTBASE.DLL is linked to
                                       * missing export" -> installer.exe exit 61014, error 1722. Every DLL under a Java folder
                                       * (and below: client\jvm.dll, plugin2, dtplugin) gets WIN98VER - Windows 98 still reported */
                                      "*\\JAVA\\*.DLL",
                                      /* Java 8u513's installer.exe (run by the JRE MSI) loads the Universal CRT, which needs
                                       * VerifyVersionInfoW; its process gets WIN98VER (msiexec keeps Default mode) */
                                      "*\\JAVA\\*\\INSTALLER.EXE",
                                      /* build 149: Java 8u2xx+'s launchers and tools. Their bin folder brings the Universal CRT;
                                       * its api-ms-win-core-kernel32-legacy forwarder names VerifyVersionInfoW, and KernelEx
                                       * resolves forwarders with the EXE's configuration: in Default mode java.exe stopped at
                                       * once ("UCRTBASE.DLL is linked to missing export ...:VerifyVersionInfoW", msvcp140 then
                                       * called a NULL _initialize_onexit_table). Windows 98 is still reported. */
                                      "*\\JAVA\\*\\BIN\\JAVA.EXE", "*\\JAVA\\*\\BIN\\JAVAW.EXE", "*\\JAVA\\*\\BIN\\JAVA-RMI.EXE",
                                      "*\\JAVA\\*\\BIN\\KEYTOOL.EXE", "*\\JAVA\\*\\BIN\\KINIT.EXE", "*\\JAVA\\*\\BIN\\KLIST.EXE",
                                      "*\\JAVA\\*\\BIN\\KTAB.EXE", "*\\JAVA\\*\\BIN\\JJS.EXE", "*\\JAVA\\*\\BIN\\RMIREGISTRY.EXE",
                                      "*\\JAVA\\*\\BIN\\RMID.EXE", "*\\JAVA\\*\\BIN\\ORBD.EXE", "*\\JAVA\\*\\BIN\\SERVERTOOL.EXE",
                                      "*\\JAVA\\*\\BIN\\TNAMESERV.EXE", "*\\JAVA\\*\\BIN\\PACK200.EXE", "*\\JAVA\\*\\BIN\\UNPACK200.EXE",
                                      "*\\JAVA\\*\\BIN\\POLICYTOOL.EXE", "*\\JAVA\\*\\BIN\\JABSWITCH.EXE",
                                      /* build 168: the tools of Java 9 and later, wherever the vendor installs them (Eclipse
                                       * Adoptium, BellSoft, Oracle's Java\jdk-NN, ...). The same Universal CRT forwarders as
                                       * 8u2xx: Temurin 17's javac.exe in Default mode stopped at once with a system-modal
                                       * "api-ms-win-core-kernel32-legacy-l1-1-1: kernel32.dll!VerifyVersionInfoW is not available"
                                       * (jli.dll's _initialize_onexit_table then NULL; the VM hung in the error box). Tool names
                                       * only Java uses (kinit/klist/ktab are left out: MIT Kerberos has programs of those names). */
                                      JDK_TOOLS,
                                      /* build 149: MSI custom actions (Windows Installer 2.0 extracts them to TEMP\MSIxxxx.TMP and
                                       * msiexec, a Windows 98 program, loads them): the JRE's MSIMaintainJunction creates the
                                       * junction Java\latest\jre-1.8 (kexnt link_ext.c). Modules built for Windows 9x keep
                                       * Windows 98's functions (kexver.c checks the caller). */
                                      "*\\MSI*.TMP",   /* build 149: also the api-ms-win-*.dll forwarders beside installer.exe during setup */
                                      /* build 174: KEXMSI.EXE (the .msi Open verb) installs packages made for Windows 7+ /
                                       * Windows Installer 3+ (Java 17/21: "Windows 7 or later is required"); msicompat's
                                       * launch-condition values follow this profile */
                                      "*\\KERNELEX\\KEXMSI.EXE",
                                      /* build 189: Office 2007's Groove DLLs. Setup registers Groove's icon-overlay shell
                                       * extension (InprocServer32 C:\PROGRA~1\MICROS~1\OFFICE12\GROOV~25.DLL, so the rule
                                       * also matches 8.3 names), and Windows 98's Explorer loads it. GrooveUtil.dll's start-up
                                       * code checks GetVersionExW for VER_PLATFORM_WIN32_NT; on Windows 98 the check fails,
                                       * building the error report checks again, and the recursion overflowed Explorer's stack
                                       * (page fault in GROOVEUTIL.DLL at every Explorer start). Module rule only: Explorer
                                       * itself keeps Windows 98. */
                                      "*\\OFFICE12\\GROOV*.DLL",
                                      /* build 189: Office 2007's Setup Controller. The first start of an Office program runs
                                       * Common Files\Microsoft Shared\OFFICE12\Office Setup Controller\SETUP.EXE (a
                                       * Windows 95-subsystem program) to finish the per-user setup; it checks
                                       * MinOSRequirement VersionNT from GetVersionEx and stopped with "The specified program
                                       * requires a newer version of Windows". Office 2007 needs XP SP2 or later. */
                                      "*\\OFFICE SETUP CONTROLLER\\SETUP.EXE",
                                      /* build 189: Office 2007's programs (built for XP SP2+, Windows 95 subsystem). Each first
                                       * start runs Office's per-user setup (REINSTALL=ProductNonBootFiles) through Windows
                                       * Installer 2.0 INSIDE the program. As a Windows 9x process it failed every time:
                                       * custom action CA_ExportTempHxDs got Windows 98's CryptAcquireContextW stub (0x78), then
                                       * InstallServices / ExecSecureObjects (odserv, ose) found no services (error 1923) -
                                       * 1603 and rollback. Word then could not open Building Blocks.dotx, hung at close
                                       * ("Contacting ... for information"); Excel stayed at its splash screen. With an NT
                                       * profile the setup ran as in Office's own installer ("Configuration completed
                                       * successfully") and Word, Excel, PowerPoint and Access start and close (measured on the
                                       * test VM). */
                                      "*\\OFFICE12\\WINWORD.EXE", "*\\OFFICE12\\EXCEL.EXE", "*\\OFFICE12\\POWERPNT.EXE",
                                      "*\\OFFICE12\\MSACCESS.EXE", "*\\OFFICE12\\MSPUB.EXE", "*\\OFFICE12\\ONENOTE.EXE",
                                      "*\\OFFICE12\\OUTLOOK.EXE", "*\\OFFICE12\\INFOPATH.EXE", "*\\OFFICE12\\GROOVE.EXE",
                                      /* build 189: Office 2007's own Uniscribe. KernelEx 4.5.2 installs the flag *\USP10.DLL = 1
                                       * (KernelEx off) for Windows 98's USP10, which kexbasen itself uses; Office's copy (built
                                       * for XP, imports RegOpenKeyExW & co.) then could not load at all (error 31) and kexbasen's
                                       * delay-load of it raised c06d007e - Publisher crashed at start and at exit. KernelEx takes
                                       * the first matching wildcard in sorted order: *\OFFICE12\USP10.DLL comes before
                                       * *\USP10.DLL, so only Office's copy gets the extensions. */
                                      "*\\OFFICE12\\USP10.DLL",
                                      /* build 208: Office 2010. MSO.DLL's DllMain asks GetVersionExW for VER_PLATFORM_WIN32_NT and
                                       * at least 5.1 (MSO 14.0.4760: 0x390054aa, compared with 0x50001) and returns FALSE
                                       * otherwise; every Office 2010 program then stopped with "The operating system is not
                                       * presently configured to run this application" (error 197). Measured with hardware
                                       * breakpoints in the test VM: the init call returned 0, MSO's DllMain returned 0 through
                                       * that check; with the module rule Word 2010 starts. The program EXEs get XP SP3 as in
                                       * Office 2007 (their first-run setup runs Windows Installer in-process). */
                                      "*\\OFFICE14\\MSO.DLL",
                                      "*\\OFFICE14\\WINWORD.EXE", "*\\OFFICE14\\EXCEL.EXE", "*\\OFFICE14\\POWERPNT.EXE",
                                      "*\\OFFICE14\\MSACCESS.EXE", "*\\OFFICE14\\MSPUB.EXE", "*\\OFFICE14\\ONENOTE.EXE",
                                      "*\\OFFICE14\\OUTLOOK.EXE", "*\\OFFICE14\\INFOPATH.EXE", "*\\OFFICE14\\GROOVE.EXE",
                                      /* build 217: and every other program of Office 2010 (Clip Organizer, its database server, the
                                       * Upload Center, Picture Manager, Help, ...). They load the same MSO.DLL and Office's own
                                       * RICHED20.DLL; told "Windows 98" the latter takes ANSI text for Unicode - the file name field
                                       * of Clip Organizer's "Add clips" window showed two foreign characters and no file could be
                                       * added by name. */
                                      /* and MSOSYNC.EXE: CSI.DLL raises its own exception E00000FF for a version below 5.1. Started by
                                         Word it inherited Word's version; started alone it was a crash box each time */
                                      /* "?:" in front: KernelEx takes the first matching wildcard in name order, and '?' comes after '*'. So
                                       * a rule for one program (*\OFFICE14\WINWORD.EXE), also one changed by the user, still wins. */
                                      "?:\\*\\OFFICE14\\*.EXE",
                                      "*\\WISPTIS.EXE",   /* build 214: the ink engine's server process, from Office 2010's disc (ink_ext.c) */
                                      /* build 208: Office 2010's own Uniscribe (Common Files\Microsoft Shared\OFFICE14\USP10.DLL),
                                       * as OFFICE12's above: under KernelEx 4.5.2's *\USP10.DLL = 1 flag it did not load ("expects
                                       * a newer version of Windows"), Word fell back to Windows 98's USP10 and its delay-load of
                                       * ScriptItemizeOpenType raised c06d007f - Word ended at the first text layout (measured). */
                                      "*\\OFFICE14\\USP10.DLL" };
/* build 144: rules this setup wrote in earlier builds and removes now (only when still the value it wrote):
 *   *\SETUPENGINE.DLL = WINXPSP3 (build 124) pinned every version of the setup engine to XP SP3, also .NET 4.8's, whose
 *   Setup.exe then said "not supported on this OS". The setups that load it have rules of their own (DOTNETFX40*.EXE,
 *   VCREDIST_X86.EXE, NDP48*.EXE) and their Setup.exe follows the program that started it. */
/* build 160: also *\SETUPENGINE.DLL = WINXP, the value the first build-124 version wrote (default_profile's WINXP) -
 *   measured on a user's machine (kexsetup.log "rule *\SETUPENGINE.DLL = WINXP (kept)", the name in KexNG\ExeRules):
 *   SetupEngine.dll then reported Windows XP SP2 to the .NET 4.0 setup (Setup_*.html "Service Pack 2" under an XP SP3
 *   program rule), whose WICNotFound_x86 blocker applies to SP0-SP2 and reads %windir%\system32\windowscodecs.dll -
 *   "You must install the 32-bit Windows Imaging Component" with WIC installed. Removed only when it is in ExeRules
 *   (written by this setup; the KernelEx tab writes exact paths, never this wildcard). */
static const char *const g_retired[][2] = { { "*\\SETUPENGINE.DLL", "WINXPSP3" }, { "*\\SETUPENGINE.DLL", "WINXP" },
    { "*\\OFFICE14\\*.EXE", "WINXPSP3" } };   /* build 217: test builds only; now ?:\*\OFFICE14\*.EXE */
/* build 126: Visual C++ 2015-2022 (14.44: bundle condition "VersionNT >= v6.1") needs Windows 7; it then also
 * needs the Universal CRT (SYSTEM\ucrtbase.dll, else it runs wusa.exe for KB2999226, which Windows 98 cannot). */
/* build 131: Visual C++ v14 14.50+ ("2017-present", 14.52.37029) has the bundle condition "VersionNT >= v6.3"
 * (Burn log: "can only be installed on Windows 10, Windows Server 2016, and newer") - with Windows 10 21H2 both the
 * old 14.44 and the new setups install (measured in the VM: 14.52 /q exit 0, both MSIs result 0). */
/* build 131: Pale Moon 35's setup stops with "requires Microsoft Windows 7 or newer" (NSIS version check, measured);
 * Firefox 115 ESR's needs Windows 7, Firefox 116+ (160.0.1 here) Windows 10 - Windows 10 21H2 satisfies all of them. */
static const char *default_profile(const char *exe)
{
    if (!strncmp(exe, "*\\STEAM", 7) || !strcmp(exe, "*\\GAMEOVERLAYRENDERER.DLL") || !strcmp(exe, "*\\TIER0_S.DLL") || !strcmp(exe, "*\\VSTDLIB_S.DLL") ||
        !strcmp(exe, "*\\CRASHHANDLER.DLL") || !strcmp(exe, "*\\GAMEOVERLAYUI.EXE") || !strcmp(exe, "*\\GLDRIVERQUERY.EXE") ||
        !strcmp(exe, "*\\VULKANDRIVERQUERY.EXE")) return "WIN10_21H2";
    if (!strcmp(exe, "*\\KERNELEX\\KEXMSI.EXE")) return "WIN10_21H2";   /* build 174 */
    /* build 216: the setup program of an installed Edge, which also removes it. It takes the browser for a part of Windows and
     * refuses ("Browser/WebView is sticky, uninstall not allowed", exit 93) from Windows 10 1709 on; for older versions its rule is
     * "Version below RS3 is uninstallable" - and here Edge is a program the user installed. */
    if (!strcmp(exe, "*\\MICROSOFT\\EDGE\\APPLICATION\\*\\INSTALLER\\SETUP.EXE")) return "WIN10_1607";
    if (!strcmp(exe, "*\\VC_REDIST.X86.EXE") || !strncmp(exe, "*\\FIREFOX?", 10) || !strncmp(exe, "*\\K-LITE", 9) || !strncmp(exe, "*\\CHROME", 8) ||
        !strncmp(exe, "*\\GOOGLE\\CHROME\\", 16) || !strncmp(exe, "*\\GOOGLE\\GOOGLEUPDATER\\", 22) ||
        !strncmp(exe, "*\\MICROSOFT\\EDGE", 16) || !strncmp(exe, "*\\MICROSOFTEDGE", 15) || !strncmp(exe, "*\\SUPERMIUM", 11)) return "WIN10_21H2";   /* build 216: Edge */
    if (!strcmp(exe, "*\\PALEMOON-*.EXE") || !strcmp(exe, "*\\BASILISK-*.EXE")) return "WIN7";
    if (!strcmp(exe, "*\\NDP48*.EXE")) return "WIN7";   /* build 144: 6.1.7601 Service Pack 1 */
    if (!strcmp(exe, "*\\DOTNETFX40*.EXE") || !strcmp(exe, "*\\DOTNETFX35*.EXE") || !strcmp(exe, "*\\WIC_X86*.EXE") ||
        !strcmp(exe, "*\\MICROSOFT.NET\\FRAMEWORK\\*") || !strcmp(exe, "*\\MSCOREE.DLL") ||
        !strcmp(exe, "*\\MICROSOFT.NET\\ASSEMBLY\\*")) return "WINXPSP3";   /* build 132, 144 */
    /* build 149: Java Quick Starter's jqs.exe -register refuses anything but XP-Win7 ("does not support your version of
     * Windows") and the JRE setup then rolls back; it gets XP SP3 (its service is only recorded, svc_ext.c) */
    if (!strcmp(exe, "*\\JAVA\\*\\BIN\\JQS.EXE")) return "WINXPSP3";
    if (!strncmp(exe, "*\\JAVA\\", 7) || !strcmp(exe, "*\\MSI*.TMP")) return "WIN98VER";   /* build 149: Java deployment modules (truthful version) */
    if (is_jdk_tool(exe)) return "WIN98VER";   /* build 168: Java 9+ tools (kexver.c shows them Windows 8.1, as java.exe) */
    if (!strcmp(exe, "*\\OFFICE SETUP CONTROLLER\\SETUP.EXE") ||
        (!strncmp(exe, "*\\OFFICE12\\", 11) && strstr(exe, ".EXE"))) return "WINXPSP3";   /* build 189 */
    if (!strcmp(exe, "*\\WISPTIS.EXE")) return "WINXPSP3";
    if (!strncmp(exe, "*\\OFFICE14\\", 11) || !strcmp(exe, "?:\\*\\OFFICE14\\*.EXE")) return "WINXPSP3";   /* build 208: Office 2010 programs and MSO.DLL */
    return "WINXP";
}
/* build 144: .NET Framework 4.8's WPF draws with Direct3D 9 when it can and then compiles shaders with D3DCompiler_47.dll
 * (Windows 7 gets it from update KB4019990, which only Vista+ can unpack). Without a real shader compiler its render thread
 * stopped (COMException 0x88980406 UCEERR_RENDERTHREADFAILURE); with WPF's own documented switch
 * HKCU\Software\Microsoft\Avalon.Graphics DisableHWAcceleration = 1 it renders in software and the window test passes
 * (measured, .NET 4.8 and 3.5). Set only when the user has no value of their own; uninstall removes only the value this
 * setup wrote (noted as KexNG\WpfSoftware). */
static void wpf_software(BOOL add)
{
    HKEY k, ng; DWORD v = 1, t, n = sizeof(v), cur = 0, mine = 0, nm = sizeof(mine);
    if (RegCreateKeyA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", &ng) != ERROR_SUCCESS) return;
    if (RegCreateKeyA(HKEY_CURRENT_USER, "Software\\Microsoft\\Avalon.Graphics", &k) != ERROR_SUCCESS) { RegCloseKey(ng); return; }
    if (add) {
        if (RegQueryValueExA(k, "DisableHWAcceleration", NULL, &t, (BYTE *)&cur, &n) == ERROR_SUCCESS)
            LOG("  WPF DisableHWAcceleration = %lu (the user's own setting, kept)\n", cur);
        else {
            RegSetValueExA(k, "DisableHWAcceleration", 0, REG_DWORD, (BYTE *)&v, sizeof(v));
            RegSetValueExA(ng, "WpfSoftware", 0, REG_DWORD, (BYTE *)&v, sizeof(v));
            LOG("  WPF DisableHWAcceleration = 1 (software rendering; WPF 4.8 has no shader compiler on Windows 98)\n");
        }
    } else if (RegQueryValueExA(ng, "WpfSoftware", NULL, &t, (BYTE *)&mine, &nm) == ERROR_SUCCESS) {
        RegDeleteValueA(k, "DisableHWAcceleration"); RegDeleteValueA(ng, "WpfSoftware");
        LOG("  WPF DisableHWAcceleration removed\n");
    }
    RegCloseKey(k); RegCloseKey(ng);
}

/* build 215: rules earlier builds added without recording them. Up to build 213 ExeRules held 2 KB; once full, a further rule was
 * set but not recorded, so an uninstall left it. The names lost that way always come in the same blocks, each with one value.
 * A block is taken over (recorded) only when every name of it is there with exactly our value and none is recorded; the names in
 * the second list go with their block. KernelEx's own rules (OFFICE12\\MSO.DLL, WORDCONV.EXE = NT2K) are not among them. */
static const char *const g_lost[3][11] = {
    { "*\\OFFICE12\\GROOVE.EXE", "*\\OFFICE12\\INFOPATH.EXE", "*\\OFFICE12\\ONENOTE.EXE", "*\\OFFICE12\\OUTLOOK.EXE", "*\\OFFICE12\\USP10.DLL", NULL },
    { "*\\OFFICE14\\WINWORD.EXE", "*\\OFFICE14\\EXCEL.EXE", "*\\OFFICE14\\POWERPNT.EXE", "*\\OFFICE14\\MSACCESS.EXE", "*\\OFFICE14\\MSPUB.EXE",
      "*\\OFFICE14\\ONENOTE.EXE", "*\\OFFICE14\\OUTLOOK.EXE", "*\\OFFICE14\\INFOPATH.EXE", "*\\OFFICE14\\GROOVE.EXE", "*\\OFFICE14\\USP10.DLL", NULL },
    { "*\\GOOGLE\\CHROME\\APPLICATION\\CHROME_PROXY.EXE", "*\\GOOGLE\\CHROME\\APPLICATION\\*\\INSTALLER\\SETUP.EXE",
      "*\\GOOGLE\\GOOGLEUPDATER\\*\\UPDATER.EXE", NULL } };
static const char *const g_lost_with[3][3] = { { "*\\OFFICE12\\MSPUB.EXE", "*\\OFFICE12\\MSACCESS.EXE", NULL }, { "*\\OFFICE14\\MSO.DLL", NULL },
    { "*\\GOOGLE\\CHROME\\APPLICATION\\CHROME.EXE", NULL } };
static BOOL rec_has(const char *rec, const char *name)          /* whole ';'-separated entries: names contain each other */
{
    int n = lstrlenA(name);
    while (*rec) { const char *e = strchr(rec, ';'); int l = e ? (int)(e - rec) : lstrlenA(rec); if (l == n && !strncmp(rec, name, n)) return TRUE; if (!e) break; rec = e + 1; }
    return FALSE;
}
static BOOL rule_is_ours(HKEY k, const char *name)
{
    char cur[64] = ""; DWORD t, n = sizeof(cur);
    return RegQueryValueExA(k, name, NULL, &t, (BYTE *)cur, &n) == ERROR_SUCCESS && !strcmp(cur, default_profile(name));
}
static void adopt_rules(HKEY k, char *rec, int cap)
{
    int b, i, ok;
    for (b = 0; b < 3; b++) {
        for (i = 0, ok = 1; g_lost[b][i] && ok; i++) ok = rule_is_ours(k, g_lost[b][i]) && !rec_has(rec, g_lost[b][i]);
        if (!ok) continue;
        for (i = 0; i < 14; i++) {
            const char *n = i < 11 ? g_lost[b][i] : g_lost_with[b][i - 11];
            if (!n) { if (i < 11) { i = 10; continue; } break; }
            if (i >= 11 && (!rule_is_ours(k, n) || rec_has(rec, n))) continue;
            if (lstrlenA(rec) + lstrlenA(n) + 2 >= cap) return;
            lstrcatA(rec, n); lstrcatA(rec, ";");
            LOG("  default rule %s: written by an earlier build, recorded now\n", n);
        }
    }
}

/* Task Monitor (TASKMON.EXE + FIOLOG.VXD, Windows 98: which files does a program read while it starts, for Disk Defragmenter) can stop
 * Windows for good with a modern browser: FIOLOG writes its log as an ordinary file access from inside a page-in; when VMM's memory lock is
 * held then and another thread waits for the volume, nobody can go on (memory image of a frozen Windows, 2026-12-29). Task Monitor has its
 * own list of programs to leave alone: TaskMon\ExcludeApps, names of at most 8 characters without extension, separated by "\", read when it
 * starts. Our names are added to what is there; the uninstaller takes out what we added (KexNG\TaskMonApps). */
static BOOL has_app(const char *list, const char *name)
{
    int n = lstrlenA(name);
    while (*list) { const char *e = strchr(list, '\\'); int k = e ? (int)(e - list) : lstrlenA(list); if (k == n && !_strnicmp(list, name, k)) return TRUE; list += k; if (*list) list++; }
    return FALSE;
}
static void taskmon_apps(BOOL add)
{
    static const char *const app[] = { "FIREFOX", "CHROME", "MSEDGE", "MYPAL", "BASILISK", "PALEMOON", "SERPENT", "K-MELEON", "STEAM" };
    static const char tm[] = "Software\\Microsoft\\Windows\\CurrentVersion\\TaskMon"; char v[2048] = "", ours[256] = "", out[2048] = ""; DWORD t, n; HKEY k, ng; int i;
    if (GetVersion() < 0x80000000UL || RegCreateKeyA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", &ng) != ERROR_SUCCESS) return;
    if (RegCreateKeyA(HKEY_LOCAL_MACHINE, tm, &k) != ERROR_SUCCESS) { RegCloseKey(ng); return; }
    n = sizeof(v) - 1; if (RegQueryValueExA(k, "ExcludeApps", NULL, &t, (BYTE *)v, &n) != ERROR_SUCCESS) v[0] = 0, n = 0;
    else if (t != REG_SZ || n > sizeof(v) - 300) { LOG("  Task Monitor: its list of programs has an unknown form, left alone\n"); RegCloseKey(k); RegCloseKey(ng); return; }
    v[n] = 0; n = sizeof(ours) - 1; if (RegQueryValueExA(ng, "TaskMonApps", NULL, &t, (BYTE *)ours, &n) != ERROR_SUCCESS || t != REG_SZ) ours[0] = 0; else ours[n] = 0;
    if (add) {
        for (i = 0; i < (int)(sizeof(app) / sizeof(app[0])); i++) if (!has_app(v, app[i])) {
            if (v[0]) lstrcatA(v, "\\"); lstrcatA(v, app[i]);
            if (!has_app(ours, app[i])) { if (ours[0]) lstrcatA(ours, "\\"); lstrcatA(ours, app[i]); } }
        RegSetValueExA(k, "ExcludeApps", 0, REG_SZ, (BYTE *)v, lstrlenA(v) + 1); RegSetValueExA(ng, "TaskMonApps", 0, REG_SZ, (BYTE *)ours, lstrlenA(ours) + 1);
        LOG("  Task Monitor leaves alone: %s\n", v);
    } else if (ours[0]) {
        char *p = v, *e, w[256];
        for (; *p; p = e) { for (e = p; *e && *e != '\\'; e++) ; if (e > p && e - p < 250) { memcpy(w, p, e - p); w[e - p] = 0; if (!has_app(ours, w)) { if (out[0]) lstrcatA(out, "\\"); lstrcatA(out, w); } } if (*e) e++; }
        if (out[0]) RegSetValueExA(k, "ExcludeApps", 0, REG_SZ, (BYTE *)out, lstrlenA(out) + 1); else RegDeleteValueA(k, "ExcludeApps");
        RegDeleteValueA(ng, "TaskMonApps"); LOG("  Task Monitor: our programs taken from its list\n");
    }
    RegCloseKey(k); RegCloseKey(ng);
}
/* KernelEx gives a program without a rule its parent's settings. A game that Steam starts must run as if it was started from
 * the desktop (a game for Windows 98 on Windows 98's own functions), so Steam's rule is not passed on: KernelEx's own flag
 * "don't inherit configuration and flags to child processes". A value the user has set is kept; uninstall removes only 16. */
#define KX_NO_INHERIT 16
static const char *const g_noinherit[] = { "*\\STEAM.EXE", "*\\STEAMSERVICE.EXE", "*\\STEAMCMD.EXE" };
static void noinherit_flags(BOOL add)
{
    HKEY k; int i;
    if (RegOpenKeyA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\AppSettings\\Flags", &k) != ERROR_SUCCESS) return;
    for (i = 0; i < (int)(sizeof(g_noinherit) / sizeof(g_noinherit[0])); i++) {
        DWORD v = 0, t, n = sizeof(v); LONG r = RegQueryValueExA(k, g_noinherit[i], NULL, &t, (BYTE *)&v, &n);
        if (add && r != ERROR_SUCCESS) {
            v = KX_NO_INHERIT; RegSetValueExA(k, g_noinherit[i], 0, REG_DWORD, (BYTE *)&v, sizeof(v));
            LOG("  rule %s is not passed on to the programs it starts\n", g_noinherit[i]);
        } else if (!add && r == ERROR_SUCCESS && t == REG_DWORD && v == KX_NO_INHERIT) RegDeleteValueA(k, g_noinherit[i]);
    }
    RegCloseKey(k);
}
static void xul_rule(BOOL add)
{
    HKEY k, ng; char v[64] = "", old[64] = "", added[8192] = ""; DWORD t, n = sizeof(v), no = sizeof(old), na = sizeof(added);
    static const char name[] = "*\\XUL.DLL"; int i;
    if (RegOpenKeyA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\AppSettings\\Configs", &k) != ERROR_SUCCESS) {
        LOG("  app rule %s: KernelEx AppSettings key missing - left alone\n", name); return;
    }
    RegQueryValueExA(k, name, NULL, &t, (BYTE *)v, &n);
    if (RegCreateKeyA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", &ng) != ERROR_SUCCESS) { RegCloseKey(k); return; }
    noinherit_flags(add);
    if (add) {
        if (RegQueryValueExA(ng, "XulRule", NULL, &t, (BYTE *)old, &no) != ERROR_SUCCESS)   /* first install: remember KernelEx's own */
            RegSetValueExA(ng, "XulRule", 0, REG_SZ, (BYTE *)(v[0] ? v : "-"), lstrlenA(v[0] ? v : "-") + 1);
        if (v[0]) { RegDeleteValueA(k, name); LOG("  app rule %s (%s) removed: xul.dll now follows its program's KernelEx setting\n", name, v); }
        else LOG("  app rule %s: none (xul.dll follows its program's KernelEx setting)\n", name);
        if (RegQueryValueExA(ng, "ExeRules", NULL, &t, (BYTE *)added, &na) != ERROR_SUCCESS) added[0] = 0;
        adopt_rules(k, added, sizeof(added));
        for (i = 0; i < (int)(sizeof(g_gecko_exes) / sizeof(g_gecko_exes[0])); i++) {
            char cur[64] = ""; DWORD nc = sizeof(cur);
            const char *want = default_profile(g_gecko_exes[i]);
            if (RegQueryValueExA(k, g_gecko_exes[i], NULL, &t, (BYTE *)cur, &nc) == ERROR_SUCCESS) {
                /* build 126: a default this setup wrote earlier (in ExeRules, still WINXP) follows a changed default */
                if (strcmp(want, cur) && (!strcmp(cur, "WINXP") || !strcmp(cur, "WIN7") ||
                    (!strncmp(g_gecko_exes[i], "*\\JAVA\\", 7) && (!strcmp(cur, "WINXPSP3") || !strcmp(cur, "WIN98VER")))) && strstr(added, g_gecko_exes[i])) {
                    RegSetValueExA(k, g_gecko_exes[i], 0, REG_SZ, (BYTE *)want, lstrlenA(want) + 1);
                    LOG("  default rule %s = %s (was this setup's %s)\n", g_gecko_exes[i], want, cur);
                } else LOG("  default rule %s = %s (kept)\n", g_gecko_exes[i], cur);
                continue;
            }
            RegSetValueExA(k, g_gecko_exes[i], 0, REG_SZ, (BYTE *)want, lstrlenA(want) + 1);
            if (lstrlenA(added) + lstrlenA(g_gecko_exes[i]) + 2 < (int)sizeof(added)) { lstrcatA(added, g_gecko_exes[i]); lstrcatA(added, ";"); }
            LOG("  default rule %s = %s (the KernelEx tab overrides it)\n", g_gecko_exes[i], want);
        }
        for (i = 0; i < (int)(sizeof(g_retired) / sizeof(g_retired[0])); i++) {   /* build 144 */
            char cur[64] = "", *at; DWORD nc = sizeof(cur);
            if (RegQueryValueExA(k, g_retired[i][0], NULL, &t, (BYTE *)cur, &nc) != ERROR_SUCCESS) continue;
            if (!strcmp(cur, g_retired[i][1]) && (at = strstr(added, g_retired[i][0]))) {
                RegDeleteValueA(k, g_retired[i][0]);
                memmove(at, at + lstrlenA(g_retired[i][0]) + 1, strlen(at + lstrlenA(g_retired[i][0]) + 1) + 1);
                LOG("  default rule %s (%s) removed: no longer needed\n", g_retired[i][0], cur);
            } else if (i + 1 == (int)(sizeof(g_retired) / sizeof(g_retired[0])) || lstrcmpA(g_retired[i + 1][0], g_retired[i][0]))
                LOG("  rule %s = %s (kept)\n", g_retired[i][0], cur);   /* build 160: after the last entry for this name */
        }
        RegSetValueExA(ng, "ExeRules", 0, REG_SZ, (BYTE *)added, lstrlenA(added) + 1);
        {   /* build 131: KernelEx 4.5's own settings.reg has "*\FIREFOX SETUP *.EXE" = WINXP (for Firefox 3-4 setups).
             * It sorts before our "*\FIREFOX?SETUP*.EXE" (KernelEx takes the first wildcard in name order), so
             * Firefox 115 ESR / 160 setups ran as XP and stopped. KernelEx's value (WINXP, nothing else) is
             * retargeted; the old one is kept in KexNG\KxRetarget for the uninstall. */
            static const char *const kx_def[][3] = { { "*\\FIREFOX SETUP *.EXE", "WINXP", "WIN10_21H2" },
                /* KernelEx's Default mode for every firefox.exe: Firefox 115 ESR then fails with error 31
                 * (NtOpenFile...); Windows 7 is Firefox 115's own minimum. An exact path set on the KernelEx tab
                 * (your Firefox 52) still wins over this wildcard. */
                { "*\\FIREFOX.EXE", "DCFG1", "WIN7" },
                /* build 149: KernelEx's Default mode for every java.exe / javaw.exe sorts before the *\JAVA\*\BIN rules.
                 * Java 8u2xx+ then stopped at once (its Universal CRT forwarders name VerifyVersionInfoW, hidden in
                 * Default mode). WIN98VER is Default mode + the version API, Windows 98 still reported; a JVM built
                 * for Windows 9x stays a Windows 9x program (gate_ext.c). */
                { "*\\JAVA.EXE", "DCFG1", "WIN98VER" }, { "*\\JAVAW.EXE", "DCFG1", "WIN98VER" },
                /* build 168: KernelEx's Default mode for every jvm.dll. Java 9+ JVMs live outside a \JAVA\ folder
                 * (Eclipse Adoptium, BellSoft, ...), so only this rule matched: Temurin 17's jvm.dll saw Windows 98 and
                 * stopped ("fatal error: Unknown platform", os_windows.cpp:4017). WIN98VER reports Windows 98 to Java 7/8
                 * and Windows 8.1 to a Java 9+ launcher's process (kexver.c java9_process). */
                { "*\\JVM.DLL", "DCFG1", "WIN98VER" } };
            char ret[1024] = ""; DWORD nr = sizeof(ret);
            RegQueryValueExA(ng, "KxRetarget", NULL, &t, (BYTE *)ret, &nr);
            for (i = 0; i < (int)(sizeof(kx_def) / sizeof(kx_def[0])); i++) {
                char cur[64] = ""; DWORD nc = sizeof(cur);
                if (RegQueryValueExA(k, kx_def[i][0], NULL, &t, (BYTE *)cur, &nc) != ERROR_SUCCESS) continue;
                if (!strcmp(cur, kx_def[i][1])) {
                    RegSetValueExA(k, kx_def[i][0], 0, REG_SZ, (const BYTE *)kx_def[i][2], lstrlenA(kx_def[i][2]) + 1);
                    if (!strstr(ret, kx_def[i][0]) && lstrlenA(ret) + lstrlenA(kx_def[i][0]) + lstrlenA(cur) + 3 < (int)sizeof(ret)) {
                        lstrcatA(ret, kx_def[i][0]); lstrcatA(ret, "="); lstrcatA(ret, cur); lstrcatA(ret, ";");
                    }
                    LOG("  KernelEx rule %s = %s (was KernelEx's %s)\n", kx_def[i][0], kx_def[i][2], cur);
                } else LOG("  KernelEx rule %s = %s (kept)\n", kx_def[i][0], cur);
            }
            if (ret[0]) RegSetValueExA(ng, "KxRetarget", 0, REG_SZ, (BYTE *)ret, lstrlenA(ret) + 1);
        }
    } else {
        if (RegQueryValueExA(ng, "XulRule", NULL, &t, (BYTE *)old, &no) == ERROR_SUCCESS) {
            if (!strcmp(old, "-")) RegDeleteValueA(k, name); else RegSetValueExA(k, name, 0, REG_SZ, (BYTE *)old, lstrlenA(old) + 1);
            RegDeleteValueA(ng, "XulRule");
            LOG("  app rule %s restored to %s\n", name, old);
        }
        if (RegQueryValueExA(ng, "ExeRules", NULL, &t, (BYTE *)added, &na) != ERROR_SUCCESS) added[0] = 0;
        adopt_rules(k, added, sizeof(added));
        if (added[0]) {
            char *p = added, *e;
            while (*p && (e = strchr(p, ';'))) { *e = 0; RegDeleteValueA(k, p); LOG("  default rule %s removed\n", p); p = e + 1; }
            RegDeleteValueA(ng, "ExeRules");
        }
        {   char ret[1024] = ""; DWORD nr = sizeof(ret);
            if (RegQueryValueExA(ng, "KxRetarget", NULL, &t, (BYTE *)ret, &nr) == ERROR_SUCCESS) {
                char *p = ret, *e, *eq;
                while (*p && (e = strchr(p, ';'))) {
                    *e = 0;
                    if ((eq = strrchr(p, '='))) { *eq = 0; RegSetValueExA(k, p, 0, REG_SZ, (BYTE *)(eq + 1), lstrlenA(eq + 1) + 1);
                                                  LOG("  KernelEx rule %s restored to %s\n", p, eq + 1); }
                    p = e + 1;
                }
                RegDeleteValueA(ng, "KxRetarget");
            }
        }
    }
    RegCloseKey(ng); RegCloseKey(k);
}

static void known_dll(BOOL add)
{
    HKEY k;
    if (RegCreateKeyA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KnownDLLs", &k) != ERROR_SUCCESS)
        { ERR("cannot open HKLM\\Software\\KernelEx\\KnownDLLs\n"); return; }
    if (add) {
        if (RegSetValueExA(k, "KEXNT", 0, REG_SZ, (const BYTE *)"KEXNT.DLL", 10) == ERROR_SUCCESS)
            LOG("  registry: KnownDLLs KEXNT = KEXNT.DLL\n");
        else ERR("cannot write KnownDLLs\\KEXNT\n");
    } else if (RegDeleteValueA(k, "KEXNT") == ERROR_SUCCESS) LOG("  registry: KnownDLLs KEXNT removed\n");
    RegCloseKey(k);
}

/* build 132: Windows 98's loader must already accept movable DLLs without relocations, and resolve a program's own
 * forwarder DLLs with the program's configuration (kexnt, veh_ext.c kex_KexLoaderFix), when the first modern program
 * after boot maps the DLLs it ships - before kexnt's own start-up runs. RunServices starts it once per boot. */
static void loader_boot(BOOL add)
{
    HKEY k; char cmd[MAX_PATH + 64];
    if (RegCreateKeyA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\RunServices", &k) != ERROR_SUCCESS)
        { ERR("cannot open RunServices\n"); return; }
    if (add) {
        wsprintfA(cmd, "rundll32.exe %s\\KEXNT.DLL,KexNGBoot", g_kexdir);
        if (RegSetValueExA(k, "KexNGLoader", 0, REG_SZ, (const BYTE *)cmd, lstrlenA(cmd) + 1) == ERROR_SUCCESS)
            LOG("  registry: RunServices KexNGLoader = %s\n", cmd);
        else ERR("cannot write RunServices\\KexNGLoader\n");
    } else if (RegDeleteValueA(k, "KexNGLoader") == ERROR_SUCCESS) LOG("  registry: RunServices KexNGLoader removed\n");
    RegCloseKey(k);
}

/* Settings of programs on a CD belong to that disc (cdrule.h). A setting made before that existed names only the drive letter, and
 * nobody knows its disc: it is kept as "<path>|old" and not applied any more; the user is told, and /u puts it back. */
#include "../cdrule.h"
static void disc_rules(BOOL add)
{
    static char path[64][MAX_PATH]; char conf[64], nm[MAX_PATH + 8], v[80]; DWORD fl, i, j, t, nl; HKEY k, d; int n = 0, q; LONG r;
    static const char *const keys[] = { CDR_CONFS, CDR_FLAGS };
    if (add) {
        for (q = 0; q < 2; q++) {
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, keys[q], 0, KEY_QUERY_VALUE, &k) != ERROR_SUCCESS) continue;
            for (i = 0; n < 64; i++) {
                nl = MAX_PATH; r = RegEnumValueA(k, i, path[n], &nl, NULL, &t, NULL, NULL);
                if (r == ERROR_NO_MORE_ITEMS || (r != ERROR_SUCCESS && r != ERROR_MORE_DATA)) break;
                if (r != ERROR_SUCCESS || nl > 240 || !cdr_is_cd(path[n]) || strpbrk(path[n], "*?%")) continue;
                for (j = 0; j < (DWORD)n && stricmp(path[j], path[n]); j++) ;
                if (j == (DWORD)n) n++;
            }
            RegCloseKey(k);
        }
        if (!n || RegCreateKeyA(HKEY_LOCAL_MACHINE, CDR_KEY, &d) != ERROR_SUCCESS) return;
        for (q = 0; q < n; q++) {
            BOOL known = FALSE; char e[CDR_NAME]; int l = lstrlenA(path[q]);
            for (i = 0; !known; i++) {
                nl = sizeof(e); r = RegEnumValueA(d, i, e, &nl, NULL, NULL, NULL, NULL);
                if (r != ERROR_SUCCESS && r != ERROR_MORE_DATA) break;
                known = !strnicmp(e, path[q], l) && e[l] == '|' && strcmp(e + l, "|old");
            }
            if (known || !cdr_exact(path[q], conf, &fl)) continue;                    /* made with the disc remembered: KEXDISC.EXE's */
            wsprintfA(nm, "%s|old", path[q]); wsprintfA(v, "%02lX %s", fl & 0x7F, conf);
            if (RegSetValueExA(d, nm, 0, REG_SZ, (const BYTE *)v, lstrlenA(v) + 1) != ERROR_SUCCESS) continue;
            for (i = 0; i < 2; i++) if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, keys[i], 0, KEY_SET_VALUE, &k) == ERROR_SUCCESS) { RegDeleteValueA(k, path[q]); RegCloseKey(k); }
            LOG("  KernelEx setting for %s (%s): it was made for a CD that is not known any more, so it no longer applies to every CD.\n"
                "           If a program on that CD needs it, choose it again on the KernelEx tab; it then belongs to that CD.\n", path[q], conf[0] ? conf : "extensions off or flags");
        }
        RegCloseKey(d);
        return;
    }
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, CDR_KEY, 0, KEY_QUERY_VALUE, &d) == ERROR_SUCCESS) {
        for (i = 0; ; i++) {
            DWORD vl = sizeof(v) - 1; const char *c; char *p;
            nl = sizeof(nm); if (RegEnumValueA(d, i, nm, &nl, NULL, &t, (BYTE *)v, &vl) != ERROR_SUCCESS) break;
            v[vl] = 0; if (!(p = strchr(nm, '|')) || strcmp(p, "|old")) continue;
            *p = 0; if (cdr_exact(nm, conf, &fl)) continue;                          /* a newer setting is there */
            c = v; fl = cdr_hex(&c);
            if (*c && RegOpenKeyExA(HKEY_LOCAL_MACHINE, CDR_CONFS, 0, KEY_SET_VALUE, &k) == ERROR_SUCCESS) { RegSetValueExA(k, nm, 0, REG_SZ, (const BYTE *)c, lstrlenA(c) + 1); RegCloseKey(k); }
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, CDR_FLAGS, 0, KEY_SET_VALUE, &k) == ERROR_SUCCESS) { RegSetValueExA(k, nm, 0, REG_DWORD, (const BYTE *)&fl, sizeof(fl)); RegCloseKey(k); }
            LOG("  KernelEx setting for %s put back\n", nm);
        }
        RegCloseKey(d); RegDeleteKeyA(HKEY_LOCAL_MACHINE, CDR_KEY); LOG("  registry: settings of single CDs removed\n");
    }
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, CDR_RUN, 0, KEY_SET_VALUE, &k) == ERROR_SUCCESS) { RegDeleteValueA(k, CDR_RUNV); RegCloseKey(k); }
}

/* build 132: the service-pack level as Windows NT records it, HKLM\System\CurrentControlSet\Control\Windows
 * "CSDVersion" (DWORD, 0x300 on Windows XP SP3). Setups read it instead of asking GetVersionEx (measured: the .NET
 * Framework 3.5 SP1 setup, dd_depcheck log: "RegDwordCheck ... Control\Windows; Value: CSDVersion. Version on user's
 * machine: 0. Version to be installed: 512" -> blocking component "Windows XP Service Pack 2 Update Information").
 * Windows 98 has no such value and none of its programs reads it. Written only when missing (the level of the
 * Windows XP SP3 profile); removed again by KEXSETUP /u when it still holds that value. */
static void nt_csd(BOOL add)
{
    HKEY k; DWORD v = 0, t, n = sizeof(v);
    if (RegCreateKeyA(HKEY_LOCAL_MACHINE, "System\\CurrentControlSet\\Control\\Windows", &k) != ERROR_SUCCESS) { ERR("cannot open Control\\Windows\n"); return; }
    if (RegQueryValueExA(k, "CSDVersion", NULL, &t, (BYTE *)&v, &n) != ERROR_SUCCESS) t = 0;
    if (add && t != REG_DWORD) {
        v = 0x300;
        if (RegSetValueExA(k, "CSDVersion", 0, REG_DWORD, (const BYTE *)&v, sizeof(v)) == ERROR_SUCCESS) LOG("  registry: Control\\Windows CSDVersion = 0x300 (service pack 3, as Windows XP SP3)\n");
        else ERR("cannot write Control\\Windows\\CSDVersion\n");
    } else if (!add && t == REG_DWORD && v == 0x300 && RegDeleteValueA(k, "CSDVersion") == ERROR_SUCCESS) LOG("  registry: Control\\Windows CSDVersion removed\n");
    RegCloseKey(k);
}

/* build 152: HKLM\Software\Microsoft\Windows NT\CurrentVersion "CurrentType" (REG_SZ), "Uniprocessor Free" on a
 * single-CPU retail Windows XP. The XP hotfix engine (update.exe 6.3, the WIC and XPS packages of the .NET 3.5 setup)
 * refuses to run unless it contains "FREE": "CheckSystem: GetCheckedFree failed: STATUS_CHECKED_FREE_MISMATCH",
 * exit 1603 (measured 2026-12-06). Windows 98 has that key (Drivers32, Fonts ...) but not this value, and none of its
 * programs reads it. Written only when missing; removed by /u when it still holds this text. */
static void nt_curtype(BOOL add)
{
    static const char val[] = "Uniprocessor Free";
    HKEY k; char v[64]; DWORD t = 0, n = sizeof(v);
    if (RegCreateKeyA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows NT\\CurrentVersion", &k) != ERROR_SUCCESS) { ERR("cannot open Windows NT\\CurrentVersion\n"); return; }
    if (RegQueryValueExA(k, "CurrentType", NULL, &t, (BYTE *)v, &n) != ERROR_SUCCESS) t = 0;
    if (add && !t) {
        if (RegSetValueExA(k, "CurrentType", 0, REG_SZ, (const BYTE *)val, sizeof(val)) == ERROR_SUCCESS) LOG("  registry: Windows NT\\CurrentVersion CurrentType = %s\n", val);
        else ERR("cannot write Windows NT\\CurrentVersion\\CurrentType\n");
    } else if (!add && t == REG_SZ && n == sizeof(val) && !lstrcmpA(v, val) && RegDeleteValueA(k, "CurrentType") == ERROR_SUCCESS)
        LOG("  registry: Windows NT\\CurrentVersion CurrentType removed\n");
    RegCloseKey(k);
}

/* build 153: SYSTEM\MSCOREE.DLL counted as a shared system file. On Windows 7 and later the .NET 4 shim mscoree.dll belongs
 * to Windows and no .NET package installs or removes it; on Windows 98 it comes from the .NET 4.0 package (its XP code
 * path). Upgrading 4.0 to 4.8 (whose setup runs with a Windows 7 profile) removes the 4.0 packages and with them
 * SYSTEM\mscoree.dll, and 4.8 brings none: no .NET program started any more (error 1157; measured 2026-12-06, 4.8 MSI log:
 * "mscoree.dll is being held in use", file gone after the restart). Windows Installer counts a file in
 * HKLM\...\CurrentVersion\SharedDLLs when it already has an entry there, so with a count of 1 for the system a .NET
 * removal lowers the count instead of deleting the file - the shim stays, as on NT. Written only when there is no entry;
 * /u removes it only if it is still exactly that 1 (noted as KexNG "SharedMscoree"). */
static void shared_mscoree(BOOL add)
{
    HKEY k, ng; char path[MAX_PATH]; DWORD v = 0, t = 0, n = sizeof(v), mine = 0, mt, mn = sizeof(mine);
    join(path, g_sysdir, "MSCOREE.DLL");
    if (RegCreateKeyA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\SharedDLLs", &k) != ERROR_SUCCESS) { ERR("cannot open SharedDLLs\n"); return; }
    if (RegCreateKeyA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", &ng) != ERROR_SUCCESS) { RegCloseKey(k); return; }
    if (RegQueryValueExA(k, path, NULL, &t, (BYTE *)&v, &n) != ERROR_SUCCESS) t = 0;
    if (RegQueryValueExA(ng, "SharedMscoree", NULL, &mt, (BYTE *)&mine, &mn) != ERROR_SUCCESS) mine = 0;
    if (add && !t) {
        v = 1;
        if (RegSetValueExA(k, path, 0, REG_DWORD, (const BYTE *)&v, sizeof(v)) == ERROR_SUCCESS) {
            mine = 1; RegSetValueExA(ng, "SharedMscoree", 0, REG_DWORD, (const BYTE *)&mine, sizeof(mine));
            LOG("  registry: SharedDLLs %s = 1 (a system file, as on NT)\n", path);
        } else ERR("cannot write SharedDLLs\n");
    } else if (!add && mine) {
        if (t == REG_DWORD && v == 1 && RegDeleteValueA(k, path) == ERROR_SUCCESS) LOG("  registry: SharedDLLs %s removed\n", path);
        RegDeleteValueA(ng, "SharedMscoree");
    }
    RegCloseKey(ng); RegCloseKey(k);
}

/* build 155: a note in the log when Microsoft's MSXML 3 (class DOMDocument30) is not registered. The .NET Framework 4.0
 * setup needs it and, without it, ends after its splash screen with no message (Setup_*.html: "CoCreateInstance(
 * __uuidof(DOMDocument30)) failed ... Class not registered"). Windows 98 SE has no MSXML 3; IE6 SP1 or Microsoft's
 * MSXML 3.0 SP7 install it. MSXML 6 (from the .NET 3.5 SP1 setup) cannot replace it: the setup's queries rely on
 * MSXML 3's XSLPattern language (ARCHITECTURE.md, build 155). Only a note - nothing is installed or changed. */
static void msxml3_note(void)
{
    HKEY k; char path[MAX_PATH]; LONG n = sizeof(path);
    if (RegOpenKeyA(HKEY_CLASSES_ROOT, "CLSID\\{F5078F32-C551-11D3-89B9-0000F81FE221}\\InProcServer32", &k) == ERROR_SUCCESS) {
        BOOL ok = RegQueryValueA(k, NULL, path, &n) == ERROR_SUCCESS && path[0] && GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
        RegCloseKey(k);
        if (ok) return;
    }
    LOG("  note: Microsoft's MSXML 3 is not installed. The .NET Framework 4.0 setup needs it (without it the setup\n"
        "        ends after its splash screen). Install Internet Explorer 6 SP1 or MSXML 3.0 SP7 before .NET 4.0.\n");
}

/* build 217: Office 2010 is already installed: the COM proxies of the preview handler interfaces. Office's package registers them for
 * systems before Windows Vista only ("VersionNT < 600"), and Windows Installer on Windows 98 has no VersionNT, so Office's own
 * OPHPROXY.DLL is there but no interface points to it, and Protected View cannot open a file. (New installations: msicompat_ext.c
 * lets that component in.) The same values as in Office's package, only where OPHPROXY.DLL is registered and an interface has
 * no entry; they belong to Office and stay after /u. */
static void office_preview(void)
{
    static const char ph[] = "{8895B1C6-B41F-4C1C-A562-0D564250836F}";
    static const char *const ifs[] = { ph, "{B7D14566-0509-4CCE-A71F-0A554233BD9B}", "{B824B49D-22AC-4161-AC8A-9916E8FA3F7F}",
                                       "{196BF9A5-B346-4EF0-AA1E-5DCDB76768B1}", "{FEC87AAF-35F9-447A-ADB7-20234491401A}" };
    HKEY k; char key[160], path[MAX_PATH]; LONG n = sizeof(path); int i, done = 0, l;
    wsprintfA(key, "CLSID\\%s\\InProcServer32", ph);
    if (RegQueryValueA(HKEY_CLASSES_ROOT, key, path, &n) != ERROR_SUCCESS || (l = lstrlenA(path)) < 12 ||
        lstrcmpiA(path + l - 12, "OPHPROXY.DLL") || GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES) return;
    for (i = 0; i < 5; i++) {
        wsprintfA(key, "Interface\\%s\\ProxyStubClsid32", ifs[i]);
        if (RegOpenKeyA(HKEY_CLASSES_ROOT, key, &k) == ERROR_SUCCESS) { RegCloseKey(k); continue; }
        if (RegSetValueA(HKEY_CLASSES_ROOT, key, REG_SZ, ph, sizeof(ph) - 1) != ERROR_SUCCESS) { ERR("cannot write HKCR\\%s\n", key); continue; }
        done++;
        if (i == 0) {
            wsprintfA(key, "Interface\\%s", ph); RegSetValueA(HKEY_CLASSES_ROOT, key, REG_SZ, "IPreviewHandler", 15);
            lstrcatA(key, "\\NumMethods"); RegSetValueA(HKEY_CLASSES_ROOT, key, REG_SZ, "10", 2);
        }
    }
    if (done) LOG("  registry: Office 2010's preview handler interfaces registered (%d), for Protected View\n", done);
}

/* build 152: SYSTEM\PIDGEN.DLL and SYSTEM\HAL.DLL, data-only DLLs of ours that the Windows XP hotfix engine reads
 * (the edition from PIDGEN's "BINK" resource, the HAL type from HAL's version InternalName; ntdata/dataonly.c).
 * Each is installed only where SYSTEM has no file of that name; removed by /u only if it is still exactly ours. */
/* build 191: also SYSTEM\MSFTEDIT.DLL (msftedit/msftedit.c), Rich Edit 4.1's name on top of an installed Rich Edit - same
 * rule: only where SYSTEM has none, removed by /u only if still exactly ours. */
static void nt_data_dll(BOOL add, const char *name)
{
    char src[MAX_PATH], dst[MAX_PATH];
    srcfile(src, name); join(dst, g_sysdir, name);
    if (add) {
        if (GetFileAttributesA(src) == INVALID_FILE_ATTRIBUTES) return;
        if (GetFileAttributesA(dst) != INVALID_FILE_ATTRIBUTES && !same_content(src, dst)) { LOG("  kept     %s (not ours)\n", dst); return; }
        install_file(src, dst);
    } else if (GetFileAttributesA(src) != INVALID_FILE_ATTRIBUTES && same_content(src, dst)) {
        make_writable(dst);
        if (DeleteFileA(dst)) LOG("  removed  %s\n", dst);
    }
}

/* build 208: SYSTEM\WBEM\MOFCOMP.EXE, KernelEx-NG's stand-in for the WMI MOF compiler (mofcomp/mofcomp.c), only where
 * Windows has no MOFCOMP.EXE there (no WMI installed). Office 2010's setup runs it as a commit action for its licensing
 * WMI provider; without it the action fails and the setup rolls back part of the registry. Removed by /u only if it is
 * still exactly ours (and the WBEM folder only if that leaves it empty). */
static void wbem_mofcomp(BOOL add)
{
    char src[MAX_PATH], dir[MAX_PATH], dst[MAX_PATH];
    srcfile(src, "MOFCOMP.EXE"); join(dir, g_sysdir, "WBEM"); join(dst, dir, "MOFCOMP.EXE");
    if (add) {
        if (GetFileAttributesA(src) == INVALID_FILE_ATTRIBUTES) return;
        if (GetFileAttributesA(dst) != INVALID_FILE_ATTRIBUTES && !same_content(src, dst)) { LOG("  kept     %s (WMI's own)\n", dst); return; }
        CreateDirectoryA(dir, NULL);
        install_file(src, dst);
    } else if (GetFileAttributesA(src) != INVALID_FILE_ATTRIBUTES && same_content(src, dst)) {
        make_writable(dst);
        if (DeleteFileA(dst)) LOG("  removed  %s\n", dst);
        RemoveDirectoryA(dir);                                  /* only succeeds when nothing else is in it */
    }
}

/* build 132: SYSTEM\L_INTL.NLS, Windows NT's casing table, which Windows 98 does not have. The .NET 2.0-3.5 runtime maps it
 * for the invariant culture when the OS reports NT (mscorwks COMNlsInfo::CreateOSCasingTableMemorySection); without it
 * no .NET 2.0-3.5 program starts (TypeInitializationException: System.Globalization.TextInfo). The CD's L_INTL.NLS is
 * generated from Unicode data (gen_l_intl.py), not taken from Windows. Installed only where no such file exists;
 * removed by /u only if it is still exactly ours. */
static void nls_casing(BOOL add)
{
    char src[MAX_PATH], dst[MAX_PATH];
    srcfile(src, "L_INTL.NLS"); join(dst, g_sysdir, "L_INTL.NLS");
    if (add) {
        if (GetFileAttributesA(src) == INVALID_FILE_ATTRIBUTES) return;
        if (GetFileAttributesA(dst) != INVALID_FILE_ATTRIBUTES && !same_content(src, dst)) { LOG("  kept     %s (not ours)\n", dst); return; }
        install_file(src, dst);
    } else if (GetFileAttributesA(src) != INVALID_FILE_ATTRIBUTES && same_content(src, dst)) {
        make_writable(dst);
        if (DeleteFileA(dst)) LOG("  removed  %s\n", dst);
    }
}

/* ---- version profiles (KEXVER.DLL) in core.ini, the KernelEx way: [ApiConfigurations] N=NAME + sections ---- */
static const struct { const char *name, *desc; } g_profiles[] = {   /* index = kexver.<N> */
    { "WIN7",       "Windows 7 SP1" },
    { "WIN2K8R2",   "Windows Server 2008 R2 SP1" },
    { "WIN8",       "Windows 8" },
    { "WIN2K12",    "Windows Server 2012" },
    { "WIN81",      "Windows 8.1" },
    { "WIN2K12R2",  "Windows Server 2012 R2" },
    { "WIN10_1511", "Windows 10 1511" },
    { "WIN10_1607", "Windows 10 1607" },
    { "WIN2K16",    "Windows Server 2016" },
    { "WIN10_1809", "Windows 10 1809" },
    { "WIN2K19",    "Windows Server 2019" },
    { "WIN10_21H2", "Windows 10 21H2" },
    { "WIN2K22",    "Windows Server 2022" },
    { "WIN11",      "Windows 11 24H2" },
    { "WIN2K25",    "Windows Server 2025" },
    { "WINXPSP3",   "Windows XP SP3" },          /* build 132: .NET Framework 4.0 setup (see kexver.c) */
    { "WIN98VER",   "Default mode + version API" }, /* build 149: Default mode + VerifyVersionInfo (Java deploy modules);
                                                     * build 154: named for what it is - it reports the real system
                                                     * (98, 98 SE, ME or 95), "Windows 98 SE" was misleading */
};
#define NPROFILES (sizeof(g_profiles) / sizeof(g_profiles[0]))
static const char *g_ver_funcs[] = {
    "KERNEL32.GetVersion", "KERNEL32.GetVersionExA", "KERNEL32.GetVersionExW",
    "KERNEL32.VerifyVersionInfoA", "KERNEL32.VerifyVersionInfoW", "KERNEL32.GetProductInfo",
    "NTDLL.RtlGetVersion", "NTDLL.RtlVerifyVersionInfo", "NTDLL.RtlGetNtVersionNumbers",
};

/* "/probe": 8 empty, hidden configurations (no inherit, no contents = almost no memory) placed before our
 * profiles. kexcfg then shows whether the core's limit is a COUNT (probes push our profiles out) or MEMORY
 * (probes load and the cut-off moves later). */
#define NPROBES 8
static BOOL g_probe;

static int is_ours(const char *name)
{
    int i;
    for (i = 0; i < (int)NPROFILES; i++) if (!stricmp(name, g_profiles[i].name)) return 1;
    if (!strnicmp(name, "KXPROBE", 7)) return 1;
    return 0;
}

/* Rewrite [ApiConfigurations] as: KernelEx entries before NOHEAP (Windows XP SP3 placed just below KernelEx's
 * Windows XP SP2), our profiles (if add), NOHEAP and whatever followed it. Keys stay contiguous (KernelEx stops at the first gap); "default=" keeps naming the
 * same configuration (build 155: found again by name). Per-program choices are stored by name, not index. */
static void rebuild_list(const char *ini, BOOL add)
{
    static char names[256][64];
    char key[8], defname[64];
    int n = 0, total, i, j, tail = -1, out = 0;
    /* build 155: "default=" is an index; remember the configuration it names and find that name again at the end.
     * Shifting the index while rewriting counted WINXPSP3 twice on a reinstall (it is already in the old list). */
    sprintf(key, "%d", GetPrivateProfileIntA("ApiConfigurations", "default", 0, ini));
    if (!GetPrivateProfileStringA("ApiConfigurations", key, "", defname, sizeof(defname), ini)) defname[0] = 0;
    for (i = 0; i < 256; i++) {
        sprintf(key, "%d", i);
        if (!GetPrivateProfileStringA("ApiConfigurations", key, "", names[n], 64, ini)) break;
        if (is_ours(names[n])) continue;                          /* re-added below in our order */
        if (tail < 0 && !stricmp(names[n], "NOHEAP")) tail = n;
        n++;
    }
    total = i;
    if (tail < 0) tail = n;                                       /* no NOHEAP: append at the end */
    for (i = 0; i < tail; i++) {
        sprintf(key, "%d", out++); WritePrivateProfileStringA("ApiConfigurations", key, names[i], ini);
        /* build 154: "Windows XP SP3" right below KernelEx's "Windows XP SP2" (WINXP) in the KernelEx tab's list (builds
         * 149-153 put it above SP2). Its section copies WINXP's entries and inherits WINXP's own parent (build 151), so
         * it does not depend on being listed before or after WINXP. */
        if (add && !stricmp(names[i], "WINXP")) {
            sprintf(key, "%d", out++); WritePrivateProfileStringA("ApiConfigurations", key, "WINXPSP3", ini);
        }
    }
    if (add && g_probe)
        for (j = 1; j <= NPROBES; j++) {
            char pn[16]; sprintf(pn, "KXPROBE%d", j);
            sprintf(key, "%d", out++); WritePrivateProfileStringA("ApiConfigurations", key, pn, ini);
        }
    if (add)
        for (j = 0; j < (int)NPROFILES; j++) {
            int xp = 0, q;
            if (!strcmp(g_profiles[j].name, "WINXPSP3")) { for (q = 0; q < tail; q++) if (!stricmp(names[q], "WINXP")) xp = 1; }
            if (xp) continue;                                     /* already placed above WINXP */
            sprintf(key, "%d", out++); WritePrivateProfileStringA("ApiConfigurations", key, g_profiles[j].name, ini);
        }
    for (i = tail; i < n; i++) { sprintf(key, "%d", out++); WritePrivateProfileStringA("ApiConfigurations", key, names[i], ini); }
    for (i = out; i < total + (int)NPROFILES + NPROBES; i++) { sprintf(key, "%d", i); WritePrivateProfileStringA("ApiConfigurations", key, NULL, ini); }
    {   char nm[64], dv[12]; int d = 0;                           /* build 155: the default by name (0 if it is gone) */
        for (i = 0; i < out && defname[0]; i++) {
            sprintf(key, "%d", i);
            if (GetPrivateProfileStringA("ApiConfigurations", key, "", nm, sizeof(nm), ini) && !stricmp(nm, defname)) { d = i; break; }
        }
        sprintf(dv, "%d", d); WritePrivateProfileStringA("ApiConfigurations", "default", dv, ini);
    }
}

static void profiles(BOOL add)
{
    char ini[MAX_PATH], sect[64], body[4096], *p;
    int i, j, xp;
    join(ini, g_kexdir, "core.ini");
    if (add && !GetPrivateProfileStringA("WIN2K8", "desc", "", sect, sizeof(sect), ini)) {
        ERR("core.ini has no WIN2K8 configuration to inherit from - version profiles not added\n");
        return;
    }
    for (i = 0; i < (int)NPROFILES; i++) {
        sprintf(sect, "%s.names", g_profiles[i].name);
        WritePrivateProfileStringA(g_profiles[i].name, NULL, NULL, ini);   /* drop old version of the section */
        WritePrivateProfileStringA(sect, NULL, NULL, ini);
        {   char os[64]; sprintf(os, "%s.ordinals", g_profiles[i].name); WritePrivateProfileStringA(os, NULL, NULL, ini); }
        if (!add) continue;
        /* [NAME]: inherit the newest KernelEx NT profile, load KEXVER, describe it */
        p = body;
        /* build 132: Windows XP SP3 = KernelEx's own Windows XP configuration (the XP API set) + version profile; the
         * others build on its newest NT profile.
         * build 150: KernelEx builds configurations in list order and an "inherit" must name one built earlier
         * (apiconfmgr.cpp: "Cannot inherit" -> the configuration is lost). XP SP3 inherits WINXP's own parent (NT2K)
         * and takes WINXP's entries itself (below) - the same content, wherever it is listed (build 154: after WINXP). */
        xp = !strcmp(g_profiles[i].name, "WINXPSP3") && GetPrivateProfileStringA("WINXP", "desc", "", sect, sizeof(sect), ini);
        if (xp) {
            char par[64], cont[128];
            if (!GetPrivateProfileStringA("WINXP", "inherit", "", par, sizeof(par), ini)) strcpy(par, "none");
            p += sprintf(p, "inherit=%s", par) + 1;
            if (GetPrivateProfileStringA("WINXP", "contents", "", cont, sizeof(cont), ini) && stricmp(cont, "none"))
                p += sprintf(p, "contents=%s,KEXVER", cont) + 1;
            else p += sprintf(p, "contents=KEXVER") + 1;
        } else {
            p += sprintf(p, "inherit=%s", !strcmp(g_profiles[i].name, "WIN98VER") ? "DCFG1" : "WIN2K8") + 1;
            p += sprintf(p, "contents=KEXVER") + 1;
        }
        sprintf(sect, "%s.names", g_profiles[i].name);
        p += sprintf(p, "desc=%s", g_profiles[i].desc) + 1;
        *p = 0;
        WritePrivateProfileSectionA(g_profiles[i].name, body, ini);
        /* [NAME.names]: every version function -> kexver.<profile index> */
        p = body;
        if (xp) {   /* build 150: WINXP's own entries first (not its version functions - replaced below) */
            static char xn[4096]; char *q; DWORD nx = GetPrivateProfileSectionA("WINXP.names", xn, sizeof(xn), ini);
            for (q = xn; nx && *q; q += strlen(q) + 1) {
                int k, skip = 0; size_t kl = strcspn(q, "=");
                for (k = 0; k < (int)(sizeof(g_ver_funcs) / sizeof(g_ver_funcs[0])); k++)
                    if (strlen(g_ver_funcs[k]) == kl && !strnicmp(g_ver_funcs[k], q, kl)) skip = 1;
                if (!skip && p + strlen(q) + 2 < body + sizeof(body) - 1024) p += sprintf(p, "%s", q) + 1;
            }
            {   char os[64]; sprintf(os, "%s.ordinals", g_profiles[i].name);
                nx = GetPrivateProfileSectionA("WINXP.ordinals", xn, sizeof(xn), ini);
                WritePrivateProfileSectionA(os, nx ? xn : NULL, ini); }
        }
        for (j = 0; j < (int)(sizeof(g_ver_funcs) / sizeof(g_ver_funcs[0])); j++)
            p += sprintf(p, "%s=kexver.%d", g_ver_funcs[j], i) + 1;
        if (strcmp(g_profiles[i].name, "WIN98VER")) {
            /* M5: "contents=KEXVER" makes EVERY kexver export the default of the profile, also the three meant only for
             * WIN98VER below (a process handle as the "token", CreateProcessAsUser without kexnt and without the token).
             * Measured in Chromium 159 (WIN10_21H2): OpenProcessToken came from kexver, KernelEx's DuplicateTokenEx stub
             * returned that same handle, and the broker closed it twice (scoped_handle_verifier.cc:117). The other
             * profiles get kexnt's, as programs without a profile do. */
            p += sprintf(p, "ADVAPI32.OpenProcessToken=KEXNT.0") + 1;
            p += sprintf(p, "ADVAPI32.CreateProcessAsUserA=KEXNT.0") + 1;
            p += sprintf(p, "ADVAPI32.CreateProcessAsUserW=KEXNT.0") + 1;
        }
        if (!strcmp(g_profiles[i].name, "WIN98VER")) {
            p += sprintf(p, "KERNEL32.VerSetConditionMask=kexbases.0") + 1;   /* hidden in DCFG1 */
            p += sprintf(p, "ADVAPI32.CreateProcessAsUserA=kexver.0") + 1;    /* see kexver.c profile 16 */
            p += sprintf(p, "ADVAPI32.CreateProcessAsUserW=kexver.0") + 1;
            p += sprintf(p, "ADVAPI32.OpenProcessToken=kexver.0") + 1;
            {   static const char *const svc[] = { "OpenServiceA", "OpenServiceW", "CloseServiceHandle", "QueryServiceStatus",
                    "QueryServiceStatusEx", "StartServiceA", "StartServiceW", "ControlService", "CreateServiceA", "CreateServiceW",
                    "DeleteService", "QueryServiceConfigA", "QueryServiceConfigW", "ChangeServiceConfigA", "ChangeServiceConfigW",
                    "ChangeServiceConfig2A", "ChangeServiceConfig2W", "QueryServiceConfig2A", "QueryServiceConfig2W",
                    "GetServiceKeyNameA", "GetServiceKeyNameW", "GetServiceDisplayNameA", "GetServiceDisplayNameW",
                    "EnumServicesStatusA", "EnumServicesStatusW" };   /* kexver.c: forwarded to kexnt's service records */
                int q;
                for (q = 0; q < (int)(sizeof(svc) / sizeof(svc[0])); q++) p += sprintf(p, "ADVAPI32.%s=kexver.0", svc[q]) + 1;
            }
            {   static const char *const lnk[] = { "CloseHandle", "CreateFileA", "CreateFileW", "CreateSymbolicLinkA",
                    "CreateSymbolicLinkW", "DeviceIoControl", "GetFileAttributesA", "GetFileAttributesExA", "GetFileAttributesExW",
                    "GetFileAttributesW", "RemoveDirectoryA", "RemoveDirectoryW" };   /* build 149: kexver.c LNK -> kexnt link_ext.c */
                int q;
                for (q = 0; q < (int)(sizeof(lnk) / sizeof(lnk[0])); q++) p += sprintf(p, "KERNEL32.%s=kexver.0", lnk[q]) + 1;
            }
        }
        *p = 0;
        WritePrivateProfileSectionA(sect, body, ini);
    }
    for (i = 1; i <= NPROBES; i++) {
        char pn[16]; sprintf(pn, "KXPROBE%d", i);
        WritePrivateProfileStringA(pn, NULL, NULL, ini);
        if (add && g_probe) {
            p = body;
            p += sprintf(p, "inherit=none") + 1;
            p += sprintf(p, "contents=none") + 1;
            p += sprintf(p, "desc=Limit probe %d", i) + 1;
            p += sprintf(p, "noshow=1") + 1;
            *p = 0;
            WritePrivateProfileSectionA(pn, body, ini);
        }
    }
    rebuild_list(ini, add);
    /* build 149: Default mode hides VerSetConditionMask (KernelEx: "=none") together with VerifyVersionInfo. It is only a
     * bit-packing helper that builds VerifyVersionInfo's condition mask - it reports nothing about the system, and
     * VerifyVersionInfo stays hidden. The Universal CRT (api-ms-win-core-sysinfo-l1-2-0) imports it, so every program that
     * ships its own ucrtbase.dll could not load it in Default mode (Java 8u513's installer.exe: "UCRTBASE.DLL is linked to
     * missing export API-MS-WIN-CORE-SYSINFO-L1-2-0.DLL:VerSetConditionMask", the JRE setup rolled back). /u restores "none". */
    /* Measured next: exposing VerifyVersionInfo in Default mode as well (truthful) made Windows Installer 2.0 itself take
     * its NT path - msiexec ended with 1601 "the Windows Installer service could not be accessed". So Default mode keeps it
     * hidden (and /u or this setup removes such a line), and Java's installer.exe gets profile WIN98VER by rule instead. */
    {   static const char *const sect[] = { "DCFG1.names.98", "DCFG1.names.Me" }; int q;
        for (q = 0; q < 2; q++) {
            WritePrivateProfileStringA(sect[q], "KERNEL32.VerSetConditionMask", add ? "kexbases.0" : "none", ini);
            /* build 182: Default mode gets kexnt's VerifyVersionInfoA/W (the real Windows 98, hidden from GetProcAddress
             * of modules built for Windows 9x - ver98_ext.c); /u puts KernelEx's "none" back */
            WritePrivateProfileStringA(sect[q], "KERNEL32.VerifyVersionInfoA", add ? NULL : "none", ini);
            WritePrivateProfileStringA(sect[q], "KERNEL32.VerifyVersionInfoW", add ? NULL : "none", ini);
            /* KernelEx: "=std", Windows 98's own (error 120). Programs built for NT without a rule had no completion ports, though kexnt
             * has them (Steam got rules for that, build 220). Windows 98 programs keep Windows' own: gate_ext.c kexgate_resolve() */
            WritePrivateProfileStringA(sect[q], "KERNEL32.CreateIoCompletionPort", add ? NULL : "std", ini);
        }
    }
    WritePrivateProfileStringA(NULL, NULL, NULL, ini);                       /* flush the 9x INI cache */
    LOG("  core.ini: %s %d version profiles (list order: KernelEx, Windows 7 ... Server 2025, Disable custom heap)\n",
        add ? "installed" : "removed", (int)NPROFILES);
}

/* ---- KernelEx 4.5.x core: lift the 1 MB shared-heap cap that limits it to ~17 configurations ----
 * KERNELEX.DLL 4.5.2 create_shared_heap():  68 00 00 10 00   push 100000h (dwMaximumSize = 1 MB)
 *                                           6A 00            push 0
 *                                           68 00 00 00 04   push HEAP_SHARED
 *                                           FF 15 ...        call [HeapCreate]
 * Every configuration copies ~53 KB of tables into that heap (measured: 17 fit). We raise the maximum to 4 MB.
 * The sequence must occur exactly once; KERNELEX.KNG keeps the original for /u. The file is in use, so the
 * patched copy replaces it at the next boot (WININIT.INI), like every other in-use file here. */
#define HEAP_MAX_NEW 0x00800000UL   /* 8 MB: kexnt now overrides 18 system DLLs per configuration */
#define HEAP_MAX_OLD 0x00400000UL   /* what earlier KernelEx-NG CDs set */
static void core_heap(BOOL add)
{
    char dll[MAX_PATH], bak[MAX_PATH], pat[MAX_PATH];
    static const BYTE sig[] = { 0x68, 0x00, 0x00, 0x10, 0x00, 0x6A, 0x00, 0x68, 0x00, 0x00, 0x00, 0x04, 0xFF, 0x15 };
    BYTE *buf;
    FILE *f;
    long n, i, hit = -1, hits = 0, done = 0;
    join(dll, g_kexdir, "KERNELEX.DLL");
    join(bak, g_kexdir, "KERNELEX.KNG");
    join(pat, g_kexdir, "KERNELEX.PAT");
    if (!add) {
        if (GetFileAttributesA(bak) == 0xFFFFFFFF) { LOG("  KernelEx core: no backup, left as is\n"); return; }
        install_file(bak, dll);
        LOG("  KernelEx core: original restored from KERNELEX.KNG\n");
        return;
    }
    if (!(f = fopen(dll, "rb"))) { ERR("cannot read %s\n", dll); return; }
    fseek(f, 0, SEEK_END); n = ftell(f); fseek(f, 0, SEEK_SET);
    buf = (BYTE *)malloc(n);
    if (!buf || fread(buf, 1, n, f) != (size_t)n) { fclose(f); free(buf); ERR("cannot read %s\n", dll); return; }
    fclose(f);
    for (i = 0; i + (long)sizeof(sig) <= n; i++) {
        if (!memcmp(buf + i, sig, sizeof(sig))) { hit = i; hits++; }
        else if (buf[i] == 0x68 && *(DWORD *)(buf + i + 1) == HEAP_MAX_OLD && !memcmp(buf + i + 5, sig + 5, sizeof(sig) - 5)) { hit = i; hits++; }
        else if (buf[i] == 0x68 && *(DWORD *)(buf + i + 1) == HEAP_MAX_NEW && !memcmp(buf + i + 5, sig + 5, sizeof(sig) - 5)) done++;
    }
    if (done == 1 && !hits) {
        wininit_cancel_delete(dll);   /* build 180: a /u before this install (no restart between) queued the original back */
        LOG("  KernelEx core: shared heap already raised to %lu MB\n", HEAP_MAX_NEW >> 20); free(buf); return;
    }
    if (hits != 1) {
        LOG("  KernelEx core: 1 MB heap sequence found %ld times - not patched (only KernelEx 4.5.x is known)\n", hits);
        free(buf); return;
    }
    if (GetFileAttributesA(bak) == 0xFFFFFFFF && !CopyFileA(dll, bak, TRUE)) { ERR("cannot back up %s\n", dll); free(buf); return; }
    *(DWORD *)(buf + hit + 1) = HEAP_MAX_NEW;
    if (!(f = fopen(pat, "wb")) || fwrite(buf, 1, n, f) != (size_t)n) { if (f) fclose(f); ERR("cannot write %s\n", pat); free(buf); return; }
    fclose(f); free(buf);
    install_file(pat, dll);
    DeleteFileA(pat);
    LOG("  KernelEx core: shared heap 1 MB -> %lu MB (file offset 0x%lx; backup KERNELEX.KNG)\n", HEAP_MAX_NEW >> 20, hit + 1);
}

/* build 132: NO LONGER USED to add values - only to remove the ones builds 126-131 wrote. A program that ships its own
 * api-ms-win-*.dll must load it (user's rule: no substituting the program's DLLs). Why those copies failed on Windows 98
 * is fixed in kexnt instead (veh_ext.c: "DLLs without relocations", "forwarders of NT 5+ DLLs"; fwdload_pic.c).
 * Programs that do not ship them still find ours in SYSTEM.
 * Old note - build 126: API-set names resolve to the SYSTEM copies even when a program brings its own, as on Windows 10 (API sets
 * are never loaded from the program's folder there). Measured: Mypal 29 / Firefox 52.9 as installed by their setups
 * carry Microsoft's app-local api-ms-win-core-* / api-ms-win-crt-* forwarders (all at ImageBase 0x10000000, no
 * relocations, forwarding to KERNEL32 functions Windows 98 does not have) -> "Windows cannot run this program because
 * it is in an invalid format" / "API-MS-WIN-CRT-RUNTIME-L1-1-0.DLL ... not relocatable". KernelEx's own redirection
 * (HKLM\Software\KernelEx\KnownDLLs, value = path relative to the KernelEx folder) sends the name to SYSTEM; with it
 * Mypal starts in the test VM. Only names this setup installed; /u removes exactly those values. */
static void apiset_known(const char *file, BOOL add)
{
    HKEY k; char name[MAX_PATH], val[MAX_PATH], *dot; const char *sysname = strrchr(g_sysdir, '\\');
    if (RegCreateKeyA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KnownDLLs", &k) != ERROR_SUCCESS) return;
    lstrcpynA(name, file, sizeof(name));
    if ((dot = strrchr(name, '.')) && !stricmp(dot, ".DLL")) *dot = 0;
    if (add) {
        wsprintfA(val, "..\\%s\\%s", sysname ? sysname + 1 : "SYSTEM", file);
        RegSetValueExA(k, name, 0, REG_SZ, (const BYTE *)val, lstrlenA(val) + 1);
    } else RegDeleteValueA(k, name);
    RegCloseKey(k);
}

static void apisets_install(void)
{
    static const char *const pats[] = { "api-ms-win-*.dll", "ext-ms-win-*.dll" };
    char pat[MAX_PATH], src[MAX_PATH], dst[MAX_PATH], lst[MAX_PATH];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    FILE *l;
    int n = 0, total = 0, p;
    join(lst, g_kexdir, "KEXNG.LST");
    l = fopen(lst, "w");
    {   char from[MAX_PATH];   /* build 150: the APISETS folder when there is one, else next to kexsetup.exe */
    join(from, g_srcdir, "APISETS");
    if (GetFileAttributesA(from) == 0xFFFFFFFF) strcpy(from, g_srcdir);
    for (p = 0; p < 2; p++) {
        join(pat, from, pats[p]);
        if ((h = FindFirstFileA(pat, &fd)) != INVALID_HANDLE_VALUE) {
            do {
                int before = g_err;
                total++;
                join(src, from, fd.cFileName);
                join(dst, g_sysdir, fd.cFileName);
                install_file(src, dst);
                if (g_err == before) { n++; if (l) fprintf(l, "%s\n", fd.cFileName); apiset_known(fd.cFileName, FALSE); }
            } while (FindNextFileA(h, &fd));
            FindClose(h);
        }
    }
    }
    if (l) fclose(l);
    LOG("  %d/%d api-ms-win-*.dll / ext-ms-win-*.dll installed to %s\n", n, total, g_sysdir);
    LOG("  registry: KnownDLLs - no API-set redirection: a program that ships its own api-ms-win-*.dll uses it\n");
    if (!total) ERR("no api-ms-win-*.dll found next to kexsetup.exe or in its APISETS folder\n");
}

/* Stub DLLs for Windows DLLs that Win98 does not have (winhttp, dbghelp, dwrite, ...), listed in
 * stub_dlls.txt. A DLL already present in SYSTEM is never replaced unless an earlier KEXSETUP put it
 * there ("stub:" lines in KEXNG.LST). */
static char g_oldlist[16384];
static void read_old_list(void)
{
    char lst[MAX_PATH]; FILE *l; size_t n;
    join(lst, g_kexdir, "KEXNG.LST");
    g_oldlist[0] = 0;
    if ((l = fopen(lst, "r"))) { n = fread(g_oldlist, 1, sizeof(g_oldlist) - 1, l); g_oldlist[n] = 0; fclose(l); }
}
/* Is this DLL one of ours? Used when KEXNG.LST has no "stub:" line for it: a failed run rewrites the list, and so does an
 * older build installed over a newer one, which lists only the stubs it knows. Every stub made from stub_main.c names
 * kexnt_crt.c in its symbol table (most import nothing from KEXNT.DLL; do not strip them), our winhttp.dll asks for
 * KEXSCHAN.DLL, our gdiplus.dll names KernelEx-NG; stubs linked by LLD (old builds) have a ".buildid" section.
 * No DLL of Windows has any of these. "make iso" checks the first three (stub_marks). */
static BOOL looks_like_our_stub(const char *path)
{
    static const char *const mark[] = { "kexnt_crt", "kexnt.dll", "kexschan", "KernelEx-NG" };
    static char buf[16384 + 16]; FILE *f = fopen(path, "rb"); size_t n, i, keep = 0; int k; BOOL first = TRUE, hit = FALSE;
    if (!f) return FALSE;
    while (!hit && (n = fread(buf + keep, 1, 16384, f)) > 0) {
        n += keep;
        if (first) { for (i = 0; i + 8 <= n && i < 4096 && !hit; i++) hit = !memcmp(buf + i, ".buildid", 8); first = FALSE; }
        for (i = 0; i < n && !hit; i++)
            if ((buf[i] | 0x20) == 'k') for (k = 0; k < 4 && !hit; k++) { size_t l = strlen(mark[k]); hit = i + l <= n && !strnicmp(buf + i, mark[k], l); }
        keep = n < 15 ? n : 15; memmove(buf, buf + n - keep, keep);
    }
    fclose(f);
    return hit;
}

static BOOL was_our_stub(const char *name)
{
    char key[MAX_PATH + 8], *p = g_oldlist; size_t k;
    sprintf(key, "stub:%s", name); k = strlen(key);
    while ((p = strstr(p, key))) { if ((p == g_oldlist || p[-1] == '\n') && (p[k] == '\n' || p[k] == '\r' || !p[k])) return TRUE; p += k; }
    return FALSE;
}
/* build 132: a Microsoft DLL (its version resource names "Microsoft Corporation", UTF-16) - one the user installed over
 * our stub (e.g. the GDI+ redistributable's gdiplus.dll). Our stubs never carry that string. */
static BOOL is_microsoft_dll(const char *path)
{
    static const char w[] = "M\0i\0c\0r\0o\0s\0o\0f\0t\0 \0C\0o\0r\0p\0o\0r\0a\0t\0i\0o\0n\0";
    static char buf[65536 + sizeof(w)]; FILE *f = fopen(path, "rb"); size_t n, i, keep = 0; BOOL hit = FALSE;
    if (!f) return FALSE;
    while (!hit && (n = fread(buf + keep, 1, 65536, f)) > 0) {   /* all of it: in a real d3dcompiler_47.dll it is not in the last 64 KB */
        n += keep;
        for (i = 0; i + sizeof(w) - 1 <= n && !hit; i++) hit = buf[i] == 'M' && !memcmp(buf + i, w, sizeof(w) - 1);
        keep = n < sizeof(w) - 2 ? n : sizeof(w) - 2; memmove(buf, buf + n - keep, keep);
    }
    fclose(f);
    return hit;
}
/* build 153: Windows 10's DLLs need SSE2 (see win10_install); without it our stubs are installed instead */
static int cpu_sse2(void)
{
    unsigned r[4];
    return cpu486_cpuid(0, 0, r) && r[0] >= 1 && cpu486_cpuid(1, 0, r) && (r[3] & (1u << 26));
}
/* "w10:<name>" in the old KEXNG.LST, any letter case (the list has DWrite.dll, stub_dlls.txt dwrite.dll) */
static BOOL was_w10_nocase(const char *name)
{
    const char *p = g_oldlist; size_t k = strlen(name);
    if (!p) return FALSE;
    for (; *p; p++)
        if ((p == g_oldlist || p[-1] == '\n') && !strnicmp(p, "w10:", 4) && !strnicmp(p + 4, name, k) &&
            (p[4 + k] == '\n' || p[4 + k] == '\r' || !p[4 + k])) return TRUE;
    return FALSE;
}
static void stubs_install(void)
{
    char lstp[MAX_PATH], list[MAX_PATH], line[MAX_PATH], src[MAX_PATH], dst[MAX_PATH];
    FILE *in, *l;
    int n = 0, kept = 0;
    srcfile(list, "stub_dlls.txt");
    if (!(in = fopen(list, "r"))) { ERR("stub_dlls.txt not found next to kexsetup.exe or in its STUBS folder\n"); return; }
    join(lstp, g_kexdir, "KEXNG.LST");
    l = fopen(lstp, "a");
    while (fgets(line, sizeof(line), in)) {
        char *sp = strpbrk(line, " \t\r\n");
        int before = g_err;
        if (sp) *sp = 0;
        if (!line[0]) continue;
        join(src, g_srcdir, "WIN10");
        join(dst, src, line);
        {   char w[MAX_PATH], *d; join(w, g_srcdir, line); if ((d = strrchr(w, '.'))) strcpy(d, ".w10");
            if (cpu_sse2() && (GetFileAttributesA(dst) != 0xFFFFFFFF || GetFileAttributesA(w) != 0xFFFFFFFF)) {
                LOG("  skipped  stub %s (your Windows 10 copy is next to kexsetup.exe)\n", line); continue; } }
        srcfile(src, line);
        join(dst, g_sysdir, line);
        /* build 132: decided by the file's content - a real DLL that replaced our stub (Microsoft's GDI+ redistributable
         * over the gdiplus.dll stub, so WinForms works) is kept although KEXNG.LST still lists the name as our stub */
        /* 486 default build: a Windows 10 DLL that KernelEx-NG itself put here on an earlier install ("w10:" in KEXNG.LST)
         * cannot run on a CPU without SSE2 - every program loading it would crash with an invalid instruction. Our stub
         * goes back in its place. A file KernelEx-NG did not put there is never touched (only reported). */
        if (!cpu_sse2() && GetFileAttributesA(dst) != 0xFFFFFFFF && !looks_like_our_stub(dst) && was_w10_nocase(line)) {
            LOG("  replaced %s: the Windows 10 copy an earlier KEXSETUP put there needs SSE2, which this CPU lacks - stub instead\n", dst);
        } else if (GetFileAttributesA(dst) != 0xFFFFFFFF && !looks_like_our_stub(dst) && (!was_our_stub(line) || is_microsoft_dll(dst))) {
            if (!cpu_sse2() && is_microsoft_dll(dst)) LOG("  kept     %s (not put there by KernelEx-NG; if it is a Windows 10 DLL it needs an SSE2 CPU)\n", dst);
            else LOG("  kept     %s (Windows already has it)\n", dst);
            kept++; continue;
        }
        install_file(src, dst);
        if (g_err == before) { n++; if (l) fprintf(l, "stub:%s\n", line); }
    }
    fclose(in);
    if (l) fclose(l);
    LOG("  %d stub DLL(s) installed to %s, %d existing DLL(s) left alone\n", n, g_sysdir, kept);
}

/* Genuine Windows 10 DLLs copied from a Windows 10 installation (never shipped with KernelEx-NG):
 * every *.dll in the WIN10 folder next to kexsetup.exe goes to SYSTEM, replacing a missing DLL, one of our
 * stubs, or one an earlier KEXSETUP put there ("w10:" lines in KEXNG.LST). A Windows 98 DLL of the same
 * name is never replaced. */
static BOOL was_ours(const char *tag, const char *name)
{
    char key[MAX_PATH + 8], *p = g_oldlist; size_t k;
    sprintf(key, "%s:%s", tag, name); k = strlen(key);
    while ((p = strstr(p, key))) { if ((p == g_oldlist || p[-1] == '\n') && (p[k] == '\n' || p[k] == '\r' || !p[k])) return TRUE; p += k; }
    return FALSE;
}
/* one Windows 10 DLL: src -> SYSTEM\<name> */
static void win10_one(const char *src, const char *name, FILE *l, int *n, int *kept)
{
    char dst[MAX_PATH]; int before = g_err;
    join(dst, g_sysdir, name);
    if (GetFileAttributesA(dst) != 0xFFFFFFFF && !was_ours("w10", name) && !was_ours("stub", name) && !looks_like_our_stub(dst)) {
        LOG("  kept     %s (Windows 98 has its own - not replaced by the Windows 10 copy)\n", dst); (*kept)++; return;
    }
    install_file(src, dst);
    if (g_err == before) {
        (*n)++; LOG("  Windows 10 %s -> %s\n", name, dst); if (l) fprintf(l, "w10:%s\n", name);
        /* build 131: a program's own DWrite.dll is not used once SYSTEM has the Windows 10 one. Measured: Supermium 150
         * ships an XP DirectWrite in its folder; on Windows 98 it throws (DWRITE_E 0x88985001) and the browser stops
         * at a CHECK (CHROME.DLL+191a886, the DirectWrite font proxy). With that file out of the way Supermium loads
         * SYSTEM's Windows 10 DWrite.dll (the one Chromium uses here) and opens its window. */
        if (!stricmp(name, "DWrite.dll")) { apiset_known(name, TRUE); LOG("  registry: KnownDLLs - DWrite.dll always resolves to %s\n", g_sysdir); }
    }
}
/* Windows 10 DLLs come as <name>.W10 next to kexsetup.exe (the test CD has no folders) or as <name>.dll in a
 * WIN10 folder next to it */
static void win10_install(void)
{
    char pat[MAX_PATH], src[MAX_PATH], dir[MAX_PATH], lstp[MAX_PATH], name[MAX_PATH], *dot;
    WIN32_FIND_DATAA fd; HANDLE h; FILE *l; int n = 0, kept = 0;
    /* build 153: Windows 10's DLLs are built for SSE2 CPUs (Windows 10 needs SSE2; ucrtbase/DWrite use SSE2 and CMOV
     * throughout). On an older CPU (486, Pentium, Pentium II, Athlon before XP...) they would crash every program that
     * loads them - our stubs, which fail cleanly, stay instead. */
    if (!cpu_sse2()) {
        LOG("  Windows 10 DLLs not installed: this CPU has no SSE2, which they need (Windows 10 itself needs SSE2) - our stubs stay\n");
        return;
    }
    join(lstp, g_kexdir, "KEXNG.LST");
    l = fopen(lstp, "a");
    join(pat, g_srcdir, "*.w10");
    if ((h = FindFirstFileA(pat, &fd)) != INVALID_HANDLE_VALUE) {
        do {
            join(src, g_srcdir, fd.cFileName);
            strcpy(name, fd.cFileName);
            if ((dot = strrchr(name, '.'))) strcpy(dot, ".dll");
            win10_one(src, name, l, &n, &kept);
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    join(dir, g_srcdir, "WIN10");
    join(pat, dir, "*.dll");
    if ((h = FindFirstFileA(pat, &fd)) != INVALID_HANDLE_VALUE) {
        do { join(src, dir, fd.cFileName); win10_one(src, fd.cFileName, l, &n, &kept); } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    if (l) fclose(l);
    if (!n && !kept) LOG("  no Windows 10 DLLs next to kexsetup.exe (*.W10 or a WIN10 folder)\n");
    else LOG("  %d Windows 10 DLL(s) installed, %d left alone\n", n, kept);
}

/* build 141: the Windows Imaging Component (WIC) from Microsoft's own package. WPF needs it for every bitmap
 * (RenderTargetBitmap, image decoders/encoders); Windows 98 has none, and the package's installer (WIC_x86_enu.exe,
 * shipped inside the .NET 3.5 SP1 setup, an XP update.exe package) refuses to run on Windows 98 (exit 0x20000008).
 * Nothing of it is shipped with KernelEx-NG: if WIC_x86*.exe is next to kexsetup.exe (or in a WIC folder next to it),
 * its cabinet is extracted with Windows 98's SETUPAPI, the four DLLs go to SYSTEM (replacing a missing DLL or one of
 * our stubs - windowscodecs.dll - never another one) and the registry section of its update_winxp.inf is applied with
 * InstallHinfSection, as the package would do on Windows XP. */
static char g_wictmp[MAX_PATH];
static const char *const g_wicfiles[] = { "windowscodecs.dll", "windowscodecsext.dll", "wmphoto.dll", "photometadatahandler.dll", NULL };
static void wic_rmtree(const char *dir)
{
    char pat[MAX_PATH], p[MAX_PATH]; WIN32_FIND_DATAA fd; HANDLE h;
    join(pat, dir, "*.*");
    if ((h = FindFirstFileA(pat, &fd)) != INVALID_HANDLE_VALUE) {
        do {
            if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, "..")) continue;
            join(p, dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) wic_rmtree(p); else { SetFileAttributesA(p, FILE_ATTRIBUTE_NORMAL); DeleteFileA(p); }
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryA(dir);
}
static BOOL wic_find(char *out)
{
    char pat[MAX_PATH], dir[MAX_PATH]; WIN32_FIND_DATAA fd; HANDLE h;
    join(pat, g_srcdir, "WIC_x86*.exe");
    if ((h = FindFirstFileA(pat, &fd)) != INVALID_HANDLE_VALUE) { FindClose(h); join(out, g_srcdir, fd.cFileName); return TRUE; }
    join(dir, g_srcdir, "WIC"); join(pat, dir, "WIC_x86*.exe");
    if ((h = FindFirstFileA(pat, &fd)) != INVALID_HANDLE_VALUE) { FindClose(h); join(out, dir, fd.cFileName); return TRUE; }
    return FALSE;
}
static void wic_install(void)
{
    typedef HANDLE (WINAPI *T_OIF)(LPCSTR, LPCSTR, DWORD, PUINT);
    typedef BOOL (WINAPI *T_IFS)(HWND, HANDLE, LPCSTR, UINT, HKEY, LPCSTR, UINT, PVOID, PVOID, PVOID, PVOID);
    typedef VOID (WINAPI *T_CIF)(HANDLE);
    char pkg[MAX_PATH], cmd[2 * MAX_PATH + 32], src[MAX_PATH], dst[MAX_PATH], lstp[MAX_PATH], upd[MAX_PATH];
    STARTUPINFOA si; PROCESS_INFORMATION pi; DWORD code = 1; HMODULE sa; T_OIF oif; T_IFS ifs; T_CIF cif; HANDLE inf; FILE *l; int k, n = 0;
    if (!wic_find(pkg)) { LOG("  no WIC package next to kexsetup.exe (WIC_x86_enu.exe from the .NET 3.5 SP1 setup) - WPF bitmaps stay unavailable\n"); return; }
    /* the package's own extractor: "/x:<folder>" unpacks without installing - it works on Windows 98 (measured), while
     * the installing run stops at once (exit 0x20000008), and Windows 98's SETUPAPI cannot read its LZX:21 cabinet */
    GetTempPathA(MAX_PATH, g_wictmp); strcat(g_wictmp, "KEXWIC");
    wic_rmtree(g_wictmp);
    sprintf(cmd, "\"%s\" /x:%s /quiet", pkg, g_wictmp);
    ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { LOG("  WIC: cannot run %s (error %lu)\n", pkg, GetLastError()); g_err++; return; }
    WaitForSingleObject(pi.hProcess, 300000); GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    if (code) { LOG("  WIC: %s /x: exit code %08lx\n", pkg, code); g_err++; wic_rmtree(g_wictmp); return; }
    join(lstp, g_kexdir, "KEXNG.LST"); l = fopen(lstp, "a");
    for (k = 0; g_wicfiles[k]; k++) {
        join(src, g_wictmp, g_wicfiles[k]); join(dst, g_sysdir, g_wicfiles[k]);
        if (GetFileAttributesA(src) == 0xFFFFFFFF) { LOG("  WIC: %s missing in the package\n", g_wicfiles[k]); g_err++; continue; }
        if (GetFileAttributesA(dst) != 0xFFFFFFFF && !was_ours("wic", g_wicfiles[k]) && !was_ours("stub", g_wicfiles[k]) && !looks_like_our_stub(dst)) {
            LOG("  kept     %s (already there)\n", dst); continue;
        }
        install_file(src, dst); n++; if (l) fprintf(l, "wic:%s\n", g_wicfiles[k]);
    }
    if (l) fclose(l);
    /* only the registry part of the package's install section (its files are copied above), silently: InstallHinfSection
     * shows a message box on failure */
    sa = LoadLibraryA("SETUPAPI.DLL");
    oif = sa ? (T_OIF)GetProcAddress(sa, "SetupOpenInfFileA") : NULL;
    ifs = sa ? (T_IFS)GetProcAddress(sa, "SetupInstallFromInfSectionA") : NULL;
    cif = sa ? (T_CIF)GetProcAddress(sa, "SetupCloseInfFile") : NULL;
    join(upd, g_wictmp, "update"); join(src, upd, "update_winxp.inf");
    if (!oif || !ifs || !cif || (inf = oif(src, NULL, 2 /* INF_STYLE_WIN4 */, NULL)) == INVALID_HANDLE_VALUE) { LOG("  WIC: cannot open %s (error %lu)\n", src, GetLastError()); g_err++; }
    else {
        if (ifs(NULL, inf, "ProductInstall.GlobalRegistryChanges.Install", 4 /* SPINST_REGISTRY */, NULL, NULL, 0, NULL, NULL, NULL, NULL))
            LOG("  WIC: %d DLL(s) from %s, registry of update_winxp.inf applied\n", n, pkg);
        else { LOG("  WIC: registry of update_winxp.inf failed (error %lu)\n", GetLastError()); g_err++; }
        cif(inf);
    }
    wic_rmtree(g_wictmp);
}

static void apisets_remove(void)
{
    char lst[MAX_PATH], name[MAX_PATH], path[MAX_PATH];
    FILE *l;
    int n = 0;
    join(lst, g_kexdir, "KEXNG.LST");
    if (!(l = fopen(lst, "r"))) { LOG("  no KEXNG.LST, api-ms files left alone\n"); return; }
    while (fgets(name, sizeof(name), l)) {
        char *nl = strpbrk(name, "\r\n");
        if (nl) *nl = 0;
        int ours = 0;
        if (!strnicmp(name, "stub:", 5)) { memmove(name, name + 5, strlen(name + 5) + 1); ours = 1; }  /* our stub DLLs */
        else if (!strnicmp(name, "w10:", 4)) { memmove(name, name + 4, strlen(name + 4) + 1);  /* Windows 10 drop-ins we copied */
            if (!stricmp(name, "DWrite.dll")) apiset_known(name, FALSE); }                     /* build 131 */
        else if (strnicmp(name, "api-ms-win-", 11) && strnicmp(name, "ext-ms-win-", 11)) continue;  /* never delete anything else */
        else apiset_known(name, FALSE);                                                       /* build 126 */
        join(path, g_sysdir, name);
        /* build 189: a Microsoft DLL the user put over one of ours (the GDI+ redistributable's gdiplus.dll) stays */
        if (ours && is_microsoft_dll(path)) { LOG("  kept     %s (Microsoft's own, not ours)\n", path); continue; }
        make_writable(path);
        if (DeleteFileA(path)) n++;
        else if (GetFileAttributesA(path) != 0xFFFFFFFF) {
            /* build 181: in use (a running modern program loaded it) - delete at the next start, like remove_file();
             * /u left 7 api-ms-win-core DLLs in SYSTEM with "cannot delete ... (error 5)" */
            char s[MAX_PATH]; DWORD le = GetLastError();
            if (short_path(path, s) && wininit_add("NUL", s)) { LOG("  in use   %s -> deleted at restart\n", path); n++; }
            else ERR("cannot delete %s (error %lu)\n", path, le);
        }
    }
    fclose(l);
    DeleteFileA(lst);
    LOG("  deleted  %d api-ms-win-*.dll / stub DLL(s) from %s\n", n, g_sysdir);
}


/* build 125: the public root certificate "Microsoft Root Certificate Authority" (2001) into the local machine's trusted
 * roots, as on Windows XP and later. Measured: the VC++ 2013 setup (WiX Burn) verifies the signature of each package
 * with WinVerifyTrust; on Windows 98 SE + IE 6 SP1 the chain ends at this root, which is not in the store ->
 * 0x800B010A (CERT_E_CHAINING) and the setup stops. Added through CRYPT32 (no prompt for the local machine store);
 * only removed by /u if this setup added it. */
#include "msroot2001.h"
#include "msroot2010.h"
#include "msroot2011.h"
#include "verisigng5.h"   /* build 149: Java (Oracle code signing) */
typedef void *(WINAPI *T_COS)(LPCSTR, DWORD, ULONG_PTR, DWORD, const void *);
typedef BOOL (WINAPI *T_CAE)(void *, DWORD, const BYTE *, DWORD, DWORD, void **);
typedef BOOL (WINAPI *T_CCS)(void *, DWORD);
typedef void *(WINAPI *T_CCC)(DWORD, const BYTE *, DWORD);
typedef void *(WINAPI *T_CFC)(void *, DWORD, DWORD, DWORD, const void *, void *);
typedef BOOL (WINAPI *T_CDC)(void *);
typedef BOOL (WINAPI *T_CFR)(void *);

/* build 183: today's public root certificates. Windows 98's trusted roots are from 1999-2001; programs that check HTTPS
 * servers against the Windows store found no issuer for any current site - Prism Launcher (Qt 5 + OpenSSL, which
 * reads the ROOT store): "The issuer certificate of a locally looked up certificate could not be found", every
 * download failed. The CD carries Mozilla's root list as published by the curl project (SYSTEM\CACERT.PEM, MPL 2.0,
 * see certs/cacert.pem); each certificate is added to the local machine's ROOT store, and the SHA-1 thumbprints of
 * the ones this setup added are kept in <KernelEx>\ROOTSADD.LST so that /u removes exactly those. */
static int b64v(int ch)
{
    if (ch >= 'A' && ch <= 'Z') return ch - 'A';
    if (ch >= 'a' && ch <= 'z') return ch - 'a' + 26;
    if (ch >= '0' && ch <= '9') return ch - '0' + 52;
    return ch == '+' ? 62 : ch == '/' ? 63 : -1;
}
static DWORD b64dec(const char *s, const char *e, BYTE *out, DWORD cap)
{
    DWORD n = 0, acc = 0; int bits = 0, v;
    for (; s < e; s++) {
        if ((v = b64v((unsigned char)*s)) < 0) continue;     /* line breaks, '=' padding */
        acc = (acc << 6) | (DWORD)v; bits += 6;
        if (bits >= 8) { bits -= 8; if (n < cap) out[n++] = (BYTE)(acc >> bits); }
    }
    return n;
}
typedef BOOL (WINAPI *T_CGP)(void *, DWORD, void *, DWORD *);
typedef struct { DWORD cb; BYTE *pb; } KX_BLOB;
static void mozilla_roots(HMODULE c, void *st, BOOL add)
{
    char lst[MAX_PATH], pem[MAX_PATH]; FILE *f; int added = 0, had = 0, bad = 0;
    T_CAE cae = (T_CAE)GetProcAddress(c, "CertAddEncodedCertificateToStore");
    T_CGP cgp = (T_CGP)GetProcAddress(c, "CertGetCertificateContextProperty");
    T_CFR cfr = (T_CFR)GetProcAddress(c, "CertFreeCertificateContext");
    T_CFC cfc = (T_CFC)GetProcAddress(c, "CertFindCertificateInStore");
    T_CDC cdc = (T_CDC)GetProcAddress(c, "CertDeleteCertificateFromStore");
    join(lst, g_kexdir, "ROOTSADD.LST");
    if (!add) {
        char line[64]; int removed = 0;
        if (!(f = fopen(lst, "r"))) return;
        while (fgets(line, sizeof(line), f)) {
            BYTE h[20]; KX_BLOB b; void *ctx; int i;
            for (i = 0; i < 20; i++) {                         /* hex pairs (msvcrt 6 has no %hhx) */
                int hi = line[2 * i], lo = hi ? line[2 * i + 1] : 0;
                hi = hi >= 'a' ? hi - 'a' + 10 : hi - '0'; lo = lo >= 'a' ? lo - 'a' + 10 : lo - '0';
                if (hi < 0 || hi > 15 || lo < 0 || lo > 15) break;
                h[i] = (BYTE)(hi * 16 + lo);
            }
            if (i != 20 || !cfc || !cdc) continue;
            b.cb = 20; b.pb = h;
            if ((ctx = cfc(st, 1, 0, 0x00010000UL /* CERT_FIND_SHA1_HASH */, &b, NULL)) && cdc(ctx)) removed++;
        }
        fclose(f); DeleteFileA(lst);
        LOG("  %d root certificate(s) added by setup removed\n", removed);
        return;
    }
    if (!srcfile(pem, "CACERT.PEM") || !(f = fopen(pem, "rb"))) { LOG("  CACERT.PEM not on the CD - current root certificates not added\n"); return; }
    {
        long sz; char *buf, *p, *b, *e; FILE *o = fopen(lst, "a");
        fseek(f, 0, SEEK_END); sz = ftell(f); fseek(f, 0, SEEK_SET);
        if (!(buf = (char *)calloc(1, sz + 1)) || fread(buf, 1, sz, f) != (size_t)sz) { fclose(f); free(buf); if (o) fclose(o); return; }
        fclose(f);
        for (p = buf; (b = strstr(p, "-----BEGIN CERTIFICATE-----")) && (e = strstr(b, "-----END CERTIFICATE-----")); p = e + 25) {
            BYTE der[8192]; DWORD n = b64dec(b + 27, e, der, sizeof(der)); void *ctx = NULL;
            if (n < 64 || n >= sizeof(der)) { bad++; continue; }
            if (cae(st, 1 /* X509_ASN_ENCODING */, der, n, 1 /* CERT_STORE_ADD_NEW */, &ctx)) {
                BYTE h[20]; DWORD hl = sizeof(h); int i;
                added++;
                if (o && cgp && cgp(ctx, 3 /* CERT_SHA1_HASH_PROP_ID */, h, &hl) && hl == 20) {
                    for (i = 0; i < 20; i++) fprintf(o, "%02x", h[i]);
                    fprintf(o, "\n");
                }
                if (cfr) cfr(ctx);
            } else if (GetLastError() == 0x80092005UL /* CRYPT_E_EXISTS */) had++;
            else bad++;
        }
        free(buf); if (o) fclose(o);
    }
    LOG("  current root certificates (Mozilla list): %d added, %d already trusted, %d not accepted\n", added, had, bad);
}
static void root_cert(BOOL add)
{
    HMODULE c = LoadLibraryA("CRYPT32.DLL"); T_COS cos; T_CAE cae; T_CCS ccs; void *st; HKEY ng; DWORD v = 0, cb = sizeof(v), t;
    if (!c) { LOG("  CRYPT32.DLL not found - root certificate not added\n"); return; }
    cos = (T_COS)GetProcAddress(c, "CertOpenStore"); cae = (T_CAE)GetProcAddress(c, "CertAddEncodedCertificateToStore");
    ccs = (T_CCS)GetProcAddress(c, "CertCloseStore");
    if (!cos || !cae || !ccs) { LOG("  CRYPT32 without CertOpenStore - root certificate not added\n"); return; }
    /* CERT_STORE_PROV_SYSTEM_A (9), CERT_SYSTEM_STORE_LOCAL_MACHINE (2 << 16) */
    st = cos((LPCSTR)9, 0, 0, 2UL << 16, "ROOT");
    if (!st) { LOG("  cannot open the local machine ROOT store (%lu)\n", GetLastError()); return; }
    if (RegCreateKeyA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", &ng) != ERROR_SUCCESS) ng = NULL;
    {   /* build 145: also the 2010 and 2011 roots (SHA-256 Authenticode + timestamps, kexnt authsha2_ext.c) */
        static const struct { const char *name, *flag; const unsigned char *der; DWORD len; } roots[] = {
            { "Microsoft Root Certificate Authority (2001)", "AddedRootCert2001", g_msroot2001, sizeof(g_msroot2001) },
            { "Microsoft Root Certificate Authority 2010", "AddedRootCert2010", g_msroot2010, sizeof(g_msroot2010) },
            { "Microsoft Root Certificate Authority 2011", "AddedRootCert2011", g_msroot2011, sizeof(g_msroot2011) },
            { "VeriSign Class 3 Public Primary Certification Authority - G5", "AddedRootVeriSignG5", g_verisigng5, sizeof(g_verisigng5) } };
        int i;
        for (i = 0; i < (int)(sizeof(roots) / sizeof(roots[0])); i++) {
            if (add) {
                if (cae(st, 1 /* X509_ASN_ENCODING */, roots[i].der, roots[i].len, 1 /* CERT_STORE_ADD_NEW */, NULL)) {
                    LOG("  root certificate \"%s\" added to the trusted roots\n", roots[i].name);
                    v = 1; if (ng) RegSetValueExA(ng, roots[i].flag, 0, REG_DWORD, (BYTE *)&v, 4);
                } else if (GetLastError() == 0x80092005UL /* CRYPT_E_EXISTS */) LOG("  root certificate \"%s\" already trusted\n", roots[i].name);
                else LOG("  root certificate \"%s\" not added (%08lx)\n", roots[i].name, GetLastError());
            } else if (ng && (cb = sizeof(v), RegQueryValueExA(ng, roots[i].flag, NULL, &t, (BYTE *)&v, &cb) == ERROR_SUCCESS) && v == 1) {
                T_CCC ccc = (T_CCC)GetProcAddress(c, "CertCreateCertificateContext"); T_CFC cfc = (T_CFC)GetProcAddress(c, "CertFindCertificateInStore");
                T_CDC cdc = (T_CDC)GetProcAddress(c, "CertDeleteCertificateFromStore"); T_CFR cfr = (T_CFR)GetProcAddress(c, "CertFreeCertificateContext");
                void *me = ccc ? ccc(1, roots[i].der, roots[i].len) : NULL, *f = (me && cfc) ? cfc(st, 1, 0, 0x000D0000UL /* CERT_FIND_EXISTING */, me, NULL) : NULL;
                if (f && cdc && cdc(f)) LOG("  root certificate \"%s\" added by setup removed\n", roots[i].name); else LOG("  root certificate \"%s\" added by setup not found\n", roots[i].name);
                if (me && cfr) cfr(me);
                RegDeleteValueA(ng, roots[i].flag);
            }
        }
    }
    if (ng) RegCloseKey(ng);
    mozilla_roots(c, st, add);
    ccs(st, 0);
}

/* build 214: the time zone list where programs for Windows NT read it (HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\
 * Time Zones). Windows 98 keeps the same list - same key names, Std, Dlt, Display, TZI - under Windows\\CurrentVersion.
 * Outlook 2010 SP2 fills its zone table from the NT key; with an empty table its fallback asks for the current zone again,
 * without end (KEXCRASH_outlook: stack overflow, 1060 rounds of OUTLOOK.EXE+adae5 / +3045cdee). Copied once, only when the NT
 * key does not exist; KexNG "TimeZonesAdded" marks it as ours, so that /u removes exactly that. */
#define TZ98 "Software\\Microsoft\\Windows\\CurrentVersion\\Time Zones"
#define TZNT "Software\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones"
static void timezones(BOOL add)
{
    HKEY a, b, x, y, k; DWORD i, j, n = 0, one = 1, v = 0, t, c = 4;
    if (!add) {
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_ALL_ACCESS, &k) != ERROR_SUCCESS) return;
        if (RegQueryValueExA(k, "TimeZonesAdded", NULL, &t, (BYTE *)&v, &c) == ERROR_SUCCESS && v == 1) {
            RegDeleteKeyA(HKEY_LOCAL_MACHINE, TZNT);          /* Windows 98 deletes the subkeys with it */
            RegDeleteValueA(k, "TimeZonesAdded"); LOG("  NT time zone list removed\n");
        }
        RegCloseKey(k); return;
    }
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, TZNT, 0, KEY_READ, &b) == ERROR_SUCCESS) { RegCloseKey(b); return; }
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, TZ98, 0, KEY_READ, &a) != ERROR_SUCCESS) return;
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, TZNT, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &b, NULL) != ERROR_SUCCESS) { RegCloseKey(a); return; }
    for (i = 0;; i++) {
        char nm[256], vn[256]; BYTE d[1024]; DWORD l = sizeof(nm), vl, dl;
        if (RegEnumKeyExA(a, i, nm, &l, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
        if (RegOpenKeyExA(a, nm, 0, KEY_READ, &x) != ERROR_SUCCESS) continue;
        if (RegCreateKeyExA(b, nm, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &y, NULL) == ERROR_SUCCESS) {
            for (j = 0;; j++) {
                vl = sizeof(vn); dl = sizeof(d);
                if (RegEnumValueA(x, j, vn, &vl, NULL, &t, d, &dl) != ERROR_SUCCESS) break;
                RegSetValueExA(y, vn, 0, t, d, dl);
            }
            RegCloseKey(y); n++;
        }
        RegCloseKey(x);
    }
    RegCloseKey(b); RegCloseKey(a);
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == ERROR_SUCCESS) {
        RegSetValueExA(k, "TimeZonesAdded", 0, REG_DWORD, (const BYTE *)&one, 4); RegCloseKey(k); }
    LOG("  %lu time zones copied to the Windows NT list\n", n);
}
int main(int argc, char **argv)
{
    BOOL uninstall = argc > 1 && (!stricmp(argv[1], "/u") || !stricmp(argv[1], "-u"));
    BOOL finish = argc > 1 && (!stricmp(argv[1], "/finish") || !stricmp(argv[1], "-finish"));
    g_probe = argc > 1 && (!stricmp(argv[1], "/probe") || !stricmp(argv[1], "-probe"));
    char path[MAX_PATH], *slash;
    DWORD type, size = sizeof(g_kexdir);
    HKEY k;

    GetModuleFileNameA(NULL, g_srcdir, sizeof(g_srcdir));
    if ((slash = strrchr(g_srcdir, '\\'))) *slash = 0;
    join(path, g_srcdir, "kexsetup.log");
    g_log = fopen(path, "a");
    GetSystemDirectoryA(g_sysdir, sizeof(g_sysdir));
    LOG("KernelEx-NG setup, build %d (%s)\n", KEXNG_BUILD, finish ? "finish" : uninstall ? "uninstall" : "install");

    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx", 0, KEY_READ, &k) != ERROR_SUCCESS
            || RegQueryValueExA(k, "InstallDir", NULL, &type, (BYTE *)g_kexdir, &size) != ERROR_SUCCESS
            || type != REG_SZ) {
        ERR("KernelEx is not installed (HKLM\\Software\\KernelEx\\InstallDir missing). Install KernelEx first.\n");
        goto done;
    }
    RegCloseKey(k);
    join(path, g_kexdir, "core.ini");
    LOG("KernelEx dir: %s\n", g_kexdir);
    if (GetFileAttributesA(path) == 0xFFFFFFFF) { ERR("%s not found\n", path); goto done; }

    if (finish) {                             /* RunOnce after a restart: no further steps, no prompt */
        finish_pending();
        if (g_log) fclose(g_log);
        return g_err;
    }

    if (!uninstall) {
        char src[MAX_PATH];
        srcfile(src, "kexnt.dll");
        if (GetFileAttributesA(src) == 0xFFFFFFFF) { ERR("kexnt.dll not found next to kexsetup.exe\n"); goto done; }
        join(path, g_kexdir, "KEXNT.DLL");
        install_file(src, path);
        if (g_err) goto done;                 /* don't point core.ini at a DLL that isn't there */
        known_dll(TRUE); taskmon_apps(TRUE); xul_rule(TRUE); wpf_software(TRUE); loader_boot(TRUE); disc_rules(TRUE); nt_csd(TRUE); nt_curtype(TRUE); nls_casing(TRUE); nt_data_dll(TRUE, "PIDGEN.DLL"); nt_data_dll(TRUE, "HAL.DLL"); nt_data_dll(TRUE, "MSFTEDIT.DLL"); wbem_mofcomp(TRUE); shared_mscoree(TRUE); office_preview(); msxml3_note();
        read_old_list();
        apisets_install();
        stubs_install();
        win10_install();
        wic_install();
        timezones(TRUE);
        edit_core_ini(TRUE);
        srcfile(src, "kexver.dll");
        join(path, g_kexdir, "KEXVER.DLL");
        if (GetFileAttributesA(src) == 0xFFFFFFFF) ERR("kexver.dll not found next to kexsetup.exe\n");
        else { install_file(src, path); profiles(TRUE); }
        srcfile(src, "kexalias.vxd");            /* second views of shared memory (shm_ext.c) */
        join(path, g_kexdir, "KEXALIAS.VXD");
        if (GetFileAttributesA(src) == 0xFFFFFFFF) LOG("  kexalias.vxd not next to kexsetup.exe - skipped\n");
        else install_file(src, path);
        srcfile(src, "kxsbx.vxd");                  /* M5 sandbox layer 3 (sbxvxd_ext.c; used only with KexNG\\SandboxEnforce=1) */
        join(path, g_kexdir, "KXSBX.VXD");
        if (GetFileAttributesA(src) == 0xFFFFFFFF) LOG("  kxsbx.vxd not next to kexsetup.exe - skipped\n");
        else install_file(src, path);
        srcfile(src, "kexaudio.dll");               /* Core Audio over waveOut (build 39) */
        join(path, g_sysdir, "KEXAUDIO.DLL");
        if (GetFileAttributesA(src) == 0xFFFFFFFF) LOG("  kexaudio.dll not next to kexsetup.exe - skipped\n");
        else { install_file(src, path); audio_register(TRUE, path); }
        srcfile(src, "kexoledb.dll");               /* build 217: OLE DB 2.5 between processes (Office's Clip Organizer) */
        join(path, g_sysdir, "KEXOLEDB.DLL");
        if (GetFileAttributesA(src) == 0xFFFFFFFF) LOG("  kexoledb.dll not next to kexsetup.exe - skipped\n");
        else { install_file(src, path); oledbps_register(TRUE, path); }
        srcfile(src, "kexwbrk.dll");                /* build 217: the search box of Outlook 2010 */
        join(path, g_sysdir, "KEXWBRK.DLL");
        if (GetFileAttributesA(src) == 0xFFFFFFFF) LOG("  kexwbrk.dll not next to kexsetup.exe - skipped\n");
        else { install_file(src, path); wbrk_register(TRUE, path); }
        srcfile(src, "kexschan.dll");               /* build 184: TLS 1.2/1.3 security package for modern programs (sspi_ext.c) */
        join(path, g_sysdir, "KEXSCHAN.DLL");
        if (GetFileAttributesA(src) == 0xFFFFFFFF) LOG("  kexschan.dll not next to kexsetup.exe - skipped\n");
        else install_file(src, path);
        srcfile(src, "kexcpp60.dll");               /* build 214: two MSVCP60 functions for XP's ink component (cpp_pic.c) */
        join(path, g_kexdir, "KEXCPP60.DLL");
        if (GetFileAttributesA(src) != 0xFFFFFFFF) install_file(src, path);
        srcfile(src, "kexmsi.exe");                 /* build 174: double-clicked .msi packages Windows 98 cannot install */
        join(path, g_kexdir, "KEXMSI.EXE");
        if (GetFileAttributesA(src) == 0xFFFFFFFF) LOG("  kexmsi.exe not next to kexsetup.exe - .msi Open verb left alone\n");
        else { install_file(src, path); msi_open_verb(TRUE, path); }
        srcfile(src, "kexswap.exe");                /* programs that replace their own files (Steam's updater; fpath_ext.c) */
        join(path, g_kexdir, "KEXSWAP.EXE");
        if (GetFileAttributesA(src) != 0xFFFFFFFF) install_file(src, path);
        srcfile(src, "kexdisc.exe");                /* settings of programs on a CD stay with that disc (cdrule.h) */
        join(path, g_kexdir, "KEXDISC.EXE");
        if (GetFileAttributesA(src) != 0xFFFFFFFF) install_file(src, path);
        srcfile(src, "kexcmd.exe");                 /* .cmd files a modern program starts (Steam: a game's runtimes) */
        join(path, g_kexdir, "KEXCMD.EXE");
        if (GetFileAttributesA(src) != 0xFFFFFFFF) install_file(src, path);
        /* build 58: KernelEx tab (sheet.dll) with "Report real OS version to websites" for browsers. The
         * KernelEx 4.5.2 original is kept as SHEET.ORG (put back by /u). Explorer holds sheet.dll -> WININIT. */
        srcfile(src, "sheet.dll");
        if (GetFileAttributesA(src) == 0xFFFFFFFF) LOG("  sheet.dll not next to kexsetup.exe - KernelEx tab left as it is\n");
        else {
            char org[MAX_PATH];
            join(path, g_kexdir, "sheet.dll"); join(org, g_kexdir, "SHEET.ORG");
            if (GetFileAttributesA(org) == 0xFFFFFFFF && GetFileAttributesA(path) != 0xFFFFFFFF && !same_content(src, path)) {
                if (CopyFileA(path, org, TRUE)) LOG("  saved    %s (KernelEx's own KernelEx tab)\n", org);
            }
            install_file(src, path);
        }
        /* build 131: KernelEx's psapi.dll + GetModuleInformation / GetMappedFileName (Supermium's XP wrappers import
         * them statically; KernelEx's resolver never extends a DLL outside SYSTEM). Original kept as PSAPI.ORG. */
        srcfile(src, "psapi.dll");
        if (GetFileAttributesA(src) == 0xFFFFFFFF) LOG("  psapi.dll not next to kexsetup.exe - KernelEx's psapi.dll left as it is\n");
        else {
            char org[MAX_PATH];
            join(path, g_kexdir, "psapi.dll"); join(org, g_kexdir, "PSAPI.ORG");
            if (GetFileAttributesA(org) == 0xFFFFFFFF && GetFileAttributesA(path) != 0xFFFFFFFF && !same_content(src, path)) {
                if (CopyFileA(path, org, TRUE)) LOG("  saved    %s (KernelEx's own psapi.dll)\n", org);
            }
            install_file(src, path);
        }
        /* build 140: KernelEx's uxtheme.dll rebuilt: it refused to load dynamically whenever GetVersionEx said 4.x, also in
         * programs KernelEx runs as NT (WPF). Original kept as UXTHEME.ORG. */
        srcfile(src, "uxtheme.dll");
        if (GetFileAttributesA(src) == 0xFFFFFFFF) LOG("  uxtheme.dll not next to kexsetup.exe - KernelEx's uxtheme.dll left as it is\n");
        else {
            char org[MAX_PATH];
            join(path, g_kexdir, "uxtheme.dll"); join(org, g_kexdir, "UXTHEME.ORG");
            if (GetFileAttributesA(org) == 0xFFFFFFFF && GetFileAttributesA(path) != 0xFFFFFFFF && !same_content(src, path)) {
                if (CopyFileA(path, org, TRUE)) LOG("  saved    %s (KernelEx's own uxtheme.dll)\n", org);
            }
            install_file(src, path);
        }
        /* build 144: the same for KernelEx's wtsapi32.dll (.NET 4 WPF calls WTSRegisterSessionNotification).
         * Original kept as WTSAPI32.ORG. */
        srcfile(src, "wtsapi32.dll");
        if (GetFileAttributesA(src) == 0xFFFFFFFF) LOG("  wtsapi32.dll not next to kexsetup.exe - KernelEx's wtsapi32.dll left as it is\n");
        else {
            char org[MAX_PATH];
            join(path, g_kexdir, "wtsapi32.dll"); join(org, g_kexdir, "WTSAPI32.ORG");
            if (GetFileAttributesA(org) == 0xFFFFFFFF && GetFileAttributesA(path) != 0xFFFFFFFF && !same_content(src, path)) {
                if (CopyFileA(path, org, TRUE)) LOG("  saved    %s (KernelEx's own wtsapi32.dll)\n", org);
            }
            install_file(src, path);
        }
        /* build 131: the same for KernelEx's userenv.dll + EnterCriticalPolicySection/LeaveCriticalPolicySection
         * (Google Chrome's standalone setup imports them statically). Original kept as USERENV.ORG. */
        srcfile(src, "userenv.dll");
        if (GetFileAttributesA(src) == 0xFFFFFFFF) LOG("  userenv.dll not next to kexsetup.exe - KernelEx's userenv.dll left as it is\n");
        else {
            char org[MAX_PATH];
            join(path, g_kexdir, "userenv.dll"); join(org, g_kexdir, "USERENV.ORG");
            if (GetFileAttributesA(org) == 0xFFFFFFFF && GetFileAttributesA(path) != 0xFFFFFFFF && !same_content(src, path)) {
                if (CopyFileA(path, org, TRUE)) LOG("  saved    %s (KernelEx's own userenv.dll)\n", org);
            }
            install_file(src, path);
        }
        core_heap(TRUE);
        root_cert(TRUE);
    } else {
        edit_core_ini(FALSE);                 /* first, so KernelEx stops loading kexnt even if a delete fails */
        profiles(FALSE);
        core_heap(FALSE);
        join(path, g_kexdir, "KEXVER.DLL");
        remove_file(path);
        join(path, g_kexdir, "KEXALIAS.VXD");
        if (GetFileAttributesA(path) != 0xFFFFFFFF) remove_file(path);
        join(path, g_kexdir, "KXSBX.VXD");
        if (GetFileAttributesA(path) != 0xFFFFFFFF) remove_file(path);
        known_dll(FALSE); taskmon_apps(FALSE); xul_rule(FALSE); wpf_software(FALSE); root_cert(FALSE); loader_boot(FALSE); disc_rules(FALSE); nt_csd(FALSE); nt_curtype(FALSE); nls_casing(FALSE); nt_data_dll(FALSE, "PIDGEN.DLL"); nt_data_dll(FALSE, "HAL.DLL"); nt_data_dll(FALSE, "MSFTEDIT.DLL"); wbem_mofcomp(FALSE); shared_mscoree(FALSE);
        msi_open_verb(FALSE, NULL);
        join(path, g_kexdir, "KEXCPP60.DLL");
        if (GetFileAttributesA(path) != 0xFFFFFFFF) remove_file(path);
        join(path, g_kexdir, "KEXMSI.EXE");
        if (GetFileAttributesA(path) != 0xFFFFFFFF) remove_file(path);
        join(path, g_kexdir, "KEXSWAP.EXE");
        if (GetFileAttributesA(path) != 0xFFFFFFFF) remove_file(path);
        join(path, g_kexdir, "KEXDISC.EXE");
        if (GetFileAttributesA(path) != 0xFFFFFFFF) remove_file(path);
        audio_register(FALSE, NULL);
        oledbps_register(FALSE, NULL);
        join(path, g_sysdir, "KEXOLEDB.DLL");
        if (GetFileAttributesA(path) != 0xFFFFFFFF) remove_file(path);
        wbrk_register(FALSE, NULL);
        join(path, g_sysdir, "KEXWBRK.DLL");
        if (GetFileAttributesA(path) != 0xFFFFFFFF) remove_file(path);
        join(path, g_sysdir, "KEXAUDIO.DLL");
        if (GetFileAttributesA(path) != 0xFFFFFFFF) remove_file(path);
        join(path, g_sysdir, "KEXSCHAN.DLL");
        if (GetFileAttributesA(path) != 0xFFFFFFFF) remove_file(path);
        apisets_remove();
        timezones(FALSE);
        {   char org[MAX_PATH];                 /* build 58: KernelEx's own KernelEx tab back */
            join(org, g_kexdir, "SHEET.ORG"); join(path, g_kexdir, "sheet.dll");
            if (GetFileAttributesA(org) != 0xFFFFFFFF) install_file(org, path);
        }
        {   char org[MAX_PATH];                 /* build 131: KernelEx's own psapi.dll back */
            join(org, g_kexdir, "PSAPI.ORG"); join(path, g_kexdir, "psapi.dll");
            if (GetFileAttributesA(org) != 0xFFFFFFFF) install_file(org, path);
        }
        {   char org[MAX_PATH];                 /* build 140: KernelEx's own uxtheme.dll back */
            join(org, g_kexdir, "UXTHEME.ORG"); join(path, g_kexdir, "uxtheme.dll");
            if (GetFileAttributesA(org) != 0xFFFFFFFF) install_file(org, path);
        }
        {   char org[MAX_PATH];                 /* build 144: KernelEx's own wtsapi32.dll back */
            join(org, g_kexdir, "WTSAPI32.ORG"); join(path, g_kexdir, "wtsapi32.dll");
            if (GetFileAttributesA(org) != 0xFFFFFFFF) install_file(org, path);
        }
        {   char org[MAX_PATH];                 /* build 131: KernelEx's own userenv.dll back */
            join(org, g_kexdir, "USERENV.ORG"); join(path, g_kexdir, "userenv.dll");
            if (GetFileAttributesA(org) != 0xFFFFFFFF) install_file(org, path);
        }
        join(path, g_kexdir, "KEXNT.DLL");
        remove_file(path);
    }
done:
    LOG(g_err ? "\n%d error(s) - see above. Nothing else needed if you fix them and run again.\n"
              : "\nDone. RESTART WINDOWS now so KernelEx reloads core.ini.\n", g_err);
    if (g_log) fclose(g_log);
    printf("\nPress Enter to close...");
    fflush(stdout);
    getchar();
    return g_err;
}
