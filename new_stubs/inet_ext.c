/*
 * inet_ext.c - KernelEx-NG build 168: WININET's cookie "Ex" functions on Windows 98 SE.
 *
 * Measured (clean Windows 98 SE + build 167, JRE 8u513 silent install): the MSI custom action installexe ran
 * "C:\Program Files\Java\jre1.8.0_513\installer.exe", which loads bin\deploy.dll; Windows 98 refused it: "The
 * DEPLOY.DLL file is linked to missing export WININET.DLL:InternetSetCookieExW" (KEXCRASH_installer.LOG, error 31),
 * installer.exe exited 61014, the MSI reported error 1722 and rolled back (1603). Windows 98 SE ships Internet
 * Explorer 5's WININET: InternetGet/SetCookieA/W exist, the Ex forms (Internet Explorer 6 and later) do not.
 * deploy.dll imports InternetSetCookieExW and InternetGetCookieExW (all its other WININET imports exist).
 *
 * What: the Ex forms on top of the plain ones. dwFlags (INTERNET_COOKIE_THIRD_PARTY, _HTTPONLY, ...) and the
 * P3P header have no equivalent in Internet Explorer 5's cookie store and are not applied: the cookie is stored as
 * with InternetSetCookie; the result is COOKIE_STATE_ACCEPT (1) when stored, COOKIE_STATE_UNKNOWN (0) on failure,
 * as documented. When the system WININET has the Ex form itself (Internet Explorer 6 installed), that one is used
 * (unless the lookup came back as this very function through KernelEx's resolver).
 */
#include "kexnt_common.h"

typedef BOOL (WINAPI *T_SETW)(LPCWSTR, LPCWSTR, LPCWSTR);
typedef BOOL (WINAPI *T_SETA)(LPCSTR, LPCSTR, LPCSTR);
typedef DWORD (WINAPI *T_SETEXW)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, DWORD_PTR);
typedef DWORD (WINAPI *T_SETEXA)(LPCSTR, LPCSTR, LPCSTR, DWORD, DWORD_PTR);
typedef BOOL (WINAPI *T_GETW)(LPCWSTR, LPCWSTR, LPWSTR, LPDWORD);
typedef BOOL (WINAPI *T_GETA)(LPCSTR, LPCSTR, LPSTR, LPDWORD);
typedef BOOL (WINAPI *T_GETEXW)(LPCWSTR, LPCWSTR, LPWSTR, LPDWORD, DWORD, LPVOID);
typedef BOOL (WINAPI *T_GETEXA)(LPCSTR, LPCSTR, LPSTR, LPDWORD, DWORD, LPVOID);

#define WININET "WININET.DLL"

DWORD KEXAPI kex_InternetSetCookieExW(LPCWSTR url, LPCWSTR name, LPCWSTR data, DWORD flags, DWORD_PTR reserved)
{
    T_SETEXW ex = (T_SETEXW)(void *)kex_sysproc(WININET, "InternetSetCookieExW"); T_SETW p;
    if (ex && (void *)ex != (void *)kex_InternetSetCookieExW) return ex(url, name, data, flags, reserved);
    p = (T_SETW)(void *)kex_sysproc(WININET, "InternetSetCookieW");
    if (!p) { SetLastError(ERROR_PROC_NOT_FOUND); return 0; }
    return p(url, name, data) ? 1 : 0;
}
DWORD KEXAPI kex_InternetSetCookieExA(LPCSTR url, LPCSTR name, LPCSTR data, DWORD flags, DWORD_PTR reserved)
{
    T_SETEXA ex = (T_SETEXA)(void *)kex_sysproc(WININET, "InternetSetCookieExA"); T_SETA p;
    if (ex && (void *)ex != (void *)kex_InternetSetCookieExA) return ex(url, name, data, flags, reserved);
    p = (T_SETA)(void *)kex_sysproc(WININET, "InternetSetCookieA");
    if (!p) { SetLastError(ERROR_PROC_NOT_FOUND); return 0; }
    return p(url, name, data) ? 1 : 0;
}
BOOL KEXAPI kex_InternetGetCookieExW(LPCWSTR url, LPCWSTR name, LPWSTR data, LPDWORD size, DWORD flags, LPVOID reserved)
{
    T_GETEXW ex = (T_GETEXW)(void *)kex_sysproc(WININET, "InternetGetCookieExW"); T_GETW p;
    if (ex && (void *)ex != (void *)kex_InternetGetCookieExW) return ex(url, name, data, size, flags, reserved);
    p = (T_GETW)(void *)kex_sysproc(WININET, "InternetGetCookieW");
    if (!p) { SetLastError(ERROR_PROC_NOT_FOUND); return FALSE; }
    return p(url, name, data, size);
}
BOOL KEXAPI kex_InternetGetCookieExA(LPCSTR url, LPCSTR name, LPSTR data, LPDWORD size, DWORD flags, LPVOID reserved)
{
    T_GETEXA ex = (T_GETEXA)(void *)kex_sysproc(WININET, "InternetGetCookieExA"); T_GETA p;
    if (ex && (void *)ex != (void *)kex_InternetGetCookieExA) return ex(url, name, data, size, flags, reserved);
    p = (T_GETA)(void *)kex_sysproc(WININET, "InternetGetCookieA");
    if (!p) { SetLastError(ERROR_PROC_NOT_FOUND); return FALSE; }
    return p(url, name, data, size);
}
