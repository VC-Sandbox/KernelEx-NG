/*
 * sndw_ext.c - WINMM's wide-character functions. Windows 98 exports them as empty shells: SetLastError(120), "not supported" (WINMM 4.10.1998, a row of them
 * from +2178h on). KernelEx-NG passed the calls on to those, so a program for NT found the functions and got an error it does not expect: a page switched on
 * Basilisk's WebRTC, its mixer code ignores that mixerGetDevCapsW failed, takes the number of lines from a structure nobody has filled in and called
 * mixerGetLineInfoW 38.9 million times, at 100 % load; the browser did not even close any more (2027-01-01, profile of a user's session; probes/sndw.c).
 * Here: the same functions through the ANSI ones, which work. On failure the counts in the caller's structure are 0 as well.
 * Not here: mciSendCommandW (strings in many different structures), mmioInstallIOProcW, the mciDriver* functions.
 */
#include "kexnt_common.h"
#include <mmsystem.h>

#define A_FN(name, type) static type f; if (!f) f = (type)(void *)kex_sysproc("WINMM.DLL", name)
static void w2a(LPCWSTR w, char *a, int n) { a[0] = 0; if (w && !WideCharToMultiByte(CP_ACP, 0, w, -1, a, n, NULL, NULL)) a[n - 1] = 0; a[n - 1] = 0; }
static void a2w(const char *a, LPWSTR w, int n) { w[0] = 0; if (n > 0 && !MultiByteToWideChar(CP_ACP, 0, a, -1, w, n)) w[n - 1] = 0; }
static void out(void *dst, UINT cb, const void *src, UINT size) { if (cb > size) cb = size; if (dst) CopyMemory(dst, src, cb); }

/* ---- device capabilities: the same layout up to and behind the name ---- */
#define CAPS(fn, TA, TW, copy) \
MMRESULT KEXAPI kex_##fn##W(UINT_PTR id, TW *c, UINT cb) \
{   typedef MMRESULT (WINAPI *T)(UINT_PTR, TA *, UINT); A_FN(#fn "A", T); TA a; TW w; MMRESULT r; \
    if (!f) return MMSYSERR_NODRIVER; \
    ZeroMemory(&a, sizeof(a)); ZeroMemory(&w, sizeof(w)); r = f(id, &a, sizeof(a)); \
    if (r == MMSYSERR_NOERROR && !c) return MMSYSERR_INVALPARAM; \
    if (r == MMSYSERR_NOERROR) { w.wMid = a.wMid; w.wPid = a.wPid; w.vDriverVersion = a.vDriverVersion; a2w(a.szPname, w.szPname, MAXPNAMELEN); copy; } \
    if (c && !IsBadWritePtr(c, cb < sizeof(w) ? cb : sizeof(w))) out(c, cb, &w, sizeof(w)); \
    return r; }
CAPS(waveOutGetDevCaps, WAVEOUTCAPSA, WAVEOUTCAPSW, (w.dwFormats = a.dwFormats, w.wChannels = a.wChannels, w.dwSupport = a.dwSupport))
CAPS(waveInGetDevCaps, WAVEINCAPSA, WAVEINCAPSW, (w.dwFormats = a.dwFormats, w.wChannels = a.wChannels))
CAPS(midiOutGetDevCaps, MIDIOUTCAPSA, MIDIOUTCAPSW, (w.wTechnology = a.wTechnology, w.wVoices = a.wVoices, w.wNotes = a.wNotes, w.wChannelMask = a.wChannelMask, w.dwSupport = a.dwSupport))
CAPS(midiInGetDevCaps, MIDIINCAPSA, MIDIINCAPSW, (w.dwSupport = a.dwSupport))
CAPS(auxGetDevCaps, AUXCAPSA, AUXCAPSW, (w.wTechnology = a.wTechnology, w.dwSupport = a.dwSupport))
CAPS(mixerGetDevCaps, MIXERCAPSA, MIXERCAPSW, (w.fdwSupport = a.fdwSupport, w.cDestinations = a.cDestinations))

MMRESULT KEXAPI kex_joyGetDevCapsW(UINT_PTR id, JOYCAPSW *c, UINT cb)
{
    typedef MMRESULT (WINAPI *T)(UINT_PTR, JOYCAPSA *, UINT); A_FN("joyGetDevCapsA", T); JOYCAPSA a; JOYCAPSW w; MMRESULT r;
    if (!f) return MMSYSERR_NODRIVER;
    ZeroMemory(&a, sizeof(a)); ZeroMemory(&w, sizeof(w)); r = f(id, &a, sizeof(a));
    if (r == JOYERR_NOERROR) {
        if (!c) return MMSYSERR_INVALPARAM;
        w.wMid = a.wMid; w.wPid = a.wPid; a2w(a.szPname, w.szPname, MAXPNAMELEN);
        CopyMemory(&w.wXmin, &a.wXmin, (BYTE *)&a.szRegKey - (BYTE *)&a.wXmin);           /* numbers only, the same in both */
        a2w(a.szRegKey, w.szRegKey, MAXPNAMELEN); a2w(a.szOEMVxD, w.szOEMVxD, MAX_JOYSTICKOEMVXDNAME);
    }
    if (c && !IsBadWritePtr(c, cb < sizeof(w) ? cb : sizeof(w))) out(c, cb, &w, sizeof(w));
    return r;
}

/* ---- error texts ---- */
#define ETEXT(fn) \
MMRESULT KEXAPI kex_##fn##W(MMRESULT e, LPWSTR t, UINT n) \
{   typedef MMRESULT (WINAPI *T)(MMRESULT, LPSTR, UINT); A_FN(#fn "A", T); char a[MAXERRORLENGTH + 1]; MMRESULT r; \
    if (!f || !t || !n) return MMSYSERR_INVALPARAM; \
    a[0] = 0; r = f(e, a, sizeof(a)); a2w(a, t, (int)n); return r; }
ETEXT(waveOutGetErrorText) ETEXT(waveInGetErrorText) ETEXT(midiOutGetErrorText) ETEXT(midiInGetErrorText)
BOOL KEXAPI kex_mciGetErrorStringW(MCIERROR e, LPWSTR t, UINT n)
{   typedef BOOL (WINAPI *T)(MCIERROR, LPSTR, UINT); A_FN("mciGetErrorStringA", T); char a[MAXERRORLENGTH + 1]; BOOL r;
    if (!f || !t || !n) return FALSE;
    a[0] = 0; r = f(e, a, sizeof(a)); a2w(a, t, (int)n); return r; }

/* ---- mixer ---- */
static void line_a2w(const MIXERLINEA *a, MIXERLINEW *w)           /* cbStruct stays */
{
    CopyMemory(&w->dwDestination, &a->dwDestination, (BYTE *)a->szShortName - (BYTE *)&a->dwDestination);
    a2w(a->szShortName, w->szShortName, MIXER_SHORT_NAME_CHARS); a2w(a->szName, w->szName, MIXER_LONG_NAME_CHARS);
    w->Target.dwType = a->Target.dwType; w->Target.dwDeviceID = a->Target.dwDeviceID; w->Target.wMid = a->Target.wMid; w->Target.wPid = a->Target.wPid;
    w->Target.vDriverVersion = a->Target.vDriverVersion; a2w(a->Target.szPname, w->Target.szPname, MAXPNAMELEN);
}
MMRESULT KEXAPI kex_mixerGetLineInfoW(HMIXEROBJ h, MIXERLINEW *l, DWORD fl)
{
    typedef MMRESULT (WINAPI *T)(HMIXEROBJ, MIXERLINEA *, DWORD); A_FN("mixerGetLineInfoA", T); MIXERLINEA a; MMRESULT r;
    if (!f) return MMSYSERR_NODRIVER;
    if (!l || IsBadWritePtr(l, sizeof(*l)) || l->cbStruct != sizeof(*l)) return MMSYSERR_INVALPARAM;
    ZeroMemory(&a, sizeof(a)); a.cbStruct = sizeof(a);
    a.dwDestination = l->dwDestination; a.dwSource = l->dwSource; a.dwLineID = l->dwLineID; a.dwComponentType = l->dwComponentType;
    if ((fl & MIXER_GETLINEINFOF_QUERYMASK) == MIXER_GETLINEINFOF_TARGETTYPE) {
        a.Target.dwType = l->Target.dwType; a.Target.wMid = l->Target.wMid; a.Target.wPid = l->Target.wPid; a.Target.vDriverVersion = l->Target.vDriverVersion;
        w2a(l->Target.szPname, a.Target.szPname, MAXPNAMELEN);
    }
    r = f(h, &a, fl);
    if (r == MMSYSERR_NOERROR) line_a2w(&a, l); else l->cConnections = l->cControls = l->cChannels = 0;
    return r;
}
MMRESULT KEXAPI kex_mixerGetLineControlsW(HMIXEROBJ h, MIXERLINECONTROLSW *c, DWORD fl)
{
    typedef MMRESULT (WINAPI *T)(HMIXEROBJ, MIXERLINECONTROLSA *, DWORD); A_FN("mixerGetLineControlsA", T); MIXERLINECONTROLSA a; MIXERCONTROLA *m; MMRESULT r; DWORD i, n;
    if (!f) return MMSYSERR_NODRIVER;
    if (!c || IsBadWritePtr(c, sizeof(*c)) || c->cbStruct != sizeof(*c) || c->cbmxctrl < sizeof(MIXERCONTROLW)) return MMSYSERR_INVALPARAM;
    n = (fl & MIXER_GETLINECONTROLSF_QUERYMASK) == MIXER_GETLINECONTROLSF_ALL ? c->cControls : 1;
    if (!n || n > 0x1000 || !c->pamxctrl || IsBadWritePtr(c->pamxctrl, n * c->cbmxctrl)) return MMSYSERR_INVALPARAM;
    if (!(m = (MIXERCONTROLA *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n * sizeof(*m)))) return MMSYSERR_NOMEM;
    ZeroMemory(&a, sizeof(a)); a.cbStruct = sizeof(a); a.dwLineID = c->dwLineID; a.dwControlID = c->dwControlID; a.cControls = c->cControls; a.cbmxctrl = sizeof(*m); a.pamxctrl = m;
    r = f(h, &a, fl);
    if (r == MMSYSERR_NOERROR) {
        c->dwLineID = a.dwLineID; c->cControls = a.cControls;
        for (i = 0; i < n; i++) {
            MIXERCONTROLW *w = (MIXERCONTROLW *)((BYTE *)c->pamxctrl + i * c->cbmxctrl);
            w->cbStruct = sizeof(*w); w->dwControlID = m[i].dwControlID; w->dwControlType = m[i].dwControlType; w->fdwControl = m[i].fdwControl; w->cMultipleItems = m[i].cMultipleItems;
            a2w(m[i].szShortName, w->szShortName, MIXER_SHORT_NAME_CHARS); a2w(m[i].szName, w->szName, MIXER_LONG_NAME_CHARS);
            CopyMemory(&w->Bounds, &m[i].Bounds, sizeof(w->Bounds)); CopyMemory(&w->Metrics, &m[i].Metrics, sizeof(w->Metrics));
        }
    }
    HeapFree(GetProcessHeap(), 0, m);
    return r;
}
MMRESULT KEXAPI kex_mixerGetControlDetailsW(HMIXEROBJ h, MIXERCONTROLDETAILS *c, DWORD fl)
{
    typedef MMRESULT (WINAPI *T)(HMIXEROBJ, MIXERCONTROLDETAILS *, DWORD); A_FN("mixerGetControlDetailsA", T); MIXERCONTROLDETAILS a; MIXERCONTROLDETAILS_LISTTEXTA *m; MMRESULT r; DWORD i, n;
    if (!f) return MMSYSERR_NODRIVER;
    if ((fl & MIXER_GETCONTROLDETAILSF_QUERYMASK) != MIXER_GETCONTROLDETAILSF_LISTTEXT) return f(h, c, fl);      /* numbers only */
    if (!c || IsBadWritePtr(c, sizeof(*c)) || c->cbStruct != sizeof(*c) || c->cbDetails != sizeof(MIXERCONTROLDETAILS_LISTTEXTW)) return MMSYSERR_INVALPARAM;
    n = (c->cChannels ? c->cChannels : 1) * c->cMultipleItems;
    if (!n || n > 0x1000 || !c->paDetails || IsBadWritePtr(c->paDetails, n * c->cbDetails)) return MMSYSERR_INVALPARAM;
    if (!(m = (MIXERCONTROLDETAILS_LISTTEXTA *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n * sizeof(*m)))) return MMSYSERR_NOMEM;
    a = *c; a.cbDetails = sizeof(*m); a.paDetails = m;
    r = f(h, &a, fl);
    if (r == MMSYSERR_NOERROR) for (i = 0; i < n; i++) {
        MIXERCONTROLDETAILS_LISTTEXTW *w = (MIXERCONTROLDETAILS_LISTTEXTW *)c->paDetails + i;
        w->dwParam1 = m[i].dwParam1; w->dwParam2 = m[i].dwParam2; a2w(m[i].szName, w->szName, MIXER_LONG_NAME_CHARS);
    }
    HeapFree(GetProcessHeap(), 0, m);
    return r;
}

/* ---- sounds, MCI strings, files ---- */
BOOL KEXAPI kex_PlaySoundW(LPCWSTR s, HMODULE mod, DWORD fl)
{
    typedef BOOL (WINAPI *T)(LPCSTR, HMODULE, DWORD); A_FN("PlaySoundA", T); char a[MAX_PATH];
    if (!f) return FALSE;
    if (!s || (fl & SND_MEMORY) || (((fl & SND_RESOURCE) == SND_RESOURCE || (fl & SND_ALIAS_ID) == SND_ALIAS_ID) && !HIWORD((DWORD)(ULONG_PTR)s))) return f((LPCSTR)s, mod, fl);
    w2a(s, a, sizeof(a)); return f(a, mod, fl);
}
BOOL KEXAPI kex_sndPlaySoundW(LPCWSTR s, UINT fl)
{
    typedef BOOL (WINAPI *T)(LPCSTR, UINT); A_FN("sndPlaySoundA", T); char a[MAX_PATH];
    if (!f) return FALSE;
    if (!s || (fl & SND_MEMORY)) return f((LPCSTR)s, fl);
    w2a(s, a, sizeof(a)); return f(a, fl);
}
MCIERROR KEXAPI kex_mciSendStringW(LPCWSTR cmd, LPWSTR ret, UINT n, HWND cb)
{
    typedef MCIERROR (WINAPI *T)(LPCSTR, LPSTR, UINT, HWND); A_FN("mciSendStringA", T); char *a, *b = NULL; int la; MCIERROR r;
    if (!f || !cmd) return MCIERR_MISSING_COMMAND_STRING;
    if (n > 0xFFFF) n = 0xFFFF;                                                              /* 16-bit underneath */
    la = WideCharToMultiByte(CP_ACP, 0, cmd, -1, NULL, 0, NULL, NULL);
    if (!(a = (char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, la + 1)) || (ret && n && !(b = (char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n + 1)))) { if (a) HeapFree(GetProcessHeap(), 0, a); return MCIERR_OUT_OF_MEMORY; }
    WideCharToMultiByte(CP_ACP, 0, cmd, -1, a, la, NULL, NULL);
    r = f(a, b, b ? n : 0, cb);
    if (b) { a2w(b, ret, (int)n); HeapFree(GetProcessHeap(), 0, b); }
    HeapFree(GetProcessHeap(), 0, a);
    return r;
}
MCIDEVICEID KEXAPI kex_mciGetDeviceIDW(LPCWSTR d) { typedef MCIDEVICEID (WINAPI *T)(LPCSTR); A_FN("mciGetDeviceIDA", T); char a[MAX_PATH]; if (!f || !d) return 0; w2a(d, a, sizeof(a)); return f(a); }
MCIDEVICEID KEXAPI kex_mciGetDeviceIDFromElementIDW(DWORD e, LPCWSTR t) { typedef MCIDEVICEID (WINAPI *T)(DWORD, LPCSTR); A_FN("mciGetDeviceIDFromElementIDA", T); char a[MAX_PATH]; if (!f || !t) return 0; w2a(t, a, sizeof(a)); return f(e, a); }
HMMIO KEXAPI kex_mmioOpenW(LPWSTR name, LPMMIOINFO i, DWORD fl)
{
    typedef HMMIO (WINAPI *T)(LPSTR, LPMMIOINFO, DWORD); A_FN("mmioOpenA", T); char a[MAX_PATH]; HMMIO r;
    if (!f) return NULL;
    if (!name) return f(NULL, i, fl);
    w2a(name, a, sizeof(a)); r = f(a, i, fl);
    if (r && (fl & (MMIO_PARSE | MMIO_GETTEMP))) a2w(a, name, 128);                          /* the documented size of the caller's buffer */
    return r;
}
MMRESULT KEXAPI kex_mmioRenameW(LPCWSTR o, LPCWSTR n, LPCMMIOINFO i, DWORD fl) { typedef MMRESULT (WINAPI *T)(LPCSTR, LPCSTR, LPCMMIOINFO, DWORD); A_FN("mmioRenameA", T); char a[MAX_PATH], b[MAX_PATH]; if (!f || !o || !n) return MMSYSERR_INVALPARAM; w2a(o, a, sizeof(a)); w2a(n, b, sizeof(b)); return f(a, b, i, fl); }
FOURCC KEXAPI kex_mmioStringToFOURCCW(LPCWSTR s, UINT fl) { typedef FOURCC (WINAPI *T)(LPCSTR, UINT); A_FN("mmioStringToFOURCCA", T); char a[16]; if (!f || !s) return 0; w2a(s, a, sizeof(a)); return f(a, fl); }
