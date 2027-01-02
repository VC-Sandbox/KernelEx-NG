/* sndw.c - SNDW.EXE out: WINMM's wide-character functions against the ANSI ones (sndw_ext.c), and what Basilisk's WebRTC mixer code does with them: it does not
 * look at errors, so the counts must be right (or 0) in any case. Subsystem 6. */
#include <windows.h>
#include <mmsystem.h>
#include <stdio.h>
#include <string.h>
static FILE *o; static int bad, n;
static int same(const char *a, const WCHAR *w) { char b[300]; WideCharToMultiByte(CP_ACP, 0, w, -1, b, 300, 0, 0); return !strcmp(a, b); }
static void T(int ok, const char *w) { n++; if (!ok) bad++; fprintf(o, "%s %s\n", ok ? "ok  " : "FAIL", w); fflush(o); }
#define CAP(fn, num, ST, what) { ST##A a; ST##W w; UINT i, c = num(); char t[120]; for (i = 0; i <= c; i++) { MMRESULT x, y; memset(&a, 0, sizeof a); memset(&w, 0xEE, sizeof w); x = fn##A(i, &a, sizeof a); y = fn##W(i, &w, sizeof w); \
    sprintf(t, "%s %u of %u: %u / %u '%.40s'", #fn, i, c, x, y, a.szPname); T(x == y && (x ? 1 : same(a.szPname, w.szPname) && a.wPid == w.wPid && what), t); } }
int main(int c, char **v)
{
    UINT d, nm = mixerGetNumDevs(); char t[200]; o = fopen(v[1], "w"); fprintf(o, "mixers %u, wave out %u, in %u, midi out %u\n", nm, waveOutGetNumDevs(), waveInGetNumDevs(), midiOutGetNumDevs());
    CAP(waveOutGetDevCaps, waveOutGetNumDevs, WAVEOUTCAPS, a.dwFormats == w.dwFormats && a.dwSupport == w.dwSupport && a.wChannels == w.wChannels)
    CAP(waveInGetDevCaps, waveInGetNumDevs, WAVEINCAPS, a.dwFormats == w.dwFormats) CAP(midiOutGetDevCaps, midiOutGetNumDevs, MIDIOUTCAPS, a.wVoices == w.wVoices && a.dwSupport == w.dwSupport)
    CAP(midiInGetDevCaps, midiInGetNumDevs, MIDIINCAPS, 1) CAP(auxGetDevCaps, auxGetNumDevs, AUXCAPS, a.dwSupport == w.dwSupport) CAP(mixerGetDevCaps, mixerGetNumDevs, MIXERCAPS, a.cDestinations == w.cDestinations)
    { char a[200]; WCHAR w[200]; waveOutGetErrorTextA(5, a, 200); T(waveOutGetErrorTextW(5, w, 200) == 0 && same(a, w) && a[0], a); mciGetErrorStringA(261, a, 200); T(mciGetErrorStringW(261, w, 200) && same(a, w), a);
      mciSendStringA("sysinfo waveaudio quantity", a, 200, 0); T(mciSendStringW(L"sysinfo waveaudio quantity", w, 200, 0) == 0 && same(a, w), "mciSendStringW"); T(mmioStringToFOURCCW(L"wave", 0) == mmioStringToFOURCCA("wave", 0), "mmioStringToFOURCCW");
      { HMMIO h; GetWindowsDirectoryW(w, 100); lstrcatW(w, L"\\MEDIA\\DING.WAV"); h = mmioOpenW(w, 0, MMIO_READ); T(h != 0, "mmioOpenW"); if (h) mmioClose(h, 0); T(PlaySoundW(w, 0, SND_FILENAME | SND_ASYNC | SND_NODEFAULT) == PlaySoundA("C:\\WINDOWS\\MEDIA\\DING.WAV", 0, SND_FILENAME | SND_ASYNC | SND_NODEFAULT), "PlaySoundW"); } }
    for (d = 0; d < nm; d++) {                                   /* all lines, sources and controls */
        MIXERCAPSA cp; DWORD i, s; mixerGetDevCapsA(d, &cp, sizeof cp);
        for (i = 0; i < cp.cDestinations; i++) for (s = 0; ; s++) {
            static MIXERCONTROLA ca[64]; static MIXERCONTROLW cw[64]; MIXERLINEA a; MIXERLINEW w; MIXERLINECONTROLSA la; MIXERLINECONTROLSW lw; MMRESULT x, y; DWORD k, nc, f = s ? MIXER_GETLINEINFOF_SOURCE : MIXER_GETLINEINFOF_DESTINATION; int ok;
            memset(&a, 0, sizeof a); memset(&w, 0, sizeof w); a.cbStruct = sizeof a; w.cbStruct = sizeof w; a.dwDestination = w.dwDestination = i; if (s) a.dwSource = w.dwSource = s - 1;
            x = mixerGetLineInfoA((HMIXEROBJ)(UINT_PTR)d, &a, f); y = mixerGetLineInfoW((HMIXEROBJ)(UINT_PTR)d, &w, f); if (s && x) break; nc = a.cControls;
            sprintf(t, "line %lu/%lu: %u / %u '%s', %lu connections, %lu controls", i, s, x, y, a.szName, a.cConnections, nc);
            T(x == y && w.cbStruct == sizeof w && a.dwLineID == w.dwLineID && a.cConnections == w.cConnections && nc == w.cControls && a.dwComponentType == w.dwComponentType && same(a.szName, w.szName) && same(a.szShortName, w.szShortName) && same(a.Target.szPname, w.Target.szPname), t); if (x) break;
            if (!nc || nc > 64) continue;
            memset(&la, 0, sizeof la); memset(&lw, 0, sizeof lw); la.cbStruct = sizeof la; lw.cbStruct = sizeof lw; la.dwLineID = lw.dwLineID = a.dwLineID; la.cControls = lw.cControls = nc; la.cbmxctrl = sizeof *ca; lw.cbmxctrl = sizeof *cw; la.pamxctrl = ca; lw.pamxctrl = cw;
            x = mixerGetLineControlsA((HMIXEROBJ)(UINT_PTR)d, &la, 0); y = mixerGetLineControlsW((HMIXEROBJ)(UINT_PTR)d, &lw, 0);
            for (ok = x == y, k = 0; k < nc && !x; k++) ok = ok && ca[k].dwControlID == cw[k].dwControlID && ca[k].dwControlType == cw[k].dwControlType && same(ca[k].szName, cw[k].szName) && !memcmp(&ca[k].Bounds, &cw[k].Bounds, sizeof ca[k].Bounds) && cw[k].cbStruct == sizeof *cw;
            sprintf(t, "   its controls: %u / %u, first '%s'", x, y, ca[0].szName); T(ok, t);
            if (!x) { MIXERCONTROLDETAILS md; DWORD va[16], vw[16]; memset(&md, 0, sizeof md); md.cbStruct = sizeof md; md.dwControlID = ca[0].dwControlID; md.cChannels = 1; md.cMultipleItems = 0; md.cbDetails = 4; md.paDetails = va; x = mixerGetControlDetailsA((HMIXEROBJ)(UINT_PTR)d, &md, 0); md.paDetails = vw; y = mixerGetControlDetailsW((HMIXEROBJ)(UINT_PTR)d, &md, 0); T(x == y && (x || va[0] == vw[0]), "   a value"); }
        } }
    {   /* Basilisk: capabilities and lines on a stack full of junk, errors ignored */
        MIXERCAPSW cp; MIXERLINEW w; DWORD i, s, calls = 0; memset(&cp, 0x7F, sizeof cp); mixerGetDevCapsW(0, &cp, sizeof cp);
        for (i = 0; i < cp.cDestinations && calls < 100000; i++) { memset(&w, 0x7F, sizeof w); w.cbStruct = sizeof w; w.dwDestination = i; mixerGetLineInfoW(0, &w, 0); calls++; for (s = 0; s < w.cConnections && calls < 100000; s++) { MIXERLINEW q; q.cbStruct = sizeof q; q.dwDestination = i; q.dwSource = s; mixerGetLineInfoW(0, &q, MIXER_GETLINEINFOF_SOURCE); calls++; } }
        sprintf(t, "the browser's loop: %lu calls", calls); T(calls < 1000, t); }
    fprintf(o, "%d tests, %d failed\n", n, bad); fclose(o); return bad;
}
