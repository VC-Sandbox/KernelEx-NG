/* wrate.c - WRATE.EXE <out> [secs]: how fast does the waveOut device take PCM, by block size and queue depth?
 * For each case: open waveOut (device 0 with WAVE_FORMAT_DIRECT, or WAVE_MAPPER), 16-bit stereo, CALLBACK_EVENT;
 * keep NQ blocks of B ms queued (refilled as soon as one is done) for <secs> seconds of wall time; report frames the
 * device returned per wall second, the waveOutGetPosition rate, and how often the queue ran empty.
 * Plays silence. Windows 4.0 program: kexnt stays out, this is plain Windows 98 + the sound driver. */
#include <windows.h>
#include <mmsystem.h>
#include <stdio.h>
#include <stdlib.h>

static FILE *o; static int g_gran; static int g_trace; static DWORD tr[64]; static int ntr;
static void run(UINT dev, DWORD flags, DWORD rate, DWORD bms, int nq, DWORD secs)
{
    WAVEFORMATEX f; HWAVEOUT wo; HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL); MMRESULT r;
    WAVEHDR h[32]; BYTE *buf[32]; DWORD frames = rate * bms / 1000, i, t0, t1, done = 0, empty = 0, wakes = 0;
    DWORD pos0 = 0, pos1 = 0, done0 = 0, tw = 0; MMTIME mt; BOOL warm = FALSE;
    f.wFormatTag = WAVE_FORMAT_PCM; f.nChannels = 2; f.wBitsPerSample = 16; f.cbSize = 0;
    f.nSamplesPerSec = rate; f.nBlockAlign = 4; f.nAvgBytesPerSec = rate * 4;
    r = waveOutOpen(&wo, dev, &f, (DWORD_PTR)ev, 0, CALLBACK_EVENT | flags);
    if (r) { fprintf(o, "%-6s %5lu Hz %3lu ms x%-2d open failed %u\n", dev == WAVE_MAPPER ? "mapper" : "dev0", rate, bms, nq, r); fflush(o); CloseHandle(ev); return; }
    for (i = 0; i < (DWORD)nq; i++) {
        buf[i] = (BYTE *)calloc(frames, 4);
        ZeroMemory(&h[i], sizeof(WAVEHDR)); h[i].lpData = (LPSTR)buf[i]; h[i].dwBufferLength = frames * 4;
        waveOutPrepareHeader(wo, &h[i], sizeof(WAVEHDR));
    }
    t0 = timeGetTime();
    for (i = 0; i < (DWORD)nq; i++) waveOutWrite(wo, &h[i], sizeof(WAVEHDR));
    for (;;) {
        DWORD now, inq = 0;
        WaitForSingleObject(ev, g_gran ? 1 : 5); wakes++;
        if (g_gran && warm) {   /* position steps: time since the last change and its size */
            static DWORD lp, lt, nst, sumdt, maxdt, sumdp, maxdp, lines; DWORD p, tn = timeGetTime();
            mt.wType = TIME_SAMPLES; waveOutGetPosition(wo, &mt, sizeof(mt)); p = mt.wType == TIME_SAMPLES ? mt.u.sample : mt.u.cb / 4;
            if (!lt) { lp = p; lt = tn; nst = sumdt = maxdt = sumdp = maxdp = lines = 0; }
            else if (p != lp) {
                DWORD dt = tn - lt, dp = p - lp; nst++; sumdt += dt; sumdp += dp; if (dt > maxdt) maxdt = dt; if (dp > maxdp) maxdp = dp;
                if (lines++ < 40) fprintf(o, " [%lu ms +%lu]", dt, dp);
                lp = p; lt = tn;
            }
            if (tn - t0 >= secs * 1000 - 5 && nst) { fprintf(o, "\nposition steps: %lu, mean %lu ms / %lu frames, max %lu ms / %lu frames\n", nst, sumdt / nst, sumdp / nst, maxdt, maxdp); nst = 0; lt = 0; }
        }
        now = timeGetTime();
        for (i = 0; i < (DWORD)nq; i++) if (!(h[i].dwFlags & WHDR_DONE)) inq++;
        if (!inq) empty++;
        for (i = 0; i < (DWORD)nq; i++)
            if (h[i].dwFlags & WHDR_DONE) { done += frames; if (g_trace && ntr < 64) tr[ntr++] = now - t0; if (now - t0 < secs * 1000) { h[i].dwFlags &= ~WHDR_DONE; waveOutWrite(wo, &h[i], sizeof(WAVEHDR)); } }
        if (!warm && now - t0 >= 500) {
            warm = TRUE; tw = now; done0 = done;
            mt.wType = TIME_SAMPLES; waveOutGetPosition(wo, &mt, sizeof(mt)); pos0 = mt.wType == TIME_SAMPLES ? mt.u.sample : mt.u.cb / 4;
        }
        if (warm && now - t0 >= secs * 1000) {
            t1 = now; mt.wType = TIME_SAMPLES; waveOutGetPosition(wo, &mt, sizeof(mt)); pos1 = mt.wType == TIME_SAMPLES ? mt.u.sample : mt.u.cb / 4;
            break;
        }
    }
    fprintf(o, "%-6s %5lu Hz %3lu ms x%-2d  done %6lu frames/s  position %6lu frames/s  queue empty %lu of %lu wakes\n",
            dev == WAVE_MAPPER ? "mapper" : "dev0", rate, bms, nq,
            (DWORD)((double)(done - done0) * 1000.0 / (t1 - tw)), (DWORD)((double)(pos1 - pos0) * 1000.0 / (t1 - tw)), empty, wakes);
    if (g_trace) { int k; fprintf(o, "completion times (ms):"); for (k = 0; k < ntr; k++) fprintf(o, " %lu", tr[k]); fprintf(o, "\n"); }
    fflush(o);
    waveOutReset(wo);
    for (i = 0; i < (DWORD)nq; i++) { waveOutUnprepareHeader(wo, &h[i], sizeof(WAVEHDR)); free(buf[i]); }
    waveOutClose(wo); CloseHandle(ev);
}
int main(int argc, char **argv)
{
    static const DWORD bl[] = { 10, 20, 30, 32, 40, 50, 64, 100 }; static const int q[] = { 2, 4, 8 };
    DWORD secs = argc > 2 ? (DWORD)atoi(argv[2]) : 4; int a, b; WAVEOUTCAPSA c;
    o = fopen(argv[1], "w");
    if (!waveOutGetDevCapsA(0, &c, sizeof(c))) fprintf(o, "device 0: %s, formats %08lx, support %08lx\n", c.szPname, c.dwFormats, c.dwSupport);
    timeBeginPeriod(1);
    if (argc > 3 && argv[3][0] == 'g') g_gran = 1;
    if (g_gran) {     /* "WRATE out secs gran": how the device position moves (sampled every ~1 ms) */
        run(WAVE_MAPPER, 0, 48000, 20, 12, secs); run(WAVE_MAPPER, 0, 48000, 20, 4, secs);
    } else if (argc > 3) {   /* "WRATE out secs deep": queue depth of 20 ms blocks */
        static const int d[] = { 6, 8, 9, 10, 11, 12, 14, 16, 20 };
        for (a = 0; a < 9; a++) run(WAVE_MAPPER, 0, 48000, 20, d[a], secs);
        run(WAVE_MAPPER, 0, 44100, 20, 10, secs); run(WAVE_MAPPER, 0, 44100, 20, 12, secs);
        g_trace = 1; run(WAVE_MAPPER, 0, 48000, 20, 12, 2); g_trace = 0;
    } else {
    run(0, 0, 48000, 20, 4, secs); run(0, WAVE_FORMAT_DIRECT, 48000, 20, 4, secs);
    for (a = 0; a < 8; a++) for (b = 0; b < 3; b++) run(WAVE_MAPPER, 0, 48000, bl[a], q[b], secs);
    run(WAVE_MAPPER, 0, 44100, 100, 4, secs); run(WAVE_MAPPER, 0, 22050, 20, 4, secs);
    g_trace = 1; run(WAVE_MAPPER, 0, 48000, 20, 4, 2); g_trace = 0;
    }
    timeEndPeriod(1);
    fprintf(o, "end\n"); fclose(o); return 0;
}
