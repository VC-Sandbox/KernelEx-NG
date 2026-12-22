/* wavein.c - WAVEIN.EXE OUT.WAV [seconds rate channels bits "part of the device name" buffer-ms]: records from a waveIn device (the wave
 * mapper when no name fits) with four event-driven buffers; OUT.WAV.TXT lists the devices, every result code, and the bytes
 * delivered against the clock. Used with probes/wavetone, whose signal is known. gcc -O1 -s wavein.c -lwinmm */
#include <windows.h>
#include <mmsystem.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int c, char **v)
{
    HWAVEIN h; WAVEFORMATEX f; WAVEHDR b[4]; WAVEINCAPSA k; MMTIME m; char name[300]; DWORD hdr[11] = { 0 }, t0, total = 0;
    int i, n, dev = -1, count = 0, secs = c > 2 ? atoi(v[2]) : 3, ms = c > 7 ? atoi(v[7]) : 250; UINT r; FILE *o; HANDLE e;
    if (c < 2) return 2;
    sprintf(name, "%.250s.txt", v[1]); freopen(name, "w", stdout);
    n = waveInGetNumDevs(); printf("devices %d\n", n);
    for (i = -1; i < n; i++) {
        r = waveInGetDevCapsA(i, &k, sizeof k); printf("%d: r%u %s formats %lx ch %u\n", i, r, k.szPname, k.dwFormats, k.wChannels);
        if (c > 6 && i >= 0 && strstr(k.szPname, v[6])) dev = i;
    }
    memset(&f, 0, sizeof f); f.wFormatTag = WAVE_FORMAT_PCM;
    f.nSamplesPerSec = c > 3 ? atoi(v[3]) : 44100; f.nChannels = c > 4 ? atoi(v[4]) : 1; f.wBitsPerSample = c > 5 ? atoi(v[5]) : 16;
    f.nBlockAlign = f.nChannels * f.wBitsPerSample / 8; f.nAvgBytesPerSec = f.nBlockAlign * f.nSamplesPerSec;
    e = CreateEventA(NULL, FALSE, FALSE, NULL);
    r = waveInOpen(&h, dev, &f, (DWORD_PTR)e, 0, CALLBACK_EVENT); printf("open device %d: %u\n", dev, r); if (r) return 1;
    if (!(o = fopen(v[1], "wb"))) return 2;
    fwrite(hdr, 1, 44, o);
    for (i = 0; i < 4; i++) {
        memset(&b[i], 0, sizeof b[i]); b[i].dwBufferLength = f.nSamplesPerSec * ms / 1000 * f.nBlockAlign; b[i].lpData = malloc(b[i].dwBufferLength);
        r = waveInPrepareHeader(h, &b[i], sizeof b[i]); if (r) printf("prepare %u\n", r);
        r = waveInAddBuffer(h, &b[i], sizeof b[i]); if (r) printf("add %u\n", r);
    }
    r = waveInStart(h); t0 = GetTickCount(); printf("start %u\n", r); i = 0;
    while (GetTickCount() - t0 < secs * 1000u) {
        WaitForSingleObject(e, 500);
        while (b[i].dwFlags & WHDR_DONE) {
            fwrite(b[i].lpData, 1, b[i].dwBytesRecorded, o); total += b[i].dwBytesRecorded; count++;
            waveInAddBuffer(h, &b[i], sizeof b[i]); i = (i + 1) & 3;
        }
    }
    m.wType = TIME_BYTES; waveInGetPosition(h, &m, sizeof m);
    printf("%d buffers, %lu bytes in %lu ms, position type %u %lu\n", count, total, GetTickCount() - t0, m.wType, m.u.cb);
    printf("reset %u", waveInReset(h)); for (i = 0; i < 4; i++) printf(" unprepare %u", waveInUnprepareHeader(h, &b[i], sizeof b[i]));
    printf(" close %u\n", waveInClose(h));
    hdr[0] = 0x46464952; hdr[1] = total + 36; hdr[2] = 0x45564157; hdr[3] = 0x20746d66; hdr[4] = 16; memcpy(&hdr[5], &f, 16);
    hdr[9] = 0x61746164; hdr[10] = total; rewind(o); fwrite(hdr, 1, 44, o); fclose(o);
    return 0;
}
