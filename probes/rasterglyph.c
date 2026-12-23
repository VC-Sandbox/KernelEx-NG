/* rasterglyph.c: which characters raster fonts are said to have, and what they draw (build NEXT); writes C:\MIGI.TXT */
#include <windows.h>
#include <usp10.h>
#include <stdio.h>
int main(void)
{
    static const WCHAR T[] = { 'A', 0x20AC, 0x201C, 0x201D, 0x2018, 0x2019, 0x2013, 0x2014, 0x2026, 0x2022, 0x2122, 0xE9, 0x416, 0x4E00, 0x7F, 0x81, 0x90, 0xA0, 0xAD, 0x152, 0x160, 0x192, 0 };
    static const WCHAR *F[] = { L"MS Sans Serif", L"System", L"Courier", L"MS Serif", L"Small Fonts", L"Tahoma" }; FILE *f = fopen("C:\\MIGI.TXT", "w"); HDC d = CreateCompatibleDC(NULL); int i, k, b;
    HMODULE u = LoadLibraryA("USP10.DLL"); HRESULT (WINAPI *gc)(HDC, SCRIPT_CACHE *, const WCHAR *, int, DWORD, WORD *) = (void *)GetProcAddress(u, "ScriptGetCMap"), (WINAPI *gp)(HDC, SCRIPT_CACHE *, SCRIPT_FONTPROPERTIES *) = (void *)GetProcAddress(u, "ScriptGetFontProperties"); char p[260]; GetModuleFileNameA(u, p, 260); fprintf(f, "usp %s\n", p);
    { BITMAPINFO bi; DWORD *px; HBITMAP h; memset(&bi, 0, sizeof bi); bi.bmiHeader.biSize = 40; bi.bmiHeader.biWidth = 40; bi.bmiHeader.biHeight = -40; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; h = CreateDIBSection(d, &bi, 0, (void **)&px, NULL, 0); SelectObject(d, h);
    for (i = 0; i < 6; i++) for (b = 0; b < 2; b++) {
        LOGFONTW l; TEXTMETRICW m; HFONT h; SCRIPT_CACHE sc = NULL; SCRIPT_FONTPROPERTIES fp; HRESULT r; memset(&l, 0, sizeof l); l.lfHeight = -11; l.lfWeight = b ? 700 : 400; l.lfCharSet = 1; lstrcpyW(l.lfFaceName, F[i]); h = CreateFontIndirectW(&l); SelectObject(d, h); GetTextMetricsW(d, &m); memset(&fp, 0, sizeof fp); fp.cBytes = sizeof fp; r = gp(d, &sc, &fp);
        fprintf(f, "%ls %d: first %x last %x def %x break %x pitch %x cs %d; props %lx blank %x default %x invalid %x\n", F[i], b, m.tmFirstChar, m.tmLastChar, m.tmDefaultChar, m.tmBreakChar, m.tmPitchAndFamily, m.tmCharSet, r, fp.wgBlank, fp.wgDefault, fp.wgInvalid);
        for (k = 0; T[k]; k++) { WORD g[2] = { 0xAAAA, 0xAAAA }, g0 = 0xAAAA; DWORD q = GetGlyphIndicesW(d, T + k, 1, g, 1), q0 = GetGlyphIndicesW(d, T + k, 1, &g0, 0); char a[4] = "", c; BOOL ud = 0; WORD s = 0xAAAA; int x, y; DWORD crc = 0; HRESULT hr = gc(d, &sc, T + k, 1, 0, &s); SIZE z;
            WideCharToMultiByte(CP_ACP, 0, T + k, 1, a, 4, NULL, &ud); for (x = 0; x < 1600; x++) px[x] = 0xFFFFFF; TextOutW(d, 2, 2, T + k, 1); GdiFlush(); for (x = 0; x < 1600; x++) crc = crc * 31 + (px[x] & 1); GetTextExtentPoint32W(d, T + k, 1, &z);
            fprintf(f, "  %04x -> cp %02x%s  GGI %ld %04x / %04x  CMap %lx %04x  picture %08lx w %ld\n", T[k], (BYTE)a[0], ud ? "?" : "", (long)q, g[0], g0, hr, s, crc, z.cx); }
    } }
    fclose(f); return 0;
}
