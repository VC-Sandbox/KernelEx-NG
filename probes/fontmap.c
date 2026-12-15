/* fontmap.c: which font Windows 98 (with kexnt, Windows 10 profile) gives for CreateFontW(face, weight, size) -
 * Chromium's updater draws its header ("Downloading...") with "Segoe UI" FW_MEDIUM 18 pt and it came out as symbol
 * glyphs; the 16 pt FW_NORMAL body text was fine. Prints face + charset per case to C:\FONTMAP.TXT. */
#include <windows.h>
#include <stdio.h>
int main(void)
{
    static const struct { const WCHAR *face; int pt, w; } c[] = {
        { L"Segoe UI", 18, 500 }, { L"Segoe UI", 18, 400 }, { L"Segoe UI", 16, 400 }, { L"Segoe UI", 10, 400 },
        { L"Segoe UI", 18, 600 }, { L"Segoe UI", 18, 700 }, { L"Tahoma", 18, 500 }, { L"MS Shell Dlg", 18, 500 } };
    FILE *f = fopen("C:\\FONTMAP.TXT", "w"); HDC dc = GetDC(NULL); int i, dpi = GetDeviceCaps(dc, LOGPIXELSY);
    for (i = 0; i < (int)(sizeof c / sizeof c[0]); i++) {
        HFONT h = CreateFontW(-MulDiv(c[i].pt * 10, dpi, 720), 0, 0, 0, c[i].w, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 5 /* CLEARTYPE */, 0, c[i].face);
        HGDIOBJ o = SelectObject(dc, h); char face[64] = ""; TEXTMETRICA tm; GetTextFaceA(dc, 64, face); GetTextMetricsA(dc, &tm);
        fprintf(f, "%-14ls %2d pt weight %d -> %s charset %d weight %ld\n", c[i].face, c[i].pt, c[i].w, face, tm.tmCharSet, tm.tmWeight);
        SelectObject(dc, o); DeleteObject(h);
    }
    fclose(f); return 0;
}
