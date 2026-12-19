/* clipdump: writes the clipboard text (CF_UNICODETEXT as UTF-8, else CF_TEXT) to the file named on the command
   line (default clip.txt). Used to read about:support "Copy raw data" output from a real machine. */
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv)
{
    const char *out = argc > 1 ? argv[1] : "clip.txt";
    FILE *f; HANDLE h; int ok = 0;
    if (!OpenClipboard(NULL)) return 1;
    f = fopen(out, "wb");
    if (!f) { CloseClipboard(); return 2; }
    if ((h = GetClipboardData(CF_UNICODETEXT)) != NULL) {
        WCHAR *w = GlobalLock(h);
        if (w) {
            int n = lstrlenW(w), i;
            for (i = 0; i < n; i++) {           /* hand-rolled UTF-8: WideCharToMultiByte(CP_UTF8) is absent on 98 */
                unsigned c = w[i];
                if (c < 0x80) fputc(c, f);
                else if (c < 0x800) { fputc(0xC0 | (c >> 6), f); fputc(0x80 | (c & 63), f); }
                else { fputc(0xE0 | (c >> 12), f); fputc(0x80 | ((c >> 6) & 63), f); fputc(0x80 | (c & 63), f); }
            }
            GlobalUnlock(h); ok = 1;
        }
    }
    if (!ok && (h = GetClipboardData(CF_TEXT)) != NULL) {
        char *s = GlobalLock(h);
        if (s) { fputs(s, f); GlobalUnlock(h); ok = 1; }
    }
    fclose(f); CloseClipboard();
    return ok ? 0 : 3;
}
