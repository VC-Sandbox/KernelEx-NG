/*
 * convt_ext.c - the console modes Windows 10 added: escape sequences for output (4h, with 8h) and for keys (200h). After build 226.
 *
 * Windows 98's SetConsoleMode knows the modes up to 1Fh and refuses the others with error 87. Modern console programs (Go's and Rust's
 * terminal libraries) ask for them and either stop or print their colour codes as text. Here the newer bits are kept beside Windows' own,
 * and the work is done with the console functions Windows 98 has:
 *   output: WriteConsole/WriteFile to the console go through a parser that turns the sequences into cursor, colour, erase and scroll calls;
 *   input:  ReadConsole/ReadFile give arrow and function keys as sequences.
 * A program that never sets these bits goes the old way (one test of g_out/g_in). The bits belong to the process, on NT to the console.
 * Limits: 16 colours (others: the nearest), one code page (signs it lacks: a similar one or '?'), ReadConsoleInput gives plain key events.
 * probes/convt.c.
 */
#include "kexnt_common.h"
#include <tlhelp32.h>
FARPROC kex_prev_impl(const char *dll, const char *name);   /* gdiguard_ext.c */

#define VT  4
#define NLR 8            /* DISABLE_NEWLINE_AUTO_RETURN */
volatile LONG kex_convt_out, kex_convt_in;      /* ftrace_ext.c looks at these before anything else */
static DWORD g_xout, g_xin;                     /* the bits Windows 98 does not know */
static volatile LONG g_lock;
#define LOCK()   kex_spin_acquire(&g_lock)
#define UNLOCK() InterlockedExchange(&g_lock, 0)

/* ---- state of the output ---- */
#define NPAR 16
static struct {
    int init, fg, bg;                           /* console colours 0..15, -1 the default one */
    BYTE bold, faint, under, rev, hide, dimfg;  /* dimfg: a dark colour that is not black */
    WORD def, attr;
    int pend, nowrap, top, bot, gfx;            /* wrap due at the next character; margins, 0-based in the window, bot -1 none */
    COORD saved; int sfg, sbg; BYTE sbold, srev;
    int st, np, priv, inter, osc, nosc; int par[NPAR]; BYTE sub[NPAR]; WCHAR hi; WCHAR title[200];
    CHAR_INFO *alt; COORD altsize, altcur; WORD altattr; int appkeys;
} O;
enum { GROUND, ESC, CSI, OSC, OSCESC, STR, STRESC, CHARSET, SKIP1 };

static const BYTE ansi2con[8] = { 0, 4, 2, 6, 1, 5, 3, 7 };
static const BYTE pal[16][3] = { {0,0,0},{0,0,170},{0,170,0},{0,170,170},{170,0,0},{170,0,170},{170,85,0},{170,170,170},
    {85,85,85},{85,85,255},{85,255,85},{85,255,255},{255,85,85},{255,85,255},{255,255,85},{255,255,255} };
static int nearest(int r, int g, int b)                                  /* a bright colour also stands for the pure one: FF0000 is light red, not dark */
{
    int i, k = 0, j; long best = 0x7FFFFFFF;
    for (j = 0; j < 22; j++) {
        long x, y, z, d; i = j < 16 ? j : j - 7;
        x = r - (j < 16 || pal[i][0] == 255 ? pal[i][0] : 0); y = g - (j < 16 || pal[i][1] == 255 ? pal[i][1] : 0); z = b - (j < 16 || pal[i][2] == 255 ? pal[i][2] : 0);
        d = 3 * x * x + 4 * y * y + 2 * z * z; if (d < best) { best = d; k = i; }
    }
    return k;
}
static int color256(int n, int *dark)
{
    static const BYTE lev[6] = { 0, 95, 135, 175, 215, 255 }; int k;
    *dark = 0;
    if (n < 8) return ansi2con[n & 7];
    if (n < 16) return ansi2con[n & 7] | 8;
    if (n > 255) n = 255;
    if (n >= 232) { int v = 8 + 10 * (n - 232); k = nearest(v, v, v); *dark = 1; return k; }
    n -= 16; k = nearest(lev[n / 36], lev[n / 6 % 6], lev[n % 6]); *dark = n != 0; return k;
}
static WORD attr(void)
{
    int f = O.fg < 0 ? O.def & 15 : O.fg, b = O.bg < 0 ? (O.def >> 4) & 15 : O.bg, t;
    if (O.bold && f < 8) f |= 8;
    if (O.faint) f = f == 7 ? 8 : f == 15 ? 7 : f > 8 ? f & 7 : f;
    if (O.rev) { t = f; f = b; b = t; }
    if (O.hide) f = b;
    else if (f == b && (O.fg >= 0 || O.bg >= 0)) f = b == 0 ? (O.dimfg ? 8 : 0) : b == 8 || b < 7 ? 15 : 0;     /* two colours became one: keep it readable */
    return (WORD)(f | b << 4);
}
/* Cursor and colour are kept here while sequences are worked off, and set once at the end: on Windows 98 a question about the console right
 * after the cursor was moved takes 10 ms (measured). For the same reason a write soon after the last one does not ask again; the program's
 * own SetConsoleCursorPosition and SetConsoleTextAttribute end that (g_when = 0). */
static CONSOLE_SCREEN_BUFFER_INFO g_i; static HANDLE g_ih; static DWORD g_when; static BOOL g_moved;
static BOOL info(HANDLE h, CONSOLE_SCREEN_BUFFER_INFO *i) { (void)h; *i = g_i; return TRUE; }
static BOOL begin(HANDLE h)
{
    if (g_when && g_ih == h && GetTickCount() - g_when < 30) return TRUE;
    g_moved = FALSE; g_ih = h;
    if (!GetConsoleScreenBufferInfo(h, &g_i)) return FALSE;
    if (g_i.dwCursorPosition.Y >= g_i.dwSize.Y) {       /* an MS-DOS Prompt has 25 lines, but tells of 24 (measured): COMMAND.COM's prompt can stand on */
        DWORD w; WriteConsoleA(h, "\r\n", 2, &w, NULL);   /* the last one, where only plain text output reaches. Scrolled into reach, once */
        g_i.dwCursorPosition.Y = (SHORT)(g_i.dwSize.Y - 1); g_moved = TRUE;
    }
    return TRUE;
}
static void finish(HANDLE h)
{
    if (O.attr != (g_i.wAttributes & 0xFF)) { SetConsoleTextAttribute(h, O.attr); g_i.wAttributes = O.attr; }
    if (g_moved) { SetConsoleCursorPosition(h, g_i.dwCursorPosition); g_moved = FALSE; }
    g_when = GetTickCount(); if (!g_when) g_when = 1;
}
static void setattr(HANDLE h) { (void)h; O.attr = attr(); }
static void go(HANDLE h, int x, int y)
{
    int d = y > g_i.srWindow.Bottom ? y - g_i.srWindow.Bottom : y < g_i.srWindow.Top ? y - g_i.srWindow.Top : 0;      /* the window follows the cursor */
    (void)h; O.pend = 0; g_i.dwCursorPosition.X = (SHORT)x; g_i.dwCursorPosition.Y = (SHORT)y; g_moved = TRUE;
    g_i.srWindow.Top = (SHORT)(g_i.srWindow.Top + d); g_i.srWindow.Bottom = (SHORT)(g_i.srWindow.Bottom + d);
}
static void blank(HANDLE h, int x, int y, int n)
{
    COORD c; DWORD w; c.X = (SHORT)x; c.Y = (SHORT)y;
    if (n > 0) { FillConsoleOutputCharacterA(h, ' ', n, c, &w); FillConsoleOutputAttribute(h, O.attr, n, c, &w); }
}
/* rows a..b (of the buffer), moved down by d (up: below 0), the free ones blank */
static void scroll(HANDLE h, const CONSOLE_SCREEN_BUFFER_INFO *i, int a, int b, int d)
{
    SMALL_RECT r, cl; COORD to; CHAR_INFO f; int y, w = i->dwSize.X, n = d < 0 ? -d : d;
    if (a > b || !d) return;
    if (n <= b - a) {
        cl.Left = 0; cl.Right = (SHORT)(w - 1); cl.Top = (SHORT)a; cl.Bottom = (SHORT)b; r = cl;
        if (d < 0) r.Top = (SHORT)(a + n); else r.Bottom = (SHORT)(b - n);
        to.X = 0; to.Y = (SHORT)(r.Top + d); f.Char.AsciiChar = ' '; f.Attributes = O.attr;
        ScrollConsoleScreenBufferA(h, &r, &cl, to, &f);
    } else n = b - a + 1;
    for (y = 0; y < n; y++) blank(h, 0, d < 0 ? b - y : a + y, w);
}
static void linefeed(HANDLE h, int cr)
{
    CONSOLE_SCREEN_BUFFER_INFO i; int x, y, t;
    if (!info(h, &i)) return;
    x = cr ? 0 : i.dwCursorPosition.X; y = i.dwCursorPosition.Y; t = i.srWindow.Top;
    if (O.bot >= 0 && y == t + O.bot) scroll(h, &i, t + O.top, t + O.bot, -1);
    else if (y >= i.dwSize.Y - 1) { if (O.bot < 0) scroll(h, &i, 0, i.dwSize.Y - 1, -1); }
    else y++;
    go(h, x, y);
}
/* Cells are written directly: on Windows 98 a WriteConsole costs 0.4 ms and more, these calls 0.01 (measured). It also leaves the last column to us
 * (WriteConsole wraps at once) and shows the glyphs in the control codes' place. */
static void text(HANDLE h, const BYTE *s, int n)
{
    CONSOLE_SCREEN_BUFFER_INFO i; int k, room; DWORD w;
    while (n > 0) {
        if (O.pend) { linefeed(h, 1); O.pend = 0; }
        if (!info(h, &i)) return;
        room = i.dwSize.X - i.dwCursorPosition.X; k = n < room ? n : room;
        WriteConsoleOutputCharacterA(h, (LPCSTR)s, k, i.dwCursorPosition, &w); FillConsoleOutputAttribute(h, O.attr, k, i.dwCursorPosition, &w);
        if (k < room) go(h, i.dwCursorPosition.X + k, i.dwCursorPosition.Y);
        else if (O.nowrap) { go(h, i.dwSize.X - 1, i.dwCursorPosition.Y); return; }
        else if (g_xout & NLR) { go(h, i.dwSize.X - 1, i.dwCursorPosition.Y); O.pend = 1; }
        else linefeed(h, 1);
        s += k; n -= k;
    }
}

/* ---- signs ---- */
/* code points the DOS fonts show in the place of control codes, and others that have a similar sign. Width: always that of the original */
static const struct { WORD u; BYTE c; } like[] = {
    {0x2022,0x07},{0x25CF,0x07},{0x2B24,0x07},{0x25D8,0x08},{0x25CB,0x09},{0x25E6,0x09},{0x25EF,0x09},{0x2642,0x0B},{0x2640,0x0C},{0x266A,0x0D},{0x266B,0x0E},
    {0x263C,0x0F},{0x2600,0x0F},{0x25B6,0x10},{0x25BA,0x10},{0x25B8,0x10},{0x25C0,0x11},{0x25C4,0x11},{0x2195,0x12},{0x203C,0x13},{0x00B6,0x14},{0x2191,0x18},
    {0x2193,0x19},{0x2192,0x1A},{0x2190,0x1B},{0x2194,0x1D},{0x25B2,0x1E},{0x25B4,0x1E},{0x25BC,0x1F},{0x25BE,0x1F},{0x263A,0x01},{0x263B,0x02},{0x2665,0x03},
    {0x2666,0x04},{0x25C6,0x04},{0x25C7,0x04},{0x2663,0x05},{0x2660,0x06},
    {0x276F,'>'},{0x203A,'>'},{0x276E,'<'},{0x2039,'<'},{0x2713,'v'},{0x2714,'v'},{0x2717,'x'},{0x2718,'x'},{0x2715,'x'},{0x2716,'x'},{0x00D7,'x'},{0x2026,'.'},
    {0x2018,'\''},{0x2019,'\''},{0x201C,'"'},{0x201D,'"'},{0x2013,'-'},{0x2014,'-'},{0x2212,'-'},{0x2010,'-'},{0x2011,'-'},{0x2605,'*'},{0x2606,'*'},{0x26A0,'!'},
    {0x2139,'i'},{0x25FB,'o'},{0x25A1,'o'},{0x2610,'o'},{0x25A0,0xFE},{0x25AA,0xFE},{0x25FC,0xFE},{0x2611,'x'},{0x2612,'x'},{0x00A0,' '} };
/* box drawing that CP437 lacks: the plain line of the same form */
static WCHAR plainbox(WCHAR c)
{
    static const WCHAR form[] = { 0x2500, 0x2502, 0x250C, 0x2510, 0x2514, 0x2518, 0x251C, 0x2524, 0x252C, 0x2534, 0x253C };
    if (c == 0x256D) return 0x250C;
    if (c == 0x256E) return 0x2510;
    if (c == 0x256F) return 0x2518;
    if (c == 0x2570) return 0x2514;
    if (c == 0x2574 || c == 0x2576 || c == 0x2578 || c == 0x257A || c == 0x257C || c == 0x257E) return 0x2500;
    if (c >= 0x2571 && c <= 0x257F) return c == 0x2571 ? '/' : c == 0x2572 ? '\\' : c == 0x2573 ? 'X' : 0x2502;
    if (c >= 0x2500 && c <= 0x250B) return form[((c - 0x2500) >> 1) & 1];          /* pairs: light, heavy; horizontal, vertical; then dashed ones */
    if (c >= 0x250C && c <= 0x251B) return form[2 + (c - 0x250C) / 4];
    if (c >= 0x251C && c <= 0x254B) return form[6 + (c >= 0x253C ? 4 : (c - 0x251C) / 8)];
    if (c >= 0x254C && c <= 0x254F) return c < 0x254E ? 0x2500 : 0x2502;
    return c;
}
static BOOL tocp(WCHAR c, BYTE *o)
{
    BOOL bad = FALSE; char b[4]; UINT cp = GetConsoleOutputCP(); WCHAR back = 0;
    if (WideCharToMultiByte(cp, 0, &c, 1, b, sizeof(b), NULL, &bad) != 1 || bad || !b[0]) return FALSE;
    if (!MultiByteToWideChar(cp, 0, b, 1, &back, 1) || back != c) return FALSE;       /* "best fit" is often a letter that looks nothing like it */
    *o = (BYTE)b[0]; return TRUE;
}
static int sign(DWORD c, BYTE *o)                    /* cells: 0, 1 or 2 */
{
    int i; WCHAR p;
    if (c < 0x7F) { o[0] = (BYTE)c; return 1; }
    if ((c >= 0x300 && c < 0x370) || (c >= 0x200B && c <= 0x200F) || (c >= 0x2060 && c <= 0x2064) || (c >= 0xFE00 && c <= 0xFE0F) || c == 0xFEFF || (c >= 0xE0100 && c < 0xE0200)) return 0;
    if (c >= 0x1F000 || (c >= 0x1100 && c <= 0x115F) || (c >= 0x2E80 && c <= 0xA4CF) || (c >= 0xAC00 && c <= 0xD7A3) || (c >= 0xF900 && c <= 0xFAFF) || (c >= 0xFF01 && c <= 0xFF60)) {
        if (c < 0xFF01 || c > 0xFF5E) o[0] = '?'; else o[0] = (BYTE)(c - 0xFF01 + 0x21);
        o[1] = ' '; return 2;
    }
    if (c < 0x10000 && tocp((WCHAR)c, o)) return 1;
    for (i = 0; i < (int)(sizeof(like) / sizeof(like[0])); i++) if (like[i].u == c) { o[0] = like[i].c; return 1; }
    if (c >= 0x2500 && c <= 0x257F) { p = plainbox((WCHAR)c); if (p < 0x7F) { o[0] = (BYTE)p; return 1; } if (tocp(p, o)) return 1; o[0] = p == 0x2500 ? '-' : p == 0x2502 ? '|' : '+'; return 1; }
    if (c >= 0x2580 && c <= 0x259F) { o[0] = '#'; return 1; }
    if (c >= 0x2800 && c <= 0x28FF) { static const char turn[] = "|/-\\"; o[0] = (BYTE)turn[(c ^ c >> 2 ^ c >> 4 ^ c >> 6) & 3]; return 1; }     /* braille "turning" signs */
    o[0] = '?'; return 1;
}
static const WCHAR decgfx[] = { 0x25C6,0x2592,0x2409,0x240C,0x240D,0x240A,0xB0,0xB1,0x2424,0x240B,0x2518,0x2510,0x250C,0x2514,0x253C,0x23BA,0x23BB,0x2500,0x23BC,0x23BD,
    0x251C,0x2524,0x2534,0x252C,0x2502,0x2264,0x2265,0x3C0,0x2260,0xA3,0xB7 };      /* 60h..7Eh */

/* ---- sequences ---- */
/* ESC [ a ; b last  (b below 0: without it); no wsprintf: it is USER32's */
static void seq(char *o, int a, int b, char last)
{
    char t[12]; int k, v = a, pass;
    *o++ = 0x1B; *o++ = '[';
    for (pass = 0; pass < 2; pass++) {
        if (pass) { if (b < 0) break; *o++ = ';'; v = b; }
        k = 0; do { t[k++] = (char)('0' + v % 10); v /= 10; } while (v && k < 11);
        while (k) *o++ = t[--k];
    }
    *o++ = last; *o = 0;
}
static void answer(const char *s)
{
    HANDLE in = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL); DWORD w;
    if (in == INVALID_HANDLE_VALUE) return;
    for (; *s; s++) { INPUT_RECORD r; ZeroMemory(&r, sizeof(r)); r.EventType = KEY_EVENT; r.Event.KeyEvent.bKeyDown = TRUE; r.Event.KeyEvent.wRepeatCount = 1; r.Event.KeyEvent.uChar.AsciiChar = *s; WriteConsoleInputA(in, &r, 1, &w); }
    CloseHandle(in);
}
static void altscreen(HANDLE h, BOOL on)
{
    CONSOLE_SCREEN_BUFFER_INFO i; SMALL_RECT r; COORD z; int y;
    if (!info(h, &i)) return;
    z.X = z.Y = 0; r = i.srWindow;
    if (on && !O.alt) {
        O.altsize.X = (SHORT)(r.Right - r.Left + 1); O.altsize.Y = (SHORT)(r.Bottom - r.Top + 1);
        O.alt = HeapAlloc(GetProcessHeap(), 0, sizeof(CHAR_INFO) * O.altsize.X * O.altsize.Y);
        if (!O.alt) return;
        ReadConsoleOutputA(h, O.alt, O.altsize, z, &r); O.altcur = i.dwCursorPosition; O.altattr = O.attr;
        for (y = i.srWindow.Top; y <= i.srWindow.Bottom; y++) blank(h, 0, y, i.dwSize.X);
        go(h, 0, i.srWindow.Top);
    } else if (!on && O.alt) {
        WriteConsoleOutputA(h, O.alt, O.altsize, z, &r); HeapFree(GetProcessHeap(), 0, O.alt); O.alt = NULL; go(h, O.altcur.X, O.altcur.Y); O.bot = -1; O.top = 0;
    }
}
static void showcursor(HANDLE h, BOOL on) { CONSOLE_CURSOR_INFO c; if (GetConsoleCursorInfo(h, &c) && c.bVisible != on) { c.bVisible = on; SetConsoleCursorInfo(h, &c); } }
static void sgr(void)
{
    int k, c, dark, *t, bgc;
    for (k = 0; k < O.np; k++) {
        c = O.par[k];
        if (c == 0) { O.fg = O.bg = -1; O.bold = O.faint = O.under = O.rev = O.hide = O.dimfg = 0; }
        else if (c == 1) O.bold = 1; else if (c == 2) O.faint = 1; else if (c == 4) O.under = 1; else if (c == 7) O.rev = 1; else if (c == 8) O.hide = 1;
        else if (c == 22) O.bold = O.faint = 0; else if (c == 24) O.under = 0; else if (c == 27) O.rev = 0; else if (c == 28) O.hide = 0;
        else if (c >= 30 && c <= 37) { O.fg = ansi2con[c - 30]; O.dimfg = 0; } else if (c == 39) { O.fg = -1; O.dimfg = 0; }
        else if (c >= 40 && c <= 47) O.bg = ansi2con[c - 40]; else if (c == 49) O.bg = -1;
        else if (c >= 90 && c <= 97) { O.fg = ansi2con[c - 90] | 8; O.dimfg = 0; } else if (c >= 100 && c <= 107) O.bg = ansi2con[c - 100] | 8;
        else if (c == 38 || c == 48 || c == 58) {
            bgc = c == 48; t = bgc ? &O.bg : &O.fg; dark = 0;
            if (k + 2 < O.np && O.par[k + 1] == 5) { int v = color256(O.par[k + 2], &dark); if (c != 58) { *t = v; if (!bgc) O.dimfg = (BYTE)dark; } k += 2; }
            else if (k + 4 < O.np && O.par[k + 1] == 2) {
                int a = k + 2;
                if (O.sub[k + 1] && k + 5 < O.np && O.sub[k + 5]) a++;             /* 38:2:<space>:r:g:b */
                if (c != 58) { *t = nearest(O.par[a], O.par[a + 1], O.par[a + 2]); if (!bgc) O.dimfg = (BYTE)((O.par[a] | O.par[a + 1] | O.par[a + 2]) != 0); }
                k = a + 2;
            } else break;
        }
        while (k + 1 < O.np && O.sub[k + 1]) k++;                                 /* 4:3 and the like: the rest of this one */
    }
}
static void csi(HANDLE h, WCHAR c)
{
    CONSOLE_SCREEN_BUFFER_INFO i; int p = O.np ? O.par[0] : 0, n = p ? p : 1, q = O.np > 1 ? O.par[1] : 0, x, y, t, b, w, lo, hi, k; char a[32];
    if (!info(h, &i)) return;
    x = i.dwCursorPosition.X; y = i.dwCursorPosition.Y; t = i.srWindow.Top; b = i.srWindow.Bottom; w = i.dwSize.X;
    if (O.inter) { if (O.inter == '!' && c == 'p') { O.fg = O.bg = -1; O.bold = O.faint = O.under = O.rev = O.hide = 0; O.bot = -1; O.top = 0; O.nowrap = O.gfx = O.appkeys = 0; setattr(h); showcursor(h, TRUE); } return; }
    if (O.priv && c != 'h' && c != 'l' && !(O.priv == '?' && (c == 'J' || c == 'K'))) return;         /* CSI > ... and the like: nothing to do */
    lo = O.bot >= 0 && y >= t + O.top ? t + O.top : t; hi = O.bot >= 0 && y <= t + O.bot ? t + O.bot : b;
    if (n > 32767) n = 32767;
    switch (c) {
    case 'A': case 'F': go(h, c == 'F' ? 0 : x, y - n < lo ? lo : y - n); break;
    case 'B': case 'E': case 'e': go(h, c == 'E' ? 0 : x, y + n > hi ? hi : y + n); break;
    case 'C': case 'a': go(h, x + n > w - 1 ? w - 1 : x + n, y); break;
    case 'D': go(h, x - n < 0 ? 0 : x - n, y); break;
    case 'G': case '`': go(h, n > w ? w - 1 : n - 1, y); break;
    case 'd': go(h, x, t + n - 1 > b ? b : t + n - 1); break;
    case 'H': case 'f': if (!q) q = 1; go(h, q > w ? w - 1 : q - 1, t + n - 1 > b ? b : t + n - 1); break;
    case 'J':
        k = O.pend; O.pend = 0;
        if (p == 0) { blank(h, x, y, w - x); while (++y <= b) blank(h, 0, y, w); }
        else if (p == 1) { for (k = t; k < y; k++) blank(h, 0, k, w); blank(h, 0, y, x + 1); }
        else if (p == 2) for (k = t; k <= b; k++) blank(h, 0, k, w);
        break;
    case 'K': O.pend = 0; if (p == 0) blank(h, x, y, w - x); else if (p == 1) blank(h, 0, y, x + 1); else if (p == 2) blank(h, 0, y, w); break;
    case 'X': blank(h, x, y, n > w - x ? w - x : n); break;
    case '@': case 'P': {
        SMALL_RECT r, cl; COORD to; CHAR_INFO f;
        if (n >= w - x) { blank(h, x, y, w - x); break; }
        cl.Left = (SHORT)x; cl.Right = (SHORT)(w - 1); cl.Top = cl.Bottom = (SHORT)y; r = cl; to.Y = (SHORT)y; f.Char.AsciiChar = ' '; f.Attributes = O.attr;
        if (c == '@') { r.Right = (SHORT)(w - 1 - n); to.X = (SHORT)(x + n); } else { r.Left = (SHORT)(x + n); to.X = (SHORT)x; }
        ScrollConsoleScreenBufferA(h, &r, &cl, to, &f); blank(h, c == '@' ? x : w - n, y, n); break; }
    case 'L': scroll(h, &i, y, hi, n); go(h, 0, y); break;
    case 'M': scroll(h, &i, y, hi, -n); go(h, 0, y); break;
    case 'S': scroll(h, &i, t + O.top, O.bot >= 0 ? t + O.bot : b, -n); break;
    case 'T': scroll(h, &i, t + O.top, O.bot >= 0 ? t + O.bot : b, n); break;
    case 'm': sgr(); setattr(h); break;
    case 'r': if (!q || q > b - t + 1) q = b - t + 1; if (n < q) { O.top = n - 1; O.bot = n == 1 && q == b - t + 1 ? -1 : q - 1; go(h, 0, t); } break;
    case 's': O.saved.X = (SHORT)x; O.saved.Y = (SHORT)(y - t); break;
    case 'u': go(h, O.saved.X, t + O.saved.Y); break;
    case 'n': if (p == 5) answer("\x1b[0n"); else if (p == 6) { seq(a, y - t + 1, x + 1, 'R'); answer(a); } break;
    case 'c': answer("\x1b[?1;0c"); break;
    case 'h': case 'l':
        if (O.priv != '?') break;
        for (k = 0; k < O.np; k++) switch (O.par[k]) {
            case 1: O.appkeys = c == 'h'; break;
            case 7: O.nowrap = c == 'l'; break;
            case 25: showcursor(h, c == 'h'); break;
            case 47: case 1047: case 1049: altscreen(h, c == 'h'); break;
        }
        break;
    }
}
static void save(HANDLE h, BOOL put)
{
    CONSOLE_SCREEN_BUFFER_INFO i; if (!info(h, &i)) return;
    if (put) { O.saved.X = i.dwCursorPosition.X; O.saved.Y = (SHORT)(i.dwCursorPosition.Y - i.srWindow.Top); O.sfg = O.fg; O.sbg = O.bg; O.sbold = O.bold; O.srev = O.rev; }
    else { go(h, O.saved.X, i.srWindow.Top + O.saved.Y); O.fg = O.sfg; O.bg = O.sbg; O.bold = O.sbold; O.rev = O.srev; setattr(h); }
}
static void escape(HANDLE h, WCHAR c)
{
    CONSOLE_SCREEN_BUFFER_INFO i; int y, t;
    O.st = GROUND;
    switch (c) {
    case '[': O.st = CSI; O.np = O.priv = O.inter = 0; ZeroMemory(O.par, sizeof(O.par)); ZeroMemory(O.sub, sizeof(O.sub)); break;
    case ']': O.st = OSC; O.osc = 0; O.nosc = -1; break;
    case 'P': case 'X': case '^': case '_': O.st = STR; break;
    case '(': O.st = CHARSET; break;
    case ')': case '*': case '+': case '#': case '%': case ' ': O.st = SKIP1; break;
    case '7': save(h, TRUE); break;
    case '8': save(h, FALSE); break;
    case 'D': linefeed(h, 0); break;
    case 'E': linefeed(h, 1); break;
    case 'M':
        if (!info(h, &i)) break;
        y = i.dwCursorPosition.Y; t = i.srWindow.Top;
        if (y == t + O.top) scroll(h, &i, y, O.bot >= 0 ? t + O.bot : i.srWindow.Bottom, 1); else if (y > t) go(h, i.dwCursorPosition.X, y - 1);
        break;
    case 'c': O.fg = O.bg = -1; O.bold = O.faint = O.under = O.rev = O.hide = 0; O.bot = -1; O.top = 0; O.nowrap = O.gfx = O.appkeys = 0; setattr(h); showcursor(h, TRUE);
        if (info(h, &i)) { for (y = i.srWindow.Top; y <= i.srWindow.Bottom; y++) blank(h, 0, y, i.dwSize.X); go(h, 0, i.srWindow.Top); } break;
    }
}
static void osc_end(void)
{
    char a[200];
    if ((O.osc == 0 || O.osc == 2) && O.nosc >= 0) { O.title[O.nosc] = 0; if (WideCharToMultiByte(CP_ACP, 0, O.title, -1, a, sizeof(a), NULL, NULL)) SetConsoleTitleA(a); }
}
/* characters (wide, or bytes of the console's code page) */
static void vt(HANDLE h, const void *s, DWORD n, BOOL wide)
{
    BYTE run[256], o[2]; int r = 0, k; DWORD at, c; CONSOLE_SCREEN_BUFFER_INFO i; DWORD w;
#define FLUSH() do { if (r) { text(h, run, r); r = 0; } } while (0)
    if (!begin(h)) return;
    i = g_i;
    if (!O.init) { O.init = 1; O.def = O.attr = i.wAttributes & 0xFF; O.fg = O.bg = -1; O.sfg = O.sbg = -1; O.bot = -1; }
    else if ((i.wAttributes & 0xFF) != O.attr) {                                /* SetConsoleTextAttribute in between */
        O.attr = i.wAttributes & 0xFF; O.bold = O.faint = O.rev = O.hide = 0; O.fg = O.attr & 15; O.bg = O.attr >> 4;
        if (O.attr == O.def) O.fg = O.bg = -1;
    }
    for (at = 0; at < n; at++) {
        c = wide ? ((const WCHAR *)s)[at] : ((const BYTE *)s)[at];
        if (O.st == GROUND && c >= 0x20 && c != 0x7F) {
            if (wide) {
                if (c >= 0xD800 && c < 0xDC00) { O.hi = (WCHAR)c; continue; }
                if (c >= 0xDC00 && c < 0xE000) { if (!O.hi) continue; c = 0x10000 + ((O.hi - 0xD800UL) << 10) + (c - 0xDC00); O.hi = 0; }
            }
            if (O.gfx && c >= 0x60 && c <= 0x7E) k = sign(decgfx[c - 0x60], o);
            else if (wide) k = sign(c, o);
            else { o[0] = (BYTE)c; k = 1; }
            if (r + k > (int)sizeof(run)) FLUSH();
            if (k) run[r++] = o[0];
            if (k > 1) run[r++] = o[1];
            continue;
        }
        FLUSH();
        if (c == 0x1B) { if (O.st == OSC) O.st = OSCESC; else if (O.st == STR) O.st = STRESC; else O.st = ESC; continue; }
        if (c == 0x18 || c == 0x1A) { O.st = GROUND; continue; }
        if (c < 0x20 && O.st != OSC && O.st != STR) switch (c) {               /* also in the middle of a sequence */
            case 7: WriteConsoleA(h, "\a", 1, &w, NULL); continue;
            case 8: if (info(h, &i) && i.dwCursorPosition.X) go(h, i.dwCursorPosition.X - 1, i.dwCursorPosition.Y); continue;
            case 9: if (info(h, &i)) { k = (i.dwCursorPosition.X | 7) + 1; go(h, k > i.dwSize.X - 1 ? i.dwSize.X - 1 : k, i.dwCursorPosition.Y); } continue;
            case 10: case 11: case 12: linefeed(h, !(g_xout & NLR)); continue;
            case 13: if (info(h, &i)) go(h, 0, i.dwCursorPosition.Y); continue;
            case 14: O.gfx = 1; continue;
            case 15: O.gfx = 0; continue;
            default: continue;
        }
        switch (O.st) {
        case ESC: escape(h, (WCHAR)c); break;
        case CSI:
            if (c >= '0' && c <= '9') { if (!O.np) O.np = 1; if (O.par[O.np - 1] < 100000) O.par[O.np - 1] = O.par[O.np - 1] * 10 + (int)(c - '0'); }
            else if (c == ';' || c == ':') { if (!O.np) O.np = 1; if (O.np < NPAR) { O.sub[O.np] = c == ':'; O.np++; } }
            else if (c >= '<' && c <= '?') O.priv = (int)c;
            else if (c >= 0x20 && c < 0x30) O.inter = (int)c;
            else if (c >= 0x40 && c < 0x7F) { O.st = GROUND; if (c == 'm' && !O.np) O.np = 1; csi(h, (WCHAR)c); }
            else if (c > 0x7F) O.st = GROUND;
            break;
        case OSC:
            if (c == 7 || c == 0x9C) { osc_end(); O.st = GROUND; }
            else if (O.nosc < 0) { if (c >= '0' && c <= '9') O.osc = O.osc * 10 + (int)(c - '0'); else if (c == ';') O.nosc = 0; else O.osc = -1; }
            else if (O.nosc < 199) { WCHAR u = (WCHAR)c; char b = (char)c; if (!wide) MultiByteToWideChar(CP_OEMCP, 0, &b, 1, &u, 1); O.title[O.nosc++] = u; }
            break;
        case OSCESC: osc_end(); O.st = GROUND; if (c != '\\') escape(h, (WCHAR)c); break;
        case STR: if (c == 7 || c == 0x9C) O.st = GROUND; break;
        case STRESC: O.st = c == '\\' ? GROUND : STR; break;
        case CHARSET: O.gfx = c == '0'; O.st = GROUND; break;
        case SKIP1: O.st = GROUND; break;
        default: break;                                                         /* 7Fh: nothing */
        }
    }
    FLUSH();
    finish(h);
}

/* ---- the functions ---- */
static int kind(HANDLE h, DWORD *mode)                 /* 0 no console, 1 input, 2 output */
{
    CONSOLE_SCREEN_BUFFER_INFO i;
    if (!GetConsoleMode(h, mode)) return 0;
    return GetConsoleScreenBufferInfo(h, &i) ? 2 : 1;
}
/* ftrace_ext.c, kex_WriteFile: 1 = written here */
int kex_convt_write(HANDLE h, const void *s, DWORD n, BOOL wide)
{
    DWORD m, le = GetLastError();
    if (kind(h, &m) != 2) { SetLastError(le); return 0; }
    LOCK(); vt(h, s, n, wide); UNLOCK();
    SetLastError(le); return 1;
}
BOOL KEXAPI kex_GetConsoleMode(HANDLE h, LPDWORD mode)
{
    DWORD m; int k;
    if (!g_xout && !g_xin) return GetConsoleMode(h, mode);
    k = kind(h, &m); if (!k) return GetConsoleMode(h, mode);
    *mode = m | (k == 2 ? g_xout : g_xin); return TRUE;
}
BOOL KEXAPI kex_SetConsoleMode(HANDLE h, DWORD mode)
{
    DWORD m; int k; CONSOLE_SCREEN_BUFFER_INFO i;
    if (!(mode & ~0x1FUL) && !(mode & 0x1C) && !g_xout && !g_xin) return SetConsoleMode(h, mode);      /* nothing new in it */
    k = kind(h, &m);
    if (!k) return SetConsoleMode(h, mode);
    if (mode & ~(k == 2 ? 0x1FUL : 0x3FFUL)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!SetConsoleMode(h, mode & (k == 2 ? 3 : 0x1F))) return FALSE;
    LOCK();
    if (k == 2) {
        if ((mode & VT) && !O.init && GetConsoleScreenBufferInfo(h, &i)) { O.init = 1; O.def = O.attr = i.wAttributes & 0xFF; O.fg = O.bg = -1; O.sfg = O.sbg = -1; O.bot = -1; }
        if (!(mode & VT)) { O.st = GROUND; O.pend = 0; }
        g_when = 0;
        g_xout = mode & 0x1C; kex_convt_out = (mode & (VT | 1)) == (VT | 1);
    } else { g_xin = mode & 0x3E0; kex_convt_in = (mode & 0x202) == 0x200; }   /* lines are still read and edited by Windows */
    UNLOCK();
    return TRUE;
}
BOOL KEXAPI kex_SetConsoleCursorPosition(HANDLE h, COORD c) { g_when = 0; O.pend = 0; return SetConsoleCursorPosition(h, c); }
BOOL KEXAPI kex_SetConsoleTextAttribute(HANDLE h, WORD a) { g_when = 0; return SetConsoleTextAttribute(h, a); }
typedef BOOL (WINAPI *T_WC)(HANDLE, const VOID *, DWORD, LPDWORD, LPVOID);
typedef BOOL (WINAPI *T_RC)(HANDLE, LPVOID, DWORD, LPDWORD, LPVOID);
BOOL KEXAPI kex_WriteConsoleA(HANDLE h, const VOID *s, DWORD n, LPDWORD put, LPVOID res)
{
    if (kex_convt_out && s && kex_convt_write(h, s, n, FALSE)) { if (put) *put = n; return TRUE; }
    return WriteConsoleA(h, s, n, put, res);
}
BOOL KEXAPI kex_WriteConsoleW(HANDLE h, const VOID *s, DWORD n, LPDWORD put, LPVOID res)
{
    static T_WC prev;
    if (kex_convt_out && s && kex_convt_write(h, s, n, TRUE)) { if (put) *put = n; return TRUE; }
    if (!prev) prev = (T_WC)(void *)kex_prev_impl("KERNEL32.DLL", "WriteConsoleW");
    return prev ? prev(h, s, n, put, res) : WriteConsoleW(h, s, n, put, res);
}

/* ---- keys as sequences ---- */
static BYTE q[64]; static int qn;
static void qs(const char *s) { while (*s && qn < (int)sizeof(q)) q[qn++] = (BYTE)*s++; }
static void key(const KEY_EVENT_RECORD *k)
{
    static const struct { BYTE vk, kind; char c; BYTE n; } t[] = { {VK_UP,1,'A',0},{VK_DOWN,1,'B',0},{VK_RIGHT,1,'C',0},{VK_LEFT,1,'D',0},{VK_HOME,1,'H',0},{VK_END,1,'F',0},
        {VK_F1,2,'P',0},{VK_F2,2,'Q',0},{VK_F3,2,'R',0},{VK_F4,2,'S',0},{VK_INSERT,3,0,2},{VK_DELETE,3,0,3},{VK_PRIOR,3,0,5},{VK_NEXT,3,0,6},
        {VK_F5,3,0,15},{VK_F6,3,0,17},{VK_F7,3,0,18},{VK_F8,3,0,19},{VK_F9,3,0,20},{VK_F10,3,0,21},{VK_F11,3,0,23},{VK_F12,3,0,24} };
    DWORD s = k->dwControlKeyState; int i, alt = (s & (LEFT_ALT_PRESSED | RIGHT_ALT_PRESSED)) != 0, ctl = (s & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED)) != 0, sh = (s & SHIFT_PRESSED) != 0;
    int mod = 1 + sh + 2 * alt + 4 * ctl; char a[16]; BYTE c = (BYTE)k->uChar.AsciiChar;
    if (!k->bKeyDown) return;
    for (i = 0; i < (int)(sizeof(t) / sizeof(t[0])); i++) if (t[i].vk == k->wVirtualKeyCode && (c == 0 || c == 0xE0)) {
        if (t[i].kind == 3) { seq(a, t[i].n, mod > 1 ? mod : -1, '~'); }
        else if (mod > 1) seq(a, 1, mod, t[i].c);
        else { a[0] = 0x1B; a[1] = t[i].kind == 2 || O.appkeys ? 'O' : '['; a[2] = t[i].c; a[3] = 0; }
        qs(a); return;
    }
    if (k->wVirtualKeyCode == VK_BACK) { if (alt) qs("\x1b"); q[qn++] = ctl ? 8 : 0x7F; return; }
    if (k->wVirtualKeyCode == VK_TAB && sh) { qs("\x1b[Z"); return; }
    if (!c && !(ctl && (k->wVirtualKeyCode == VK_SPACE || k->wVirtualKeyCode == '2'))) return;
    if (alt && !ctl) qs("\x1b");                            /* AltGr (Ctrl+Alt) makes the sign itself */
    q[qn++] = c;
}
/* -1: not ours */
int kex_convt_read(HANDLE h, void *buf, DWORD n, BOOL wide)
{
    INPUT_RECORD r; DWORD m, got; int k = 0;
    if (!n || kind(h, &m) != 1 || (m & ENABLE_LINE_INPUT)) return -1;
    for (;;) {
        LOCK();
        if (qn) {
            k = qn < (int)n ? qn : (int)n;
            if (wide) k = MultiByteToWideChar(GetConsoleCP(), 0, (LPCSTR)q, k, (WCHAR *)buf, k); else CopyMemory(buf, q, k);
            qn -= k; MoveMemory(q, q + k, qn); UNLOCK(); return k;
        }
        UNLOCK();
        if (!ReadConsoleInputA(h, &r, 1, &got)) return -1;
        if (got && r.EventType == KEY_EVENT) { LOCK(); if (qn < 40) key(&r.Event.KeyEvent); UNLOCK(); }
    }
}
BOOL KEXAPI kex_ReadConsoleA(HANDLE h, LPVOID buf, DWORD n, LPDWORD got, LPVOID res)
{
    int k;
    if (kex_convt_in && buf && (k = kex_convt_read(h, buf, n, FALSE)) >= 0) { if (got) *got = k; return TRUE; }
    return ReadConsoleA(h, buf, n, got, res);
}
BOOL KEXAPI kex_ReadConsoleW(HANDLE h, LPVOID buf, DWORD n, LPDWORD got, LPVOID res)
{
    static T_RC prev; int k;
    if (kex_convt_in && buf && (k = kex_convt_read(h, buf, n, TRUE)) >= 0) { if (got) *got = k; return TRUE; }
    if (!prev) prev = (T_RC)(void *)kex_prev_impl("KERNEL32.DLL", "ReadConsoleW");
    return prev ? prev(h, buf, n, got, res) : ReadConsoleW(h, buf, n, got, res);
}

/* ---- who shares this console (NT 5.1) ----
 * Windows 98 keeps no list. Its console is a process of its own (WINOA386.MOD): started by the first console program where there was none
 * (then it is that one's child), or an MS-DOS Prompt that starts the programs (then it is their parent). So: this process, and up to the
 * console the processes that started it; the MS-DOS Prompt's COMMAND.COM has no process, its WINOA386 stands for it. Programs ask to learn
 * whether they are alone, that is, started with a double click. Not in the list: other programs started from the same prompt. */
DWORD KEXAPI kex_GetConsoleProcessList(LPDWORD list, DWORD n)
{
    DWORD kex_pid_nt(DWORD real); static const char winoa[] = "WINOA386.MOD";
    struct { DWORD id, up; BYTE con; } p[128]; DWORD found[32], k = 0, cur = GetCurrentProcessId(), m; int np = 0, i, l, own; PROCESSENTRY32 e; HANDLE s, c;
    if (!list || !n) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    c = CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    own = c != INVALID_HANDLE_VALUE && GetConsoleMode(c, &m); if (c != INVALID_HANDLE_VALUE) CloseHandle(c);
    if (!own) { SetLastError(ERROR_INVALID_HANDLE); return 0; }
    s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (s != INVALID_HANDLE_VALUE) {
        e.dwSize = sizeof(e);
        if (Process32First(s, &e)) do {
            p[np].id = e.th32ProcessID; p[np].up = e.th32ParentProcessID; l = lstrlenA(e.szExeFile);
            p[np].con = l >= 12 && !lstrcmpiA(e.szExeFile + l - 12, winoa); np++;
        } while (np < 128 && Process32Next(s, &e));
        CloseHandle(s);
    }
    while (k < 31) {
        DWORD up = 0; BOOL isc = FALSE;
        found[k++] = cur;
        for (own = 0, i = 0; i < np; i++) { if (p[i].con && p[i].up == cur) own = 1; if (p[i].id == cur) up = p[i].up; }
        if (own || !up) break;                                          /* this one brought the console */
        for (own = 0, i = 0; i < np; i++) if (p[i].id == up) { own = 1; isc = p[i].con; }
        if (!own) break;                                                           /* its parent has ended */
        if (isc) { found[k++] = up; break; }
        cur = up;
    }
    if (k <= n) for (i = 0; i < (int)k; i++) list[i] = kex_pid_nt(found[i]);           /* too small: only the number, as on NT */
    return k;
}
