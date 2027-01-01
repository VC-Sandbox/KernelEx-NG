/* convt.c - the console modes of Windows 10 (escape sequences for output, 4h, and input, 200h): writes sequences and reads the screen back.
 * usage: CONVT <log> [keep]   in an MS-DOS Prompt window; keep: leaves the screen as the last test made it. exit code: number of failures
 * i686-w64-mingw32-gcc -O1 -o CONVT.EXE convt.c -Wl,--major-subsystem-version,6 -Wl,--minor-subsystem-version,0 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
static FILE *o; static int bad; static HANDLE H, I; static int W, VH, T;
static void ck(const char *n, int ok, long a, long b) { fprintf(o, "%s  %s (%ld, %ld)\n", ok ? "ok  " : "FAIL", n, a, b); fflush(o); bad += !ok; }
static void w(const char *s) { DWORD k; WriteFile(H, s, strlen(s), &k, NULL); }
static void ww(const WCHAR *s) { DWORD k = 0; WriteConsoleW(H, s, wcslen(s), &k, NULL); if (k != wcslen(s)) ck("WriteConsoleW count", 0, k, wcslen(s)); }
static COORD cur(void) { CONSOLE_SCREEN_BUFFER_INFO i; COORD c; GetConsoleScreenBufferInfo(H, &i); W = i.dwSize.X; T = i.srWindow.Top; VH = i.srWindow.Bottom - T + 1; c = i.dwCursorPosition; c.Y -= T; return c; }
static void at(const char *n, int x, int y) { COORD c = cur(); ck(n, c.X == x && c.Y == y, c.X, c.Y); }
static void row(const char *n, int x, int y, const char *want)
{
    char b[200]; DWORD k; COORD c; int l = strlen(want); c.X = x; c.Y = y + T; memset(b, 0, sizeof(b)); ReadConsoleOutputCharacterA(H, b, l, c, &k);
    ck(n, !memcmp(b, want, l), (BYTE)b[0], (BYTE)want[0]); if (memcmp(b, want, l)) fprintf(o, "      [%s] wanted [%s]\n", b, want);
}
static WORD at1(int x, int y) { WORD a = 0; DWORD k; COORD c; c.X = x; c.Y = y + T; ReadConsoleOutputAttribute(H, &a, 1, c, &k); return a; }
static void col(const char *n, int x, int y, int want) { int a = at1(x, y) & 0xFF; ck(n, a == want, a, want); }
static void key(int vk, int ch, int st) { INPUT_RECORD r; DWORD k; memset(&r, 0, sizeof(r)); r.EventType = KEY_EVENT; r.Event.KeyEvent.bKeyDown = TRUE; r.Event.KeyEvent.wRepeatCount = 1; r.Event.KeyEvent.wVirtualKeyCode = vk; r.Event.KeyEvent.uChar.AsciiChar = ch; r.Event.KeyEvent.dwControlKeyState = st; WriteConsoleInputA(I, &r, 1, &k); }
static void rd(const char *n, const char *want) { char b[64]; DWORD k = 0; memset(b, 0, sizeof(b)); ReadFile(I, b, 60, &k, NULL); ck(n, k == strlen(want) && !memcmp(b, want, k), k, strlen(want)); if (strcmp(b, want)) { DWORD j; fprintf(o, "     "); for (j = 0; j < k; j++) fprintf(o, " %02x", (BYTE)b[j]); fprintf(o, "\n"); } }
int main(int argc, char **argv)
{
    DWORD mo, mi, m, t; WCHAR wb[16]; int i, d; char big[200];
    if (argc < 2 || !(o = fopen(argv[1], "w"))) return 99;
    H = CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL); I = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
    ck("console", GetConsoleMode(H, &mo) && GetConsoleMode(I, &mi), mo, mi); cur(); fprintf(o, "      %d x %d, code page %u\n", W, VH, GetConsoleOutputCP());
    system("cls"); WriteConsoleW(H, L"wide", 4, &t, NULL); row("WriteConsoleW in the old mode", 0, 0, "wide");
    SetLastError(0); ck("unknown output mode refused", !SetConsoleMode(H, 0x8003) && GetLastError() == 87, GetLastError(), 87);
    SetLastError(0); ck("unknown input mode refused", !SetConsoleMode(I, 0x8000) && GetLastError() == 87, GetLastError(), 87);
    ck("output mode 0Fh", SetConsoleMode(H, 0xF), GetLastError(), 0); m = 0; GetConsoleMode(H, &m); ck("  read back", m == 0xF, m, 0xF);
    SetLastError(0); if (!SetConsoleMode(H, 0xF)) { fprintf(o, "%d failed, no such mode here\n", bad); return bad; }
    d = at1(W - 1, VH - 1) & 0xFF;
    w("\x1b[2J\x1b[H"); at("clear and home", 0, 0); w("abc\x1b[5;10Hdef"); at("position", 12, 4); row("  text", 9, 4, "def"); row("  text before", 0, 0, "abc ");
    w("\x1b[2A"); at("up", 12, 2); w("\x1b[3B"); at("down", 12, 5); w("\x1b[4D"); at("left", 8, 5); w("\x1b[2C"); at("right", 10, 5); w("\x1b[7G"); at("column", 6, 5); w("\x1b[99;999H"); at("no further than the corner", W - 1, VH - 1);
    w("\x1b[H\x1b[31mr\x1b[92;44mg\x1b[0;1mb\x1b[7mi\x1b[0mn"); col("red", 0, 0, 4); col("light green on blue", 1, 0, 0x1A); col("bold", 2, 0, d | 8); col("reverse bold", 3, 0, (d >> 4) | ((d & 15) | 8) << 4); col("default", 4, 0, d);
    w("\x1b[38;5;196mx\x1b[38;2;0;170;170my\x1b[38;5;232mz\x1b[0m"); col("256 colours", 5, 0, 12); col("24 bit", 6, 0, 3); col("nearly black stays visible", 7, 0, 8);
    w("\x1b[38:2::255:255:255mw\x1b[4:3mu\x1b[0m"); col("colons", 8, 0, 15); col("  4:3 is no colour", 9, 0, 15);
    w("\x1b[3;1H12345\x1b[3D\x1b[K"); row("erase to the end of the line", 0, 2, "12   "); w("\x1b[3;1H12345\x1b[3D\x1b[1K"); row("erase from the start", 0, 2, "   45"); w("\x1b[3;1H12345\x1b[2K"); row("erase the line", 0, 2, "     ");
    w("\x1b[3;1H12345\x1b[3;2H\x1b[2P"); row("delete characters", 0, 2, "145  "); w("\x1b[2@"); row("insert characters", 0, 2, "1  45"); w("\x1b[4;1H\x1b[X"); 
    w("\x1b[2J\x1b[1;1HA\x1b[2;1HB\x1b[3;1HC\x1b[2;1H\x1b[L"); row("insert a line", 0, 2, "B"); row("  blank", 0, 1, " "); w("\x1b[M"); row("delete a line", 0, 1, "B"); row("  next", 0, 2, "C");
    w("\x1b[2;4r\x1b[4;1HX\n"); row("margins: above stays", 0, 0, "A"); row("  scrolled", 0, 1, "C"); row("  X went up", 0, 2, "X"); w("\x1b[r");
    memset(big, 'L', W); big[W] = 0; w("\x1b[2J\x1b[H"); w(big); at("full line: cursor waits", W - 1, 0); w("M"); at("  next goes below", 1, 1); row("  there", 0, 1, "M");
    w("\x1b[5;1Hq\nr"); row("line feed alone keeps the column", 1, 5, "r"); SetConsoleMode(H, 7); w("\x1b[5;1Hq\nr"); row("  without mode 8 it does not", 0, 5, "r"); w("\x1b[H"); w(big); at("  and the line wraps at once", 0, 1); SetConsoleMode(H, 0xF);
    { char e[12]; sprintf(e, "\x1b[%d;1H", VH); w("\x1b[2J\x1b[HTOP\x1b[2;1HTWO"); w(e); w("END\r\n"); row("scroll at the bottom", 0, 0, "TWO"); row("  last line went up", 0, VH - 2, "END"); at("  cursor", 0, VH - 1); }
    w("\x1b[2J\x1b[H\x1b"); w("["); w("3"); w("2mpart\x1b[0m"); row("sequence in pieces", 0, 0, "part"); col("  colour", 0, 0, 2);
    w("\x1b[2;1H\x1b]0;convt title\x07T\x1b]8;;http://x\x1b\\U\x1bPq#0\x1b\\V\x1b[?2004h\x1b[>4;1m\x1b[2 qW"); row("titles, links and the rest leave nothing", 0, 1, "TUVW "); GetConsoleTitleA(big, 100); ck("title", !strncmp(big, "convt title", 11), big[0], 'c');
    w("\x1b[3;1H"); ww(L"\x256D\x2500\x2501\x256E\x276F\x2714\x2192\x2022\x2026\x00e9\xD83D\xDE00z"); { BYTE g[13] = { 0xDA,0xC4,0xC4,0xBF,'>','v',0x1A,0x07,'.',0x82,'?',' ','z' }, b[14]; DWORD k; COORD c; c.X = 0; c.Y = 2 + T; ReadConsoleOutputCharacterA(H, (char *)b, 13, c, &k); ck("signs", !memcmp(b, g, 13), b[0], g[0]); for (i = 0; i < 13; i++) fprintf(o, " %02x", b[i]); fprintf(o, "\n"); } at("  cells", 13, 2);
    w("\x1b[4;1H\x1b(0lqk\x1b(B-"); row("line drawing set", 0, 3, "\xDA\xC4\xBF-");
    w("\x1b[5;5H\x1b" "7\x1b[HA\x1b" "8B"); row("save and restore", 4, 4, "B"); w("\x1b[?25l"); { CONSOLE_CURSOR_INFO c; GetConsoleCursorInfo(H, &c); ck("cursor hidden", !c.bVisible, c.bVisible, 0); w("\x1b[?25h"); GetConsoleCursorInfo(H, &c); ck("cursor shown", c.bVisible, c.bVisible, 1); }
    w("\x1b[6;1Hmain\x1b[?1049h"); row("other screen: empty", 0, 5, "    "); w("\x1b[6;1Hover\x1b[?1049l"); row("  and back", 0, 5, "main"); at("  cursor", 4, 5);
    FlushConsoleInputBuffer(I); ck("input mode 200h", SetConsoleMode(I, 0x200), GetLastError(), 0); m = 0; GetConsoleMode(I, &m); ck("  read back", m == 0x200, m, 0x200);
    key(VK_UP, 0, 0); rd("up", "\x1b[A"); key(VK_DOWN, 0, LEFT_CTRL_PRESSED); rd("ctrl down", "\x1b[1;5B"); key(VK_DELETE, 0, 0); rd("delete", "\x1b[3~"); key(VK_F1, 0, 0); rd("F1", "\x1bOP"); key(VK_F12, 0, SHIFT_PRESSED); rd("shift F12", "\x1b[24;2~");
    key('A', 'a', 0); rd("a", "a"); key(VK_RETURN, 13, 0); rd("enter", "\r"); key(VK_BACK, 8, 0); rd("backspace", "\x7f"); key('X', 'x', LEFT_ALT_PRESSED); rd("alt x", "\x1bx"); key('C', 3, LEFT_CTRL_PRESSED); rd("ctrl c", "\x03"); key(VK_TAB, 9, SHIFT_PRESSED); rd("shift tab", "\x1b[Z");
    w("\x1b[?1h"); key(VK_LEFT, 0, 0); rd("application cursor keys", "\x1bOD"); w("\x1b[?1l"); w("\x1b[3;7H\x1b[6n"); { char b[32] = ""; DWORD k, n = 0; while (n < 6) { if (!ReadFile(I, b + n, 20, &k, NULL) || !k) break; n += k; } ck("where is the cursor", !strcmp(b, "\x1b[3;7R"), n, 6); }
    key(VK_RIGHT, 0, 0); t = 0; ReadConsoleW(I, wb, 15, &t, NULL); ck("ReadConsoleW", t == 3 && wb[0] == 27 && wb[1] == '[' && wb[2] == 'C', t, wb[0]);
    ck("mode of a mouse reader (88h)", SetConsoleMode(I, 0x88), GetLastError(), 0); SetConsoleMode(I, mi); m = 0; GetConsoleMode(I, &m); ck("old input mode back", m == mi, m, mi);
    {   /* plain text until the cursor is on the line Windows 98 does not tell of (25 of 24), then sequences again */
        CONSOLE_SCREEN_BUFFER_INFO i2; DWORD ids[8], c; SetConsoleMode(H, 3); for (i = 0; i < 30; i++) { sprintf(big, "fill %d\r\n", i); WriteConsoleA(H, big, strlen(big), &c, NULL); }
        GetConsoleScreenBufferInfo(H, &i2); fprintf(o, "      cursor on line %d of %d\n", i2.dwCursorPosition.Y + 1, i2.dwSize.Y); SetConsoleMode(H, 0xF);
        w("\x1b[?1049h\x1b[Hmenu\x1b[?1049l"); w("one\r\ntwo\r\n"); cur(); row("full screen: old text above", 0, VH - 4, "fill 29 "); row("  new text below", 0, VH - 3, "one     "); row("  next", 0, VH - 2, "two     "); at("  cursor", 0, VH - 1);
        c = ((DWORD (WINAPI *)(DWORD *, DWORD))GetProcAddress(GetModuleHandleA("KERNEL32"), "GetConsoleProcessList")) ? ((DWORD (WINAPI *)(DWORD *, DWORD))GetProcAddress(GetModuleHandleA("KERNEL32"), "GetConsoleProcessList"))(ids, 8) : 0;
        ck("GetConsoleProcessList: this process first", c >= 1 && ids[0] == GetCurrentProcessId(), c, 1); }
    w("\x1b[2J\x1b[H"); t = GetTickCount(); for (i = 0; i < 200; i++) { sprintf(big, "\x1b[%dm%3d some text in a line\x1b[0m and more\x1b[K\r\n", 31 + i % 7, i); w(big); } t = GetTickCount() - t; fprintf(o, "      200 lines in %lu ms\n", t);
    if (argc < 3) w("\x1b[2J\x1b[H"); SetConsoleMode(H, mo); GetConsoleMode(H, &m); ck("old output mode back", m == mo, m, mo); w("\x1b[31m!\r\n"); fprintf(o, "%d failed\n", bad); fclose(o); return bad;
}
