/* sbctl.c - probe: what a scroll bar control of a program's own class (Office 2010's NUIScrollbar) is sent for each scroll function with
 * SB_CTL, and what the caller gets back. SBCTL.EXE > out (subsystem 5.1 = modern, build with 4.0 for Windows' own answers) */
#include <windows.h>
#include <stdio.h>
static int g_min, g_max, g_pos; static UINT g_page;
static LRESULT CALLBACK wp(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m >= 0xE0 && m <= 0xEF) {
        SCROLLINFO *s = (SCROLLINFO *)l;
        printf("    msg %02x wParam %08lx lParam %08lx", m, (unsigned long)w, (unsigned long)l);
        if (m == 0xE9 || m == 0xEA) printf(" size %u mask %x min %d max %d page %u pos %d", s->cbSize, s->fMask, s->nMin, s->nMax, s->nPage, s->nPos);
        puts("");
        if (m == 0xE9) { if (s->fMask & SIF_RANGE) { g_min = s->nMin; g_max = s->nMax; } if (s->fMask & SIF_PAGE) g_page = s->nPage; if (s->fMask & SIF_POS) g_pos = s->nPos; return g_pos; }
        if (m == 0xEA) { s->nMin = g_min; s->nMax = g_max; s->nPage = g_page; s->nPos = g_pos; s->nTrackPos = g_pos; return TRUE; }
        if (m == 0xE0) { int o = g_pos; g_pos = (int)w; return o; }
        if (m == 0xE1) return g_pos;
        if (m == 0xE2 || m == 0xE6) { g_min = (int)w; g_max = (int)l; return g_pos; }
        if (m == 0xE3) { if (w) *(int *)w = g_min; if (l) *(int *)l = g_max; return 0; }
        return 0;
    }
    return DefWindowProcA(h, m, w, l);
}
int main(void)
{
    WNDCLASSA c = { 0 }; HWND p, h; int a, b, k; SCROLLINFO s; long r;
    setvbuf(stdout, 0, _IONBF, 0);
    c.lpfnWndProc = wp; c.hInstance = GetModuleHandleA(0); c.lpszClassName = "SBProbe"; RegisterClassA(&c);
    p = CreateWindowA("STATIC", "", WS_OVERLAPPED, 0, 0, 300, 200, 0, 0, c.hInstance, 0);
    for (k = 0; k < 2; k++) {
        h = CreateWindowA(k ? "SCROLLBAR" : "SBProbe", "", WS_CHILD | WS_VISIBLE, 0, 0, 200, 16, p, 0, c.hInstance, 0);
        printf("== %s\n", k ? "Windows' control" : "own class");
        puts("SetScrollRange 2128..2932"); r = SetScrollRange(h, SB_CTL, 2128, 2932, FALSE); printf("  = %ld\n", r);
        ZeroMemory(&s, sizeof s); s.cbSize = sizeof s; s.fMask = SIF_PAGE; s.nPage = 50; puts("SetScrollInfo page 50"); r = SetScrollInfo(h, SB_CTL, &s, TRUE); printf("  = %ld\n", r);
        puts("SetScrollPos 2500"); r = SetScrollPos(h, SB_CTL, 2500, TRUE); printf("  = %ld\n", r);
        puts("SetScrollPos 2600"); r = SetScrollPos(h, SB_CTL, 2600, TRUE); printf("  = %ld\n", r);
        a = b = -1; puts("GetScrollRange"); r = GetScrollRange(h, SB_CTL, &a, &b); printf("  = %ld: %d..%d\n", r, a, b);
        puts("GetScrollPos"); r = GetScrollPos(h, SB_CTL); printf("  = %ld\n", r);
        s.fMask = SIF_ALL; puts("GetScrollInfo"); r = GetScrollInfo(h, SB_CTL, &s); printf("  = %ld: %d..%d page %u pos %d\n", r, s.nMin, s.nMax, s.nPage, s.nPos);
        puts("EnableScrollBar"); r = EnableScrollBar(h, SB_CTL, ESB_DISABLE_BOTH); printf("  = %ld\n", r);
    }
    puts("done"); return 0;
}
