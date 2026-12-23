/*
 * kexwbrk.c - KEXWBRK.DLL: a language-neutral word breaker (IWordBreaker). KernelEx-NG, build NEXT.
 *
 * Windows 2000 and XP carry word breakers for the Indexing Service and list them under
 * HKLM\SYSTEM\CurrentControlSet\Control\ContentIndex\Language\<name> (Locale, WBreakerClass). Programs use them for searches of
 * their own: Outlook 2010 cuts what is typed into the search box into words with the breaker of the user's language, and
 * if there is none (or only one of the old ones it does not want) with the one of locale 0, "Neutral". Windows 98 has neither
 * the key nor a breaker: the search ended with E_FAIL before a folder was looked at, and the list stayed as it was.
 *
 * Rules: a run of letters, digits, marks (accents, vowel signs, points) and '_' is a word; an apostrophe or a joiner (U+200C/D)
 * between two letters belongs to it ("don't");
 * each ideograph and kana is a word of its own; the rest separates words. Written from the documentation of the interface
 * (indexsrv.h). No phrases are recognised, there is no stemmer. Imports KERNEL32 and MSVCRT only. No SSE.
 */
#define COBJMACROS
#define CINTERFACE
#include <windows.h>
#include <objbase.h>
#include <indexsrv.h>

#define E_END_OF_TEXT ((HRESULT)0x80041780L)       /* WBREAK_E_END_OF_TEXT */
#define ISIID(a, b) (!memcmp((a), (b), sizeof(GUID)))
static const GUID CLSID_KexWBrk = {0x694F9B41,0xDDBD,0x47CD,{0x91,0xC9,0x2E,0x1F,0x0B,0x5A,0x87,0x36}};     /* {694F9B41-DDBD-47CD-91C9-2E1F0B5A8736} */
static const GUID I_Unknown = {0x00000000,0x0000,0x0000,{0xC0,0,0,0,0,0,0,0x46}}, I_ClassFactory = {0x00000001,0x0000,0x0000,{0xC0,0,0,0,0,0,0,0x46}};
static const GUID I_WordBreaker = {0xD53552C8,0x77E3,0x101A,{0xB5,0x52,0x08,0x00,0x2B,0x33,0xB0,0xE6}};
static LONG g_objs;

typedef struct { const IWordBreakerVtbl *vt; LONG ref; ULONG max; } WB;

static HRESULT WINAPI wb_qi(IWordBreaker *t, REFIID iid, void **pv)
{
    if (!pv) return E_POINTER;
    if (ISIID(iid, &I_Unknown) || ISIID(iid, &I_WordBreaker)) { *pv = t; InterlockedIncrement(&((WB *)t)->ref); return S_OK; }
    *pv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI wb_addref(IWordBreaker *t) { return (ULONG)InterlockedIncrement(&((WB *)t)->ref); }
static ULONG WINAPI wb_release(IWordBreaker *t)
{
    LONG r = InterlockedDecrement(&((WB *)t)->ref);
    if (!r) { HeapFree(GetProcessHeap(), 0, t); InterlockedDecrement(&g_objs); }
    return (ULONG)r;
}
static HRESULT WINAPI wb_init(IWordBreaker *t, WINBOOL query, ULONG maxtok, WINBOOL *lic)
{
    (void)query;
    if (!lic) return E_INVALIDARG;
    ((WB *)t)->max = maxtok ? maxtok : 256; *lic = FALSE;
    return S_OK;
}

/* what separates words from U+0080 on: the ranges of punctuation, symbols, spaces and controls (Unicode's general category
 * P, S, Z, C; unassigned characters between two of them count with them). Everything else is a letter, digit or mark. A table and
 * not GetStringTypeW: that has no answer for a program without KernelEx, and it does not count vowel signs and points as letters. */
static const WCHAR g_sep[][2] = {
    {0x0080,0x00A9}, {0x00AB,0x00B1}, {0x00B4,0x00B4}, {0x00B6,0x00B8}, {0x00BB,0x00BB}, {0x00BF,0x00BF}, {0x00D7,0x00D7}, {0x00F7,0x00F7}, {0x02C2,0x02C5}, {0x02D2,0x02DF}, {0x02E5,0x02EB}, {0x02ED,0x02ED},
    {0x02EF,0x02FF}, {0x0375,0x0375}, {0x037E,0x037E}, {0x0384,0x0385}, {0x0387,0x0387}, {0x03F6,0x03F6}, {0x0482,0x0482}, {0x055A,0x055F}, {0x0589,0x058F}, {0x05BE,0x05BE}, {0x05C0,0x05C0}, {0x05C3,0x05C3},
    {0x05C6,0x05C6}, {0x05F3,0x060F}, {0x061B,0x061F}, {0x066A,0x066D}, {0x06D4,0x06D4}, {0x06DD,0x06DE}, {0x06E9,0x06E9}, {0x06FD,0x06FE}, {0x0700,0x070F}, {0x07F6,0x07F9}, {0x07FE,0x07FF}, {0x0830,0x083E},
    {0x085E,0x085E}, {0x0888,0x0888}, {0x0890,0x0891}, {0x08E2,0x08E2}, {0x0964,0x0965}, {0x0970,0x0970}, {0x09F2,0x09F3}, {0x09FA,0x09FB}, {0x09FD,0x09FD}, {0x0A76,0x0A76}, {0x0AF0,0x0AF1}, {0x0B70,0x0B70},
    {0x0BF3,0x0BFA}, {0x0C77,0x0C77}, {0x0C7F,0x0C7F}, {0x0C84,0x0C84}, {0x0D4F,0x0D4F}, {0x0D79,0x0D79}, {0x0DF4,0x0DF4}, {0x0E3F,0x0E3F}, {0x0E4F,0x0E4F}, {0x0E5A,0x0E5B}, {0x0F01,0x0F17}, {0x0F1A,0x0F1F},
    {0x0F34,0x0F34}, {0x0F36,0x0F36}, {0x0F38,0x0F38}, {0x0F3A,0x0F3D}, {0x0F85,0x0F85}, {0x0FBE,0x0FC5}, {0x0FC7,0x0FDA}, {0x104A,0x104F}, {0x109E,0x109F}, {0x10FB,0x10FB}, {0x1360,0x1368}, {0x1390,0x1399},
    {0x1400,0x1400}, {0x166D,0x166E}, {0x1680,0x1680}, {0x169B,0x169C}, {0x16EB,0x16ED}, {0x1735,0x1736}, {0x17D4,0x17D6}, {0x17D8,0x17DB}, {0x1800,0x180A}, {0x180E,0x180E}, {0x1940,0x1945}, {0x19DE,0x19FF},
    {0x1A1E,0x1A1F}, {0x1AA0,0x1AA6}, {0x1AA8,0x1AAD}, {0x1B5A,0x1B6A}, {0x1B74,0x1B7E}, {0x1BFC,0x1BFF}, {0x1C3B,0x1C3F}, {0x1C7E,0x1C7F}, {0x1CC0,0x1CC7}, {0x1CD3,0x1CD3}, {0x1FBD,0x1FBD}, {0x1FBF,0x1FC1},
    {0x1FCD,0x1FCF}, {0x1FDD,0x1FDF}, {0x1FED,0x1FEF}, {0x1FFD,0x206F}, {0x207A,0x207E}, {0x208A,0x208E}, {0x20A0,0x20C0}, {0x2100,0x2101}, {0x2103,0x2106}, {0x2108,0x2109}, {0x2114,0x2114}, {0x2116,0x2118},
    {0x211E,0x2123}, {0x2125,0x2125}, {0x2127,0x2127}, {0x2129,0x2129}, {0x212E,0x212E}, {0x213A,0x213B}, {0x2140,0x2144}, {0x214A,0x214D}, {0x214F,0x214F}, {0x218A,0x244A}, {0x249C,0x24E9}, {0x2500,0x2775},
    {0x2794,0x2BFF}, {0x2CE5,0x2CEA}, {0x2CF9,0x2CFC}, {0x2CFE,0x2CFF}, {0x2D70,0x2D70}, {0x2E00,0x2E2E}, {0x2E30,0x3004}, {0x3008,0x3020}, {0x3030,0x3030}, {0x3036,0x3037}, {0x303D,0x303F}, {0x309B,0x309C},
    {0x30A0,0x30A0}, {0x30FB,0x30FB}, {0x3190,0x3191}, {0x3196,0x319F}, {0x31C0,0x31EF}, {0x3200,0x321E}, {0x322A,0x3247}, {0x3250,0x3250}, {0x3260,0x327F}, {0x328A,0x32B0}, {0x32C0,0x33FF}, {0x4DC0,0x4DFF},
    {0xA490,0xA4C6}, {0xA4FE,0xA4FF}, {0xA60D,0xA60F}, {0xA673,0xA673}, {0xA67E,0xA67E}, {0xA6F2,0xA716}, {0xA720,0xA721}, {0xA789,0xA78A}, {0xA828,0xA82B}, {0xA836,0xA839}, {0xA874,0xA877}, {0xA8CE,0xA8CF},
    {0xA8F8,0xA8FA}, {0xA8FC,0xA8FC}, {0xA92E,0xA92F}, {0xA95F,0xA95F}, {0xA9C1,0xA9CD}, {0xA9DE,0xA9DF}, {0xAA5C,0xAA5F}, {0xAA77,0xAA79}, {0xAADE,0xAADF}, {0xAAF0,0xAAF1}, {0xAB5B,0xAB5B}, {0xAB6A,0xAB6B},
    {0xABEB,0xABEB}, {0xE000,0xF8FF}, {0xFB29,0xFB29}, {0xFBB2,0xFBC2}, {0xFD3E,0xFD4F}, {0xFDCF,0xFDCF}, {0xFDFC,0xFDFF}, {0xFE10,0xFE19}, {0xFE30,0xFE6B}, {0xFEFF,0xFF0F}, {0xFF1A,0xFF20}, {0xFF3B,0xFF40},
    {0xFF5B,0xFF65}, {0xFFE0,0xFFFD},
};
enum { C_SEP, C_WORD, C_ONE, C_APO };
static int cls(WCHAR c)
{
    int a = 0, b = sizeof(g_sep) / sizeof(g_sep[0]) - 1, m;
    if (c < 0x80) return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' ? C_WORD : c == '\'' ? C_APO : C_SEP;
    if (c == 0x2019 || c == 0x200C || c == 0x200D) return C_APO;         /* the joiners of Persian and Indic words: inside a word only */
    if ((c >= 0x3041 && c <= 0x30FF && c != 0x30FB && c != 0x30A0) || (c >= 0x3400 && c <= 0x9FFF) || (c >= 0xF900 && c <= 0xFAFF)) return C_ONE;
    while (a <= b) { m = (a + b) / 2; if (c < g_sep[m][0]) b = m - 1; else if (c > g_sep[m][1]) a = m + 1; else return C_SEP; }
    return C_WORD;
}
static HRESULT WINAPI wb_break(IWordBreaker *t, TEXT_SOURCE *s, IWordSink *ws, IPhraseSink *ps)
{
    ULONG max = ((WB *)t)->max, i, n, had; int more = 1, force = 0, k; HRESULT hr;
    (void)ps;
    if (!s) return E_INVALIDARG;
    if (!ws) return S_OK;
    for (;;) {
        while (s->iCur < s->iEnd) {
            const WCHAR *b = s->awcBuffer;
            if ((k = cls(b[s->iCur])) == C_SEP || k == C_APO) {
                {
                    if (b[s->iCur] == 0x2029 && FAILED(hr = IWordSink_PutBreak(ws, WORDREP_BREAK_EOP))) return hr;
                    if ((b[s->iCur] == '.' || b[s->iCur] == '!' || b[s->iCur] == '?') && s->iCur + 1 < s->iEnd && b[s->iCur + 1] <= ' '
                        && FAILED(hr = IWordSink_PutBreak(ws, WORDREP_BREAK_EOS))) return hr;
                }
                s->iCur++; continue;
            }
            i = s->iCur + 1;
            if (k == C_WORD) for (; i < s->iEnd && i - s->iCur < max; i++) {
                k = cls(b[i]);
                if (k == C_WORD) continue;
                if (k != C_APO || i + 1 >= s->iEnd || cls(b[i + 1]) != C_WORD) break;
            }
            n = i - s->iCur;
            if (more && !force && n < max && (i >= s->iEnd || (i + 1 >= s->iEnd && cls(b[i]) == C_APO))) break;   /* may go on in the next buffer */
            if (FAILED(hr = IWordSink_PutWord(ws, n, b + s->iCur, n, s->iCur))) return hr;
            s->iCur = i; force = 0;
        }
        if (!more) return S_OK;
        had = s->iEnd - s->iCur;                  /* the text source keeps [iCur, iEnd) and adds to it */
        if (!s->pfnFillTextBuffer || FAILED(((HRESULT (WINAPI *)(TEXT_SOURCE *))s->pfnFillTextBuffer)(s))) more = 0;
        else if (s->iEnd - s->iCur <= had) { if (had) force = 1; else more = 0; }   /* no room: a word as long as the buffer goes out as it is */
    }
}
static HRESULT WINAPI wb_compose(IWordBreaker *t, const WCHAR *noun, ULONG cn, const WCHAR *mod, ULONG cm, ULONG att, WCHAR *out, ULONG *pc)
{
    ULONG need = cm + 1 + cn + 1, have; (void)t; (void)att;
    if (!pc || !out || (cn && !noun) || (cm && !mod)) return E_INVALIDARG;
    have = *pc; *pc = need;
    if (have < need) return (HRESULT)0x80041783L;     /* WBREAK_E_BUFFER_TOO_SMALL */
    memcpy(out, mod, cm * sizeof(WCHAR)); out[cm] = ' '; memcpy(out + cm + 1, noun, cn * sizeof(WCHAR)); out[need - 1] = 0; *pc = need - 1;
    return S_OK;
}
static HRESULT WINAPI wb_license(IWordBreaker *t, const WCHAR **p)
{
    static const WCHAR w[] = L"KernelEx-NG"; (void)t;
    if (!p) return E_INVALIDARG;
    *p = w; return S_OK;
}
static const IWordBreakerVtbl g_wbvt = { wb_qi, wb_addref, wb_release, wb_init, wb_break, wb_compose, wb_license };

static HRESULT WINAPI cf_qi(IClassFactory *t, REFIID iid, void **pv)
{
    if (!pv) return E_POINTER;
    if (ISIID(iid, &I_Unknown) || ISIID(iid, &I_ClassFactory)) { *pv = t; return S_OK; }
    *pv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cf_ref(IClassFactory *t) { (void)t; return 2; }
static HRESULT WINAPI cf_create(IClassFactory *t, IUnknown *outer, REFIID iid, void **pv)
{
    WB *o; HRESULT hr; (void)t;
    if (!pv) return E_POINTER;
    *pv = NULL; if (outer) return CLASS_E_NOAGGREGATION;
    if (!(o = (WB *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *o))) return E_OUTOFMEMORY;
    o->vt = &g_wbvt; o->ref = 1; o->max = 256; InterlockedIncrement(&g_objs);
    hr = wb_qi((IWordBreaker *)o, iid, pv); wb_release((IWordBreaker *)o);
    return hr;
}
static HRESULT WINAPI cf_lock(IClassFactory *t, BOOL l) { (void)t; if (l) InterlockedIncrement(&g_objs); else InterlockedDecrement(&g_objs); return S_OK; }
static const IClassFactoryVtbl g_cfvt = { cf_qi, cf_ref, cf_ref, cf_create, cf_lock };
static IClassFactory g_cf = { (IClassFactoryVtbl *)&g_cfvt };

HRESULT WINAPI DllGetClassObject(REFCLSID c, REFIID iid, void **pv)
{
    if (!pv) return E_POINTER;
    *pv = NULL;
    return ISIID(c, &CLSID_KexWBrk) ? cf_qi(&g_cf, iid, pv) : CLASS_E_CLASSNOTAVAILABLE;
}
HRESULT WINAPI DllCanUnloadNow(void) { return g_objs ? S_FALSE : S_OK; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD why, LPVOID r) { (void)r; if (why == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(h); return TRUE; }
