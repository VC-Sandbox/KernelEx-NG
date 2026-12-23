/*
 * kexwbrk.c - KEXWBRK.DLL: a language-neutral word breaker (IWordBreaker). KernelEx-NG, build NEXT.
 *
 * Windows 2000 and XP carry word breakers for the Indexing Service and list them under
 * HKLM\SYSTEM\CurrentControlSet\Control\ContentIndex\Language\<name> (Locale, WBreakerClass). Programs use them for searches of
 * their own: Outlook 2010 cuts what is typed into the search box into words with the breaker of the user's language, and
 * if there is none (or only one of the old ones it does not want) with the one of locale 0, "Neutral". Windows 98 has neither
 * the key nor a breaker: the search ended with E_FAIL before a folder was looked at, and the list stayed as it was.
 *
 * Rules: a run of letters, digits, combining marks and '_' is a word; an apostrophe between two letters belongs to it ("don't");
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

enum { C_SEP, C_WORD, C_ONE, C_APO };
static int cls(WCHAR c)
{
    WORD t;
    if (c < 0x80) return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' ? C_WORD : c == '\'' ? C_APO : C_SEP;
    if (c == 0x2019) return C_APO;
    if ((c >= 0x3041 && c <= 0x30FF && c != 0x30FB) || (c >= 0x3400 && c <= 0x9FFF) || (c >= 0xF900 && c <= 0xFAFF)) return C_ONE;
    if ((c >= 0x0300 && c <= 0x036F) || (c >= 0xD800 && c <= 0xDFFF)) return C_WORD;
    return GetStringTypeW(CT_CTYPE1, &c, 1, &t) && (t & (C1_ALPHA | C1_DIGIT)) ? C_WORD : C_SEP;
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
