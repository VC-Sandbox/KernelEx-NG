/* variant_ext.c - 64-bit integers in VARIANTs (VT_I8, VT_UI8) and typed vectors for modern programs (build NEXT).
 *
 * Windows XP's OLEAUT32 knows them, Windows 98's (2.40) answers DISP_E_BADVARTYPE in every function, even VariantClear
 * (probe vari8.c: the only two types it lacks). SharePoint Workspace / Groove 2010 keeps 64-bit numbers of its database in VARIANTs and
 * ended at start when VariantClear failed. Windows' function always runs first; only its refusal of these two types is handled
 * here. Conversions go through DECIMAL, which holds every 64-bit integer exactly and which Windows 98 converts itself. */
#include "kexnt_common.h"
FARPROC kex_prev_impl(LPCSTR dll, LPCSTR name);

#define K_BADVARTYPE  ((HRESULT)0x80020008L)
#define K_OVERFLOW    ((HRESULT)0x8002000AL)
#define VT_BYREF_ 0x4000
#define VT_ARRAY_ 0x2000
#define T_DEC 14
#define T_I8  20
#define T_UI8 21

typedef struct { WORD vt, r1, r2, r3; union { ULONGLONG u; LONGLONG i; double d; float f; void *p; } v; } KVAR;   /* 16 bytes */
typedef struct { WORD vt; BYTE scale, sign; DWORD hi; ULONGLONG lo; } KDEC;                                       /* a VT_DECIMAL VARIANT */
typedef struct { USHORT dims, features; ULONG cb, locks; void *data; } KSA;

static void *prev(void **slot, const char *name)
{
    if (!*slot) *slot = (void *)kex_prev_impl("OLEAUT32.DLL", name);
    return *slot;
}
#define PREV(T, name) static void *slot; T fn = (T)prev(&slot, name); if (!fn) return E_NOTIMPL

static int is64(WORD vt) { return vt == T_I8 || vt == T_UI8; }

typedef HRESULT (WINAPI *T_1)(KVAR *);
typedef HRESULT (WINAPI *T_2)(KVAR *, const KVAR *);
typedef HRESULT (WINAPI *T_CT)(KVAR *, const KVAR *, LCID, USHORT, WORD);
typedef HRESULT (WINAPI *T_SAD)(KSA *);
typedef HRESULT (WINAPI *T_SAC)(KSA *, KSA **);

HRESULT KEXAPI kex_VariantClear(KVAR *v)
{
    HRESULT r; PREV(T_1, "VariantClear");
    r = fn(v);
    if (r != K_BADVARTYPE || !v || !is64(v->vt & 0xFFF)) return r;
    if (v->vt & ~(0xFFF | VT_BYREF_ | VT_ARRAY_)) return r;
    if ((v->vt & (VT_ARRAY_ | VT_BYREF_)) == VT_ARRAY_ && v->v.p) {
        static void *sd; T_SAD d = (T_SAD)prev(&sd, "SafeArrayDestroy");
        if (d && FAILED(r = d((KSA *)v->v.p))) return r;
    }
    v->vt = 0;
    return S_OK;
}

HRESULT KEXAPI kex_VariantCopy(KVAR *dst, const KVAR *src)
{
    HRESULT r; KVAR t; PREV(T_2, "VariantCopy");
    if (!dst || !src || !is64(src->vt & 0xFFF)) {
        r = fn(dst, src);
        if (r != K_BADVARTYPE || !dst || !is64(dst->vt & 0xFFF) || dst == src) return r;
        if (FAILED(r = kex_VariantClear(dst))) return r;                      /* the old value was the 64-bit one */
        return fn(dst, src);
    }
    if (dst == src) return S_OK;
    t = *src;
    if (t.vt & ~(0xFFF | VT_BYREF_ | VT_ARRAY_)) return K_BADVARTYPE;
    if ((t.vt & (VT_ARRAY_ | VT_BYREF_)) == VT_ARRAY_ && t.v.p) {
        static void *sc; T_SAC c = (T_SAC)prev(&sc, "SafeArrayCopy"); KSA *n = NULL;
        if (!c) return E_NOTIMPL;
        if (FAILED(r = c((KSA *)t.v.p, &n))) return r;
        t.v.p = n;
    }
    if (FAILED(r = kex_VariantClear(dst))) {
        if ((t.vt & (VT_ARRAY_ | VT_BYREF_)) == VT_ARRAY_ && t.v.p) { static void *sd; T_SAD d = (T_SAD)prev(&sd, "SafeArrayDestroy"); if (d) d((KSA *)t.v.p); }
        return r;
    }
    *dst = t;
    return S_OK;
}

HRESULT KEXAPI kex_VariantCopyInd(KVAR *dst, const KVAR *src)
{
    PREV(T_2, "VariantCopyInd");
    if (dst && src && src->vt == (VT_BYREF_ | 12) && src->v.p && is64(((const KVAR *)src->v.p)->vt & 0xFFF))
        src = (const KVAR *)src->v.p;                                         /* VT_BYREF | VT_VARIANT */
    if (dst && src && is64(src->vt & 0xFFF)) {
        KVAR t = *src;
        if (t.vt & VT_BYREF_) {
            if (!t.v.p) return E_INVALIDARG;
            t.vt &= ~VT_BYREF_;
            if (t.vt & VT_ARRAY_) t.v.p = *(void **)t.v.p; else t.v.u = *(const ULONGLONG *)t.v.p;
        }
        if (dst == src) { *dst = t; if (!(t.vt & VT_ARRAY_)) return S_OK; dst->vt = 0; }
        return kex_VariantCopy(dst, &t);
    }
    {   HRESULT r = fn(dst, src);
        if (r == K_BADVARTYPE && dst && dst != src && is64(dst->vt & 0xFFF) && SUCCEEDED(kex_VariantClear(dst))) r = fn(dst, src);
        return r; }
}

/* magnitude and sign to a 64-bit integer VARIANT value */
static HRESULT put64(KVAR *t, WORD vt, ULONGLONG m, int neg)
{
    if (vt == T_UI8) { if (neg && m) return K_OVERFLOW; }
    else if (neg ? m > 0x8000000000000000ULL : m > 0x7FFFFFFFFFFFFFFFULL) return K_OVERFLOW;
    ZeroMemory(t, sizeof(*t)); t->vt = vt; t->v.u = neg ? 0 - m : m;
    return S_OK;
}
/* a DECIMAL to a 64-bit integer, rounded half to even as OLEAUT32 does */
static HRESULT dec_to_64(const KDEC *d, KVAR *t, WORD vt)
{
    DWORD w[3], rem = 0; int s, i, sticky = 0; ULONGLONG m;
    w[0] = (DWORD)d->lo; w[1] = (DWORD)(d->lo >> 32); w[2] = d->hi;
    if (d->scale > 28) return E_INVALIDARG;
    for (s = d->scale; s > 0; s--) {
        if (rem) sticky = 1;
        rem = 0;
        for (i = 2; i >= 0; i--) {                                            /* w / 10; 32-bit steps, no 64-bit division needed */
            DWORD hi = (rem << 16) | (w[i] >> 16), lo;
            lo = ((hi % 10) << 16) | (w[i] & 0xFFFF);
            w[i] = ((hi / 10) << 16) | (lo / 10); rem = lo % 10;
        }
    }
    if (rem > 5 || (rem == 5 && (sticky || (w[0] & 1)))) { if (!++w[0] && !++w[1]) ++w[2]; }
    if (w[2]) return K_OVERFLOW;
    m = ((ULONGLONG)w[1] << 32) | w[0];
    return put64(t, vt, m, d->sign != 0);
}
/* a double to a 64-bit integer: x87 only, rounded half to even (OLEAUT32's DECIMAL would keep 15 digits) */
static HRESULT dbl_to_64(double d, KVAR *t, WORD vt)
{
    LONGLONG q; int neg = d < 0; unsigned short cw, cn;
    if (!(d > -9.3e18 && d < 1.85e19)) return K_OVERFLOW;                     /* also NaN */
    if (neg) d = -d;
    if (d >= 18446744073709551616.0) return K_OVERFLOW;
    if (d >= 9223372036854775808.0) {                                         /* whole numbers at this size */
        d -= 9223372036854775808.0;
        __asm__ __volatile__("fistpll %0" : "=m"(q) : "t"(d) : "st");
        return put64(t, vt, (ULONGLONG)q + 0x8000000000000000ULL, neg);
    }
    __asm__ __volatile__("fnstcw %0" : "=m"(cw)); cn = (unsigned short)((cw & ~0x0C00) | 0x0300);
    __asm__ __volatile__("fldcw %2\n\tfistpll %0\n\tfldcw %3" : "=m"(q) : "t"(d), "m"(cn), "m"(cw) : "st");
    return put64(t, vt, (ULONGLONG)q, neg);
}

static HRESULT change64(T_CT fn, KVAR *dst, const KVAR *src, LCID lcid, USHORT flags, WORD vt)
{
    KVAR s, t; HRESULT r;
    if ((vt | src->vt) & VT_ARRAY_) return src->vt == vt ? kex_VariantCopy(dst, src) : (HRESULT)0x80020005L;   /* DISP_E_TYPEMISMATCH */
    ZeroMemory(&s, sizeof(s)); ZeroMemory(&t, sizeof(t));
    if (FAILED(r = kex_VariantCopyInd(&s, src))) return r;                    /* s: a value of its own, never by reference */
    if (is64(s.vt)) {
        int neg = s.vt == T_I8 && s.v.i < 0; ULONGLONG m = neg ? 0 - s.v.u : s.v.u;
        if (is64(vt)) r = put64(&t, vt, m, neg);
        else {
            KDEC d; ZeroMemory(&d, sizeof(d)); d.vt = T_DEC; d.sign = neg ? 0x80 : 0; d.lo = m;
            if (vt == T_DEC) { CopyMemory(&t, &d, sizeof(t)); r = S_OK; }
            else r = fn(&t, (const KVAR *)&d, lcid, flags, vt);
        }
    } else if (s.vt == 5 || s.vt == 7) r = dbl_to_64(s.v.d, &t, vt);          /* VT_R8, VT_DATE */
    else if (s.vt == 4) r = dbl_to_64(s.v.f, &t, vt);                         /* VT_R4 */
    else {
        KDEC d; ZeroMemory(&d, sizeof(d));
        r = fn((KVAR *)&d, &s, lcid, flags, T_DEC);
        if (SUCCEEDED(r)) r = dec_to_64(&d, &t, vt);
        kex_VariantClear(&s);
    }
    if (FAILED(r)) return r;
    if (FAILED(r = kex_VariantClear(dst))) { kex_VariantClear(&t); return r; }
    *dst = t;
    return S_OK;
}

HRESULT KEXAPI kex_VariantChangeTypeEx(KVAR *dst, const KVAR *src, LCID lcid, USHORT flags, WORD vt)
{
    WORD in; HRESULT r; PREV(T_CT, "VariantChangeTypeEx");
    if (!dst || !src) return fn(dst, src, lcid, flags, vt);
    in = src->vt == (VT_BYREF_ | 12) && src->v.p ? ((const KVAR *)src->v.p)->vt : src->vt;
    if (is64(vt & 0xFFF) || is64(in & 0xFFF)) return change64(fn, dst, src, lcid, flags, vt);
    r = fn(dst, src, lcid, flags, vt);
    if (r == K_BADVARTYPE && dst != src && is64(dst->vt & 0xFFF) && SUCCEEDED(kex_VariantClear(dst))) r = fn(dst, src, lcid, flags, vt);
    return r;
}
HRESULT KEXAPI kex_VariantChangeType(KVAR *dst, const KVAR *src, USHORT flags, WORD vt)
{
    return kex_VariantChangeTypeEx(dst, src, LOCALE_USER_DEFAULT, flags, vt);
}

/* arrays: VT_CY has the same 8-byte elements without anything to free; the type stored in front of the descriptor is corrected */
static void *sa_type(void *a, WORD vt)
{
    if (a && (((KSA *)a)->features & 0x80)) ((DWORD *)a)[-1] = vt;            /* FADF_HAVEVARTYPE */
    return a;
}
void *KEXAPI kex_SafeArrayCreate(WORD vt, UINT dims, void *bounds)
{
    typedef void *(WINAPI *T)(WORD, UINT, void *); static void *slot; T fn = (T)prev(&slot, "SafeArrayCreate");
    if (!fn) return NULL;
    return is64(vt) ? sa_type(fn(6, dims, bounds), vt) : fn(vt, dims, bounds);
}
/* Windows 98's SafeArrayCreateVector does not record the element type, so SafeArrayGetVartype fails for such an array and its copies
 * (probe savt.c; NT records it). Groove 2010 checks its byte arrays that way when it makes an account. SafeArrayCreate records it;
 * the only difference is that descriptor and data are two blocks, which SafeArrayDestroy handles. */
void *KEXAPI kex_SafeArrayCreateVector(WORD vt, LONG lb, ULONG n)
{
    struct { ULONG n; LONG lb; } b; b.n = n; b.lb = lb;
    return kex_SafeArrayCreate(vt, 1, &b);
}
