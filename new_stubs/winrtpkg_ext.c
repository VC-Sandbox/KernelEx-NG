/*
 * winrtpkg_ext.c - KernelEx-NG build 216: Windows.Management.Deployment.PackageManager with no packages.
 *
 * Every Windows 8+ has this WinRT class, so programs use it without checking: Microsoft Edge 159's
 * "setup.exe --remove-deprecated-packages" asks it for the provisioned packages and crashed on the null pointer that
 * "class not registered" left. Windows 98 has no app packages: every query answers an empty list (or no package) and
 * everything that would install, stage or remove one answers E_NOTIMPL. IPackageManager, 2 and 9; the interfaces between them
 * answer E_NOINTERFACE, as a Windows 10 without them does. The objects hold no state: one static object per interface.
 */
#include "kexnt_common.h"
int kex_wcmp(const WCHAR *a, const WCHAR *b, int nocase);   /* sysdll_ext.c; lstrcmpW / lstrcmpiW are stubs on Windows 98 */

#define HR_NOTIMPL_ ((HRESULT)0x80004001L)
#define HR_NOIF_    ((HRESULT)0x80004002L)
#define HR_PTR_     ((HRESULT)0x80004003L)
#define HR_BOUNDS_  ((HRESULT)0x8000000BL)
typedef struct { const void *const *v; } OBJ;
#define W HRESULT WINAPI
static const OBJ o_factory, o_pm, o_pm2, o_pm9, o_iterable, o_uiterable, o_vector, o_iter;

static const GUID I_Unknown = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID I_Inspectable = { 0xAF86E2E0, 0xB12D, 0x4C6A, { 0x9C, 0x5A, 0xD7, 0xAA, 0x65, 0x10, 0x1E, 0x90 } };
static const GUID I_Agile = { 0x94EA2B94, 0xE9CC, 0x49E0, { 0xC0, 0xFF, 0xEE, 0x64, 0xCA, 0x8F, 0x5B, 0x90 } };
static const GUID I_Factory = { 0x00000035, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID I_Pm = { 0x9A7D4B65, 0x5E8F, 0x4FC7, { 0xA2, 0xE5, 0x7F, 0x69, 0x25, 0xCB, 0x8B, 0x53 } };
static const GUID I_Pm2 = { 0xF7AAD08D, 0x0840, 0x46F2, { 0xB5, 0xD8, 0xCA, 0xD4, 0x76, 0x93, 0xA0, 0x95 } };
static const GUID I_Pm9 = { 0x1AA79035, 0xCC71, 0x4B2E, { 0x80, 0xA6, 0xC7, 0x04, 0x1D, 0x85, 0x79, 0xA7 } };
static const GUID I_ItPackage = { 0x69AD6AA7, 0x0C49, 0x5F27, { 0xA5, 0xEB, 0xEF, 0x4D, 0x59, 0x46, 0x7B, 0x6D } };   /* IIterable<Package> */

static BOOL is(const GUID *a, const GUID *b) { return !memcmp(a, b, sizeof(GUID)); }
static W common_qi(const OBJ *me, const GUID *iid, void **out)
{
    const OBJ *r = NULL;
    if (!out) return HR_PTR_;
    *out = NULL;
    if (!iid) return HR_PTR_;
    if (is(iid, &I_Unknown) || is(iid, &I_Inspectable) || is(iid, &I_Agile)) r = me;
    else if (me == &o_factory) { if (is(iid, &I_Factory)) r = me; }
    else if (me == &o_pm || me == &o_pm2 || me == &o_pm9) r = is(iid, &I_Pm) ? &o_pm : is(iid, &I_Pm2) ? &o_pm2 : is(iid, &I_Pm9) ? &o_pm9 : NULL;
    else if (me == &o_vector || me == &o_iterable) { if (is(iid, &I_ItPackage)) r = &o_iterable; }
    if (!r) return HR_NOIF_;
    *out = (void *)r;
    return S_OK;
}
static ULONG WINAPI x_ref(void *t) { (void)t; return 2; }
static W x_iids(void *t, ULONG *n, GUID **p) { (void)t; if (!n || !p) return HR_PTR_; *n = 0; *p = NULL; return S_OK; }
HRESULT KEXAPI kex_WindowsCreateString(const WCHAR *src, UINT32 len, void **out);
static const WCHAR g_pmname[] = L"Windows.Management.Deployment.PackageManager";
static W x_name(void *t, void **s) { (void)t; return kex_WindowsCreateString(g_pmname, lstrlenW(g_pmname), s); }
static W x_trust(void *t, int *l) { (void)t; if (!l) return HR_PTR_; *l = 0; return S_OK; }                       /* BaseTrust */
#define BASE common_qi, x_ref, x_ref, x_iids, x_name, x_trust

/* methods by their number of arguments besides `this`; NO: no such operation here, OUT: an empty list or a null object */
#define A1 void *a
#define A2 A1, void *b
#define A3 A2, void *c
#define A4 A3, void *d
#define OUTF(name, n, last, val) static W name(void *t, A##n) { (void)t; if (!last) return HR_PTR_; *(const void **)last = (val); return S_OK; }
#pragma GCC diagnostic ignored "-Wunused-parameter"
#define NOOUT(n, last) static W no##n(void *t, A##n) { (void)t; if (last) *(void **)last = NULL; return HR_NOTIMPL_; }
NOOUT(2, b) NOOUT(3, c) NOOUT(4, d)
static W set2(void *t, A2) { (void)t; return HR_NOTIMPL_; }                                 /* the last argument is a value */
OUTF(pk1, 1, a, &o_iterable) OUTF(pk2, 2, b, &o_iterable) OUTF(pk3, 3, c, &o_iterable) OUTF(pk4, 4, d, &o_iterable)
static W pk5(void *t, A4, void *e) { (void)t; if (!e) return HR_PTR_; *(const void **)e = &o_iterable; return S_OK; }
OUTF(us2, 2, b, &o_uiterable) OUTF(vec1, 1, a, &o_vector) OUTF(one2, 2, b, NULL) OUTF(one3, 3, c, NULL)

static W f_activate(void *t, void **out) { (void)t; if (!out) return HR_PTR_; *out = (void *)&o_pm; return S_OK; }
static const void *const v_fact[] = { BASE, f_activate };
static const void *const v_pm[] = { BASE,
    no4, no4, no2, no3, no4,                 /* AddPackageAsync UpdatePackageAsync RemovePackageAsync StagePackageAsync RegisterPackageAsync */
    pk1, pk2, pk3, pk4,                      /* FindPackages, ByUserSecurityId, ByNamePublisher, ByUserSecurityIdNamePublisher */
    us2, set2, one2, no3,                    /* FindUsers SetPackageState FindPackageByPackageFullName CleanupPackageForUserAsync */
    pk2, pk3, one3 };                        /* FindPackagesByPackageFamilyName, ByUserSecurityId..., FindPackageByUserSecurityIdPackageFullName */
static const void *const v_pm2[] = { BASE,
    no3, no4, no4,                           /* RemovePackageWithOptionsAsync StagePackageWithOptionsAsync RegisterPackageByFullNameAsync */
    pk2, pk3, pk4, pk5, pk3, pk4,            /* the Find functions above with a PackageTypes argument */
    no2 };                                   /* StageUserDataAsync */
static const void *const v_pm9[] = { BASE,
    vec1, no3, no3, no3, no3,                /* FindProvisionedPackages, Add/Stage/RegisterPackageByUriAsync, RegisterPackagesByFullNameAsync */
    set2, no2 };                             /* SetPackageStubPreference GetPackageStubPreference */

/* the empty list */
OUTF(first, 1, a, &o_iter)
static W i_cur(void *t, void **o) { (void)t; if (o) *o = NULL; return HR_BOUNDS_; }
static W i_no(void *t, BYTE *b) { (void)t; if (!b) return HR_PTR_; *b = 0; return S_OK; }
static W i_many(void *t, UINT32 cap, void **items, UINT32 *n) { (void)t; if (!n) return HR_PTR_; *n = 0; return S_OK; }
static W v_at(void *t, UINT32 i, void **o) { (void)t; if (o) *o = NULL; return HR_BOUNDS_; }
static W v_size(void *t, UINT32 *n) { (void)t; if (!n) return HR_PTR_; *n = 0; return S_OK; }
static W v_index(void *t, void *item, UINT32 *i, BYTE *found) { (void)t; if (!i || !found) return HR_PTR_; *i = 0; *found = 0; return S_OK; }
static W v_setat(void *t, UINT32 i, void *item) { (void)t; return HR_BOUNDS_; }
static W v_rem(void *t, UINT32 i) { (void)t; return HR_BOUNDS_; }
static W v_app(void *t, void *item) { (void)t; return HR_NOTIMPL_; }
static W v_end(void *t) { (void)t; return HR_BOUNDS_; }
static W v_clear(void *t) { (void)t; return S_OK; }
static W v_many(void *t, UINT32 at, UINT32 cap, void **items, UINT32 *n) { (void)t; if (!n) return HR_PTR_; *n = 0; return S_OK; }
static W v_repl(void *t, UINT32 n, void **items) { (void)t; return n ? HR_NOTIMPL_ : S_OK; }
static W v_view(void *t, void **o) { (void)t; if (o) *o = NULL; return HR_NOTIMPL_; }
static const void *const v_iterable[] = { BASE, first };
static const void *const v_iter[] = { BASE, i_cur, i_no, i_no, i_many };                    /* get_Current get_HasCurrent MoveNext GetMany */
static const void *const v_vector[] = { BASE, v_at, v_size, v_view, v_index, v_setat, v_setat, v_rem, v_app, v_end, v_clear, v_many, v_repl };

static const OBJ o_factory = { v_fact }, o_pm = { v_pm }, o_pm2 = { v_pm2 }, o_pm9 = { v_pm9 }, o_iterable = { v_iterable },
    o_uiterable = { v_iterable }, o_vector = { v_vector }, o_iter = { v_iter };

/* RoGetActivationFactory (activate 0) / RoActivateInstance (1): FALSE when the class is not one of these */
BOOL kex_winrt_pkg(PCWSTR cls, const GUID *iid, void **out, int activate, HRESULT *hr)
{
    if (!cls || kex_wcmp(cls, g_pmname, 0)) return FALSE;
    if (activate) { *out = (void *)&o_pm; *hr = S_OK; }
    else *hr = common_qi(&o_factory, iid, out);
    return TRUE;
}
