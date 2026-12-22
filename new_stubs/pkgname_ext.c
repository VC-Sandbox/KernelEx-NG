/*
 * pkgname_ext.c - KernelEx-NG build 216: package full-name parsers of Windows 8+ KERNEL32 (appmodel.h).
 *
 * Microsoft Edge's msedgeupdate.dll imports PackageIdFromFullName and PackageFamilyNameFromFullName statically, so its
 * updater could not load on Windows 98 (KEXIMP: KERNEL32.dll!... MISSING). Both only take a package full name apart;
 * no package is looked up (Windows 98 has none installed):
 *   full name   = Name_Version_Architecture_ResourceId_PublisherId   (ResourceId may be empty)
 *   family name = Name_PublisherId
 * Written from the documented functions and structures (appmodel.h: PACKAGE_ID, PACKAGE_VERSION).
 *   PACKAGE_INFORMATION_FULL asks for data of an installed package -> ERROR_NOT_FOUND (nothing is installed);
 *   a malformed name -> ERROR_INVALID_PARAMETER; a buffer too small -> ERROR_INSUFFICIENT_BUFFER with the size needed.
 */
#include "kexnt_common.h"

#define PKG_INFO_FULL 0x100
#pragma pack(push, 4)
typedef struct {
    UINT32 reserved, arch;
    USHORT rev, build, minor, major;        /* PACKAGE_VERSION */
    PWSTR name, publisher, resource_id, publisher_id;
} K_PACKAGE_ID;
#pragma pack(pop)

typedef struct { const WCHAR *p[5]; int n[5]; } PARTS;

/* splits on '_' into exactly 5 parts; checks name, version (4 numbers <= 65535), architecture and publisher id */
static BOOL split(const WCHAR *s, PARTS *o, USHORT ver[4], UINT32 *arch)
{
    static const struct { const char *s; UINT32 v; } archs[] = {
        {"x86", 0}, {"arm", 5}, {"x64", 9}, {"neutral", 11}, {"arm64", 12}, {"x86a64", 14} };
    int k = 0, i, j; const WCHAR *start = s;
    if (!s || IsBadStringPtrW(s, 256)) return FALSE;
    for (;; s++) {
        if (*s == '_' || !*s) {
            if (k >= 5) return FALSE;
            o->p[k] = start; o->n[k] = (int)(s - start); k++;
            if (!*s) break;
            start = s + 1;
        }
    }
    if (k != 5 || !o->n[0] || o->n[0] > 50 || !o->n[1] || !o->n[2] || o->n[4] != 13) return FALSE;
    for (i = 0, j = 0; i < 4; i++) {              /* version a.b.c.d */
        DWORD v = 0; int d = 0;
        while (j < o->n[1] && o->p[1][j] >= '0' && o->p[1][j] <= '9') { v = v * 10 + (o->p[1][j] - '0'); j++; d++; if (v > 65535) return FALSE; }
        if (!d) return FALSE;
        ver[3 - i] = (USHORT)v;                   /* ver[0] revision .. ver[3] major */
        if (i < 3) { if (j >= o->n[1] || o->p[1][j] != '.') return FALSE; j++; }
    }
    if (j != o->n[1]) return FALSE;
    for (i = 0; i < (int)(sizeof(archs) / sizeof(archs[0])); i++) {
        const char *a = archs[i].s; int l = lstrlenA(a);
        if (l == o->n[2]) {
            for (j = 0; j < l && (o->p[2][j] | 32) == a[j]; j++) ;
            if (j == l) { *arch = archs[i].v; return TRUE; }
        }
    }
    return FALSE;
}

LONG KEXAPI kex_PackageFamilyNameFromFullName(PCWSTR full, UINT32 *len, PWSTR family)
{
    PARTS p; USHORT v[4]; UINT32 a, need;
    if (!len || !split(full, &p, v, &a)) return ERROR_INVALID_PARAMETER;
    need = (UINT32)(p.n[0] + 1 + p.n[4] + 1);
    if (!family || *len < need) { *len = need; return ERROR_INSUFFICIENT_BUFFER; }
    memcpy(family, p.p[0], p.n[0] * sizeof(WCHAR)); family[p.n[0]] = '_';
    memcpy(family + p.n[0] + 1, p.p[4], p.n[4] * sizeof(WCHAR)); family[need - 1] = 0;
    *len = need;
    return ERROR_SUCCESS;
}

LONG KEXAPI kex_PackageIdFromFullName(PCWSTR full, UINT32 flags, UINT32 *len, BYTE *buf)
{
    PARTS p; USHORT v[4]; UINT32 a, need; K_PACKAGE_ID *id; WCHAR *o; int k;
    static const int keep[3] = { 0, 3, 4 };       /* name, resource id, publisher id */
    if (!len || !split(full, &p, v, &a)) return ERROR_INVALID_PARAMETER;
    if (flags & PKG_INFO_FULL) return ERROR_NOT_FOUND;
    need = sizeof(K_PACKAGE_ID) + (UINT32)(p.n[0] + 1 + p.n[3] + 1 + p.n[4] + 1) * sizeof(WCHAR);
    if (!buf || *len < need) { *len = need; return ERROR_INSUFFICIENT_BUFFER; }
    id = (K_PACKAGE_ID *)buf; memset(id, 0, sizeof(*id));
    id->arch = a; id->rev = v[0]; id->build = v[1]; id->minor = v[2]; id->major = v[3];
    o = (WCHAR *)(buf + sizeof(K_PACKAGE_ID));
    for (k = 0; k < 3; k++) {
        int i = keep[k];
        memcpy(o, p.p[i], p.n[i] * sizeof(WCHAR)); o[p.n[i]] = 0;
        if (i == 0) id->name = o; else if (i == 3) id->resource_id = o; else id->publisher_id = o;
        o += p.n[i] + 1;
    }
    *len = need;
    return ERROR_SUCCESS;
}
