/* emutls486.c - KernelEx-NG (own code, not from GCC): GCC's emulated thread-local storage for i486.
 *
 * GCC for MinGW has no native TLS: a __thread variable is reached through __emutls_get_address(), which libgcc
 * provides - and Debian's libgcc.a is built for i686 (CMOV), so the call faults on a 486 or a Pentium. libcrt486.a is
 * linked before libgcc, so this version is used instead. Same ABI as libgcc's emutls.c:
 *   struct __emutls_object { word size; word align; union { pointer offset; void *ptr; } loc; void *templ; }
 * loc.offset starts at 0 and gets a process-wide index on first use; each thread keeps an array of its copies in one
 * Win32 TLS slot. A thread's copies are not freed when it ends (libgcc frees them; here only test DLLs use __thread).
 * clang (llvm-mingw) uses native TLS and never calls this. */
#include <windows.h>
#include <string.h>

typedef struct {
    unsigned int size, align;
    union { unsigned int offset; void *ptr; } loc;
    void *templ;
} emutls_object486;

typedef struct { unsigned int n; void *v[1]; } emutls_array486;

static volatile LONG g_key = -1;        /* TLS slot index; -1 not yet, -2 being created */
static volatile LONG g_count;           /* last index handed out */

static DWORD key486(void)
{
    LONG k;
    while ((k = g_key) < 0) {
        if (k == -1 && InterlockedCompareExchange(&g_key, -2, -1) == -1) {
            DWORD t = TlsAlloc();
            InterlockedExchange(&g_key, t == TLS_OUT_OF_INDEXES ? -1 : (LONG)t);
            if (t == TLS_OUT_OF_INDEXES) return TLS_OUT_OF_INDEXES;
        } else Sleep(0);
    }
    return (DWORD)k;
}

void *__emutls_get_address(emutls_object486 *obj);
void *__emutls_get_address(emutls_object486 *obj)
{
    unsigned int idx = obj->loc.offset, align;
    DWORD key = key486();
    emutls_array486 *a;
    char *raw, *p;
    if (key == TLS_OUT_OF_INDEXES) return NULL;
    if (!idx) {                                         /* first use anywhere: give the variable its index */
        unsigned int mine = (unsigned int)InterlockedIncrement(&g_count);
        LONG prev = InterlockedCompareExchange((volatile LONG *)&obj->loc.offset, (LONG)mine, 0);
        idx = prev ? (unsigned int)prev : mine;
    }
    a = (emutls_array486 *)TlsGetValue(key);
    if (!a || a->n < idx) {                             /* grow this thread's array */
        unsigned int n = idx + 16, old = a ? a->n : 0;
        emutls_array486 *b = (emutls_array486 *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                                          sizeof(unsigned int) + n * sizeof(void *));
        if (!b) return NULL;
        if (a) { memcpy(b->v, a->v, old * sizeof(void *)); HeapFree(GetProcessHeap(), 0, a); }
        b->n = n;
        TlsSetValue(key, b);
        a = b;
    }
    if (a->v[idx - 1]) return a->v[idx - 1];
    align = obj->align > sizeof(void *) ? obj->align : sizeof(void *);
    raw = (char *)HeapAlloc(GetProcessHeap(), 0, obj->size + align);   /* aligned copy, never freed (see above) */
    if (!raw) return NULL;
    p = (char *)(((ULONG_PTR)raw + align - 1) & ~(ULONG_PTR)(align - 1));
    if (obj->templ) memcpy(p, obj->templ, obj->size); else memset(p, 0, obj->size);
    a->v[idx - 1] = p;
    return p;
}

/* common symbols: keep the largest size/alignment (libgcc does the same) */
void __emutls_register_common(emutls_object486 *obj, unsigned int size, unsigned int align, void *templ);
void __emutls_register_common(emutls_object486 *obj, unsigned int size, unsigned int align, void *templ)
{
    if (obj->size < size) { obj->size = size; obj->templ = NULL; }
    if (obj->align < align) obj->align = align;
    if (templ && size == obj->size) obj->templ = templ;
}
