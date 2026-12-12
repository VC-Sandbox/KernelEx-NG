/* wine/debug.h for KernelEx-NG's build of Wine's gdiplus: Wine's debug channels compile to nothing (no Wine runtime on
 * Windows 98); the debugstr helpers return short static texts so arguments stay valid. */
#ifndef __WINE_WINE_DEBUG_H
#define __WINE_WINE_DEBUG_H
#include <windef.h>
#include <guiddef.h>
/* Messages are written only when %WINDIR%\GDIPDBG.TXT exists when the DLL first logs (kx_dbg in kx/kxcompat.c). */
int kx_dbg_on(void);
void kx_dbg(const char *lvl, const char *fn, int line, const char *fmt, ...);
#define WINE_DEFAULT_DEBUG_CHANNEL(ch)
#define WINE_DECLARE_DEBUG_CHANNEL(ch)
#define TRACE(...) do { if (kx_dbg_on()) kx_dbg("trace", __func__, __LINE__, __VA_ARGS__); } while (0)
#define WARN(...)  do { if (kx_dbg_on()) kx_dbg("warn", __func__, __LINE__, __VA_ARGS__); } while (0)
#define FIXME(...) do { if (kx_dbg_on()) kx_dbg("fixme", __func__, __LINE__, __VA_ARGS__); } while (0)
#define ERR(...)   do { if (kx_dbg_on()) kx_dbg("err", __func__, __LINE__, __VA_ARGS__); } while (0)
#define TRACE_(ch) TRACE
#define WARN_(ch)  WARN
#define FIXME_(ch) FIXME
#define ERR_(ch)   ERR
#define TRACE_ON(ch) 0
#define WARN_ON(ch)  0
#define FIXME_ON(ch) 0
#define ERR_ON(ch)   0
static inline const char *wine_dbgstr_w(const WCHAR *s) { (void)s; return ""; }
static inline const char *wine_dbgstr_wn(const WCHAR *s, int n) { (void)s; (void)n; return ""; }
static inline const char *wine_dbgstr_a(const char *s) { (void)s; return ""; }
static inline const char *wine_dbgstr_an(const char *s, int n) { (void)s; (void)n; return ""; }
static inline const char *wine_dbgstr_guid(const GUID *g) { (void)g; return ""; }
static inline const char *wine_dbgstr_rect(const RECT *r) { (void)r; return ""; }
static inline const char *wine_dbgstr_point(const POINT *p) { (void)p; return ""; }
static inline const char *wine_dbgstr_longlong(ULONGLONG v) { (void)v; return ""; }
static inline const char *wine_dbg_sprintf(const char *f, ...) { (void)f; return ""; }
#define debugstr_w wine_dbgstr_w
#define debugstr_wn wine_dbgstr_wn
#define debugstr_a wine_dbgstr_a
#define debugstr_an wine_dbgstr_an
#define debugstr_guid wine_dbgstr_guid
#endif
