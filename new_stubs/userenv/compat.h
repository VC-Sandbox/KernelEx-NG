static void debug_output(const char *f, const char *x, ...) { (void)f; (void)x; }
static const char *debugstr_a(const char *s) { (void)s; return ""; }
static const char *debugstr_w(const void *s) { (void)s; return ""; }
/* build NEXT: userenv_ng.c has working versions of these two; the originals keep other names (userenv_ng.c undefines them) */
#define CreateEnvironmentBlock  old_CreateEnvironmentBlock
#define DestroyEnvironmentBlock old_DestroyEnvironmentBlock
