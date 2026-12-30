/* jembed.c - a program that runs Java inside its own process, as jpackage / exe4j / WinRun4J launchers do: it loads
 * <its folder>\runtime\bin\server\jvm.dll, calls JNI_CreateJavaVM and prints java.version / os.name / os.version.
 * Output: JEMBED.TXT beside the program. Build with jni.h + jni_md.h from OpenJDK (-I<dir>). */
#include <windows.h>
#include <stdio.h>
#include <jni.h>
typedef jint (JNICALL *T_CJVM)(JavaVM **, void **, void *);
static FILE *o;
static void prop(JNIEnv *e, jclass sys, jmethodID gp, const char *k)
{
    jstring v = (jstring)(*e)->CallStaticObjectMethod(e, sys, gp, (*e)->NewStringUTF(e, k));
    const char *s = v ? (*e)->GetStringUTFChars(e, v, NULL) : NULL;
    fprintf(o, "%s=%s\n", k, s ? s : "(null)");
    if (s) (*e)->ReleaseStringUTFChars(e, v, s);
}
int main(int argc, char **argv)
{
    char dir[MAX_PATH], p[MAX_PATH], *b; HMODULE j; T_CJVM cj; JavaVM *vm; JNIEnv *e; JavaVMInitArgs a; JavaVMOption opt[2]; jint r; char cp[MAX_PATH + 32];
    GetModuleFileNameA(NULL, dir, MAX_PATH); b = strrchr(dir, '\\'); b[1] = 0;
    sprintf(p, "%sJEMBED.TXT", dir); o = fopen(p, "w"); if (!o) return 1; setvbuf(o, NULL, _IONBF, 0);
    sprintf(p, "%sruntime\\bin", dir);                    /* as jpackage's launcher: the runtime's bin for its DLLs */
    fprintf(o, "SetDllDirectory %s -> %d err %lu\n", p, SetDllDirectoryA(p), GetLastError());
    sprintf(p, "%sruntime\\bin\\jli.dll", dir);         /* as Java's launchers do: jli.dll first (it brings bin\'s C runtime) */
    fprintf(o, "LoadLibraryEx %s -> %p err %lu\n", p, (void *)LoadLibraryExA(p, NULL, LOAD_WITH_ALTERED_SEARCH_PATH), GetLastError());
    sprintf(p, "%sruntime\\bin\\server\\jvm.dll", dir);
    j = LoadLibraryExA(p, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);   /* as real launchers: the JVM folder for its DLLs */
    fprintf(o, "LoadLibrary %s -> %p err %lu\n", p, (void *)j, GetLastError());
    if (!j) return 2;
    cj = (T_CJVM)(void *)GetProcAddress(j, "JNI_CreateJavaVM");
    if (!cj) { fprintf(o, "no JNI_CreateJavaVM\n"); return 3; }
    opt[0].optionString = "-Xmx256m";
    sprintf(cp, "-Djava.class.path=%s", argc > 1 ? argv[1] : ".");   /* JEMBED [classpath mainclass args...] */
    opt[1].optionString = cp;
    a.version = JNI_VERSION_1_8; a.nOptions = 2; a.options = opt; a.ignoreUnrecognized = JNI_TRUE;
    r = cj(&vm, (void **)&e, &a);
    fprintf(o, "JNI_CreateJavaVM -> %ld\n", (long)r);
    if (r) return 4;
    {   jclass sys = (*e)->FindClass(e, "java/lang/System");
        jmethodID gp = (*e)->GetStaticMethodID(e, sys, "getProperty", "(Ljava/lang/String;)Ljava/lang/String;");
        prop(e, sys, gp, "java.version"); prop(e, sys, gp, "java.vendor"); prop(e, sys, gp, "os.name"); prop(e, sys, gp, "os.version"); }
    if (argc > 2) {                                     /* run <mainclass>.main(args) as a launcher does */
        jclass mc = (*e)->FindClass(e, argv[2]); jmethodID mm; jobjectArray ja; int i;
        jclass sc = (*e)->FindClass(e, "java/lang/String");
        if (!mc) { (*e)->ExceptionDescribe(e); fprintf(o, "main class %s not found\n", argv[2]); return 5; }
        mm = (*e)->GetStaticMethodID(e, mc, "main", "([Ljava/lang/String;)V");
        ja = (*e)->NewObjectArray(e, argc - 3, sc, NULL);
        for (i = 3; i < argc; i++) (*e)->SetObjectArrayElement(e, ja, i - 3, (*e)->NewStringUTF(e, argv[i]));
        (*e)->CallStaticVoidMethod(e, mc, mm, ja);
        fprintf(o, "main returned%s\n", (*e)->ExceptionCheck(e) ? " with an exception" : "");
        if ((*e)->ExceptionCheck(e)) (*e)->ExceptionDescribe(e);
    }
    fprintf(o, "done\n");
    (*vm)->DestroyJavaVM(vm);
    return 0;
}
