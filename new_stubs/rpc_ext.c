/*
 * rpc_ext.c - RPCRT4 functions Windows 98 lacks, for .NET Framework 4's WPF text DLL (build 144).
 *
 * WPF 4's PresentationCore loads Framework\v4.0.30319\WPF\wpftxt_v0400.dll ("dwrite.dll or wpftxt_v0400.dll"); Windows
 * 98 refused it with error 31 -> DllNotFoundException -> every WPF type failed (ModuleLoadException). Its imports were
 * checked with probes/gpa.c: the RPCRT4 ones missing on 98 are I_RpcExceptionFilter, NdrAsyncClientCall,
 * RpcAsyncInitializeHandle and RpcAsyncCompleteCall (asynchronous RPC to the WPF 4 font cache service, which is a
 * Windows NT service and cannot exist on Windows 98).
 *
 *   I_RpcExceptionFilter      as documented for RpcExceptionFilter: EXCEPTION_CONTINUE_SEARCH for the fatal exceptions
 *                             (access violation, stack overflow, breakpoint, ...), else EXCEPTION_EXECUTE_HANDLER
 *   RpcAsyncInitializeHandle  fills Size/Signature/Lock/Flags/StubInfo/RuntimeInfo as NT does
 *   NdrAsyncClientCall        no server can be reached: raises RPC_S_SERVER_UNAVAILABLE, what a client gets on NT when
 *                             the service is not running (callers guard RPC calls with RpcTryExcept)
 *   RpcAsyncCompleteCall      no call was started: RPC_S_INVALID_ASYNC_HANDLE
 */
#include "kexnt_common.h"

#define K_RPC_S_OK                    0
#define K_RPC_S_INVALID_BOUND         1734
#define K_RPC_S_SERVER_UNAVAILABLE    1722
#define K_RPC_S_INVALID_ASYNC_HANDLE  1898
#define K_ASYNC_SIGNATURE             0x43595341UL   /* "ASYC" */

typedef struct {
    unsigned int Size; unsigned long Signature; long Lock; unsigned long Flags;
    void *StubInfo, *UserInfo, *RuntimeInfo;
} K_RPC_ASYNC_HEAD;   /* the start of RPC_ASYNC_STATE (the rest belongs to the caller) */

int KEXAPI kex_I_RpcExceptionFilter(unsigned long code)
{
    switch (code) {
    case 0xC0000005UL:   /* STATUS_ACCESS_VIOLATION */
    case 0xC0000194UL:   /* STATUS_POSSIBLE_DEADLOCK */
    case 0xC00000AAUL:   /* STATUS_INSTRUCTION_MISALIGNMENT */
    case 0x80000002UL:   /* STATUS_DATATYPE_MISALIGNMENT */
    case 0xC0000096UL:   /* STATUS_PRIVILEGED_INSTRUCTION */
    case 0xC000001DUL:   /* STATUS_ILLEGAL_INSTRUCTION */
    case 0x80000003UL:   /* STATUS_BREAKPOINT */
    case 0xC00000FDUL:   /* STATUS_STACK_OVERFLOW */
    case 0xC0000235UL:   /* STATUS_HANDLE_NOT_CLOSABLE */
    case 0xC0000006UL:   /* STATUS_IN_PAGE_ERROR */
    case 0xC0000420UL:   /* STATUS_ASSERTION_FAILURE */
    case 0xC0000409UL:   /* STATUS_STACK_BUFFER_OVERRUN */
    case 0x80000001UL:   /* STATUS_GUARD_PAGE_VIOLATION */
        return 0;        /* EXCEPTION_CONTINUE_SEARCH */
    }
    return 1;            /* EXCEPTION_EXECUTE_HANDLER */
}

long KEXAPI kex_RpcAsyncInitializeHandle(void *async, unsigned int size)
{
    K_RPC_ASYNC_HEAD *a = (K_RPC_ASYNC_HEAD *)async;
    if (!a || size < sizeof(K_RPC_ASYNC_HEAD)) return K_RPC_S_INVALID_BOUND;
    a->Size = size; a->Signature = K_ASYNC_SIGNATURE; a->Lock = 0; a->Flags = 0;
    a->StubInfo = NULL; a->RuntimeInfo = NULL;
    return K_RPC_S_OK;
}

long KEXAPI kex_RpcAsyncCompleteCall(void *async, void *reply)
{
    (void)async; (void)reply;
    return K_RPC_S_INVALID_ASYNC_HANDLE;
}

void *__cdecl kex_c_NdrAsyncClientCall(void *stub, void *format, ...)
{
    ULONG_PTR arg = K_RPC_S_SERVER_UNAVAILABLE;
    (void)stub; (void)format;
    RaiseException(K_RPC_S_SERVER_UNAVAILABLE, EXCEPTION_NONCONTINUABLE, 0, &arg);
    return NULL;
}

/* RpcImpersonateClient / RpcRevertToSelf: Windows 98's RPCRT4 answers RPC_S_CANNOT_SUPPORT (1764) for both, also
 * inside a server call (probes/ndr5.c Imp). Windows 98 runs everything in one security context, so impersonating the
 * local caller changes nothing: NT's answer for that, RPC_S_OK. Office 2007's OSE impersonates the setup program
 * for every "create download" call and gave up with 0x800706E4. Other errors pass through unchanged. While a thread
 * is impersonating, OpenThreadToken gives it a token (nttoken_ext.c), as on NT. */
#define K_RPC_S_CANNOT_SUPPORT 1764
FARPROC kex_prev_impl(const char *dll, const char *name);   /* gdiguard_ext.c */
void kex_rpc_impersonating(DWORD tid, BOOL on);             /* nttoken_ext.c */
long KEXAPI kex_RpcImpersonateClient(void *binding)
{
    typedef long (WINAPI *T)(void *); static T prev; long r;
    if (!prev && !(prev = (T)(void *)kex_prev_impl("RPCRT4.DLL", "RpcImpersonateClient"))) return K_RPC_S_OK;
    r = prev(binding);
    if (r == K_RPC_S_CANNOT_SUPPORT) r = K_RPC_S_OK;
    if (r == K_RPC_S_OK) kex_rpc_impersonating(GetCurrentThreadId(), TRUE);   /* nttoken_ext.c: OpenThreadToken */
    return r;
}
long KEXAPI kex_RpcRevertToSelf(void)
{
    typedef long (WINAPI *T)(void); static T prev; long r;
    kex_rpc_impersonating(GetCurrentThreadId(), FALSE);
    if (!prev && !(prev = (T)(void *)kex_prev_impl("RPCRT4.DLL", "RpcRevertToSelf"))) return K_RPC_S_OK;
    r = prev();
    return r == K_RPC_S_CANNOT_SUPPORT ? K_RPC_S_OK : r;
}
long KEXAPI kex_RpcRevertToSelfEx(void *binding)
{
    typedef long (WINAPI *T)(void *); static T prev; long r;
    kex_rpc_impersonating(GetCurrentThreadId(), FALSE);   /* (the calling thread: binding NULL is the usual case) */
    if (!prev && !(prev = (T)(void *)kex_prev_impl("RPCRT4.DLL", "RpcRevertToSelfEx"))) return K_RPC_S_OK;
    r = prev(binding);
    return r == K_RPC_S_CANNOT_SUPPORT ? K_RPC_S_OK : r;
}
