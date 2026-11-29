/* gcc_compat.h - KernelEx-NG: lets GCC build KernelEx auxiliary DLLs (wtsapi32 + winsta, build 144) whose sources include
 * ../../common/common.h. That header pulls kstructs.h, which uses MSVC inline assembly; these DLLs only need
 * windows.h and the (release-build, empty) TRACE/FIXME macros. Passed with -include, it claims common.h's guard. */
#ifndef __COMMON_H
#define __COMMON_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#define TRACE(...)
#define TRACE_OUT(x)
#define FIXME(...)
#define FIXME_OUT(x)
#define WARN(...)
#define ERR(...)
#endif
