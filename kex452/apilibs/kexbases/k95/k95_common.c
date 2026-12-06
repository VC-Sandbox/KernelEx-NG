/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  Per-process state of the k95 functions (see k95.h).
 */

#include "k95.h"
#include "kexcoresdk.h"

static int proc_index = -1;     /* shared by all processes: the same index everywhere */
static LONG create_lock;        /* shared: creation is rare, so one spin lock for all processes is enough */

k95_proc* k95_get_proc(void)
{
	k95_proc* p;
	if (proc_index < 0)
	{
		int i = kexPsAllocIndex();
		if (i < 0)
			return NULL;
		InterlockedCompareExchange((LONG*) &proc_index, i, -1);
	}
	p = (k95_proc*) kexPsGetValue(proc_index);
	if (p)
		return p;
	while (InterlockedExchange(&create_lock, 1))
		Sleep(1);
	p = (k95_proc*) kexPsGetValue(proc_index);
	if (!p)
	{
		p = (k95_proc*) HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(k95_proc));
		if (p)
		{
			InitializeCriticalSection(&p->cs);
			kexPsSetValue(proc_index, p);
		}
	}
	InterlockedExchange(&create_lock, 0);
	return p;
}
