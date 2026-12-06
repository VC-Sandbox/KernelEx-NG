/*
 *  KernelEx
 *  Copyright (C) 2009, Xeno86
 *
 *  This file is part of KernelEx source code.
 *
 *  KernelEx is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published
 *  by the Free Software Foundation; version 2 of the License.
 *
 *  KernelEx is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with GNU Make; see the file COPYING.  If not, write to
 *  the Free Software Foundation, 675 Mass Ave, Cambridge, MA 02139, USA.
 *
 */

#include <windows.h>
#include <new>
#include "ProcessStorage.h"
#include "internals.h"
#include "debug.h"

long ProcessStorage::count;

/* win95 port: kex_storage follows the PDB, whose size differs - see k9xlayout.h */

ProcessStorage::ProcessStorage()
{
	for (int i = 0 ; i < PS_MAX_INDEX ; i++)
		data[i] = NULL;
}

ProcessStorage* ProcessStorage::get_instance()
{
	PDB98* pdb = *pppdbCur;
	if (!pdb_kex_storage(pdb))
		return create_instance();
	return (ProcessStorage*) pdb_kex_storage(pdb);
}

void* ProcessStorage::get(int index)
{
	if (index >= 0 && index < PS_MAX_INDEX)
		return data[index];
	else
		return NULL;
}

bool ProcessStorage::set(int index, void* value)
{
	if (index >= 0 && index < PS_MAX_INDEX)
		data[index] = value;
	else
		return false;
	return true;
}

int ProcessStorage::allocate()
{
	if (count >= PS_MAX_INDEX - 1)
		return -1;
	return InterlockedIncrement(&count);
}


ProcessStorage* ProcessStorage::create_instance()
{
	ProcessStorage* ret;
	PDB98* pdb = *pppdbCur;

	_EnterSysLevel(krnl32lock);
	//double check - we might have been waiting on krnl32lock for create_instance
	if (pdb_kex_storage(pdb))
	{
		_LeaveSysLevel(krnl32lock);
		return (ProcessStorage*) pdb_kex_storage(pdb);
	}

	pdb_kex_storage(pdb) = HeapAlloc(_GetProcessHeap(), 0, sizeof(ProcessStorage));
	
	ret = new (pdb_kex_storage(pdb)) ProcessStorage();
	_LeaveSysLevel(krnl32lock);

	DBGASSERT(pdb_kex_storage(pdb) != NULL && ret != NULL);

	return ret;
}
