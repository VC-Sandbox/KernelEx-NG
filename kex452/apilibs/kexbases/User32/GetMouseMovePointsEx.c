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

#include "common.h"
#include "_user32_apilist.h"

GetMouseMovePoints_t GetMouseMovePoints_pfn;

/* MAKE_EXPORT GetMouseMovePointsEx_98=GetMouseMovePointsEx */
int WINAPI GetMouseMovePointsEx_98(UINT size, LPMOUSEMOVEPOINT ptin, LPMOUSEMOVEPOINT ptout, int count, DWORD res)
{
	if (!GetMouseMovePoints_pfn) /* win95 port: Windows 95 USER32 has no GetMouseMovePoints */
	{
		SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
		return -1;
	}
	return GetMouseMovePoints_pfn(size, ptin, ptout, count, res);
}
