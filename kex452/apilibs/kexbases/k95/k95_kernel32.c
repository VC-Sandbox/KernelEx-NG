/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  KERNEL32 functions Windows 98 added, for programs on Windows 95 (see k95.h).
 *
 *  Calendars: Windows 95 has GetLocaleInfoA, EnumCalendarInfoA and EnumDateFormatsA, but not the calendar
 *  functions Windows 98 added. They behave as measured on Windows 98 SE (verify/k98api.c):
 *  - GetCalendarInfoA answers only CAL_ITWODIGITYEARMAX (as a string or with CAL_RETURN_NUMBER); every other
 *    CALTYPE fails with ERROR_INVALID_FLAGS, as on 98. SetCalendarInfoA sets only that value. It lives in the same
 *    registry value as on 98 (HKCU\Control Panel\International\Calendars\TwoDigitYearMax), default 2029.
 *  - EnumCalendarInfoExA and EnumDateFormatsExA work like 98's: the Gregorian calendar (and the US English one)
 *    with 95's locale data. DATE_YEARMONTH: 95 has no LOCALE_SYEARMONTH, so the format is the long date without
 *    its day parts - which gives 98's values ("MMMM, yyyy" for 0409, "MMMM yyyy" for 0407 and 040c).
 */

#include "k95.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef CAL_RETURN_NUMBER
#define CAL_RETURN_NUMBER 0x20000000
#endif
#ifndef CAL_SYEARMONTH
#define CAL_SYEARMONTH 0x2f
#endif
#ifndef CAL_ITWODIGITYEARMAX
#define CAL_ITWODIGITYEARMAX 0x30
#endif
#ifndef DATE_YEARMONTH
#define DATE_YEARMONTH 8
#endif
#define LOCALE_SYEARMONTH_98 0x1006

static const char tdym_key[] = "Control Panel\\International\\Calendars\\TwoDigitYearMax";

static BOOL calendar_known(LCID lcid, CALID cal)
{
	return cal == CAL_GREGORIAN || cal == CAL_GREGORIAN_US;
	(void) lcid;
}

static DWORD two_digit_year_max(CALID cal)
{
	char v[16], name[16];
	DWORD sz = sizeof(v), type;
	HKEY k;
	DWORD r = 2029;
	sprintf(name, "%u", (unsigned) cal);
	if (RegOpenKeyExA(HKEY_CURRENT_USER, tdym_key, 0, KEY_READ, &k) == ERROR_SUCCESS)
	{
		if (RegQueryValueExA(k, name, NULL, &type, (BYTE*) v, &sz) == ERROR_SUCCESS && type == REG_SZ)
		{
			v[sizeof(v) - 1] = 0;
			if (atoi(v) >= 99)
				r = atoi(v);
		}
		RegCloseKey(k);
	}
	return r;
}

/* year-month format: Windows 95 has no LOCALE_SYEARMONTH - the long date without its day parts (d, dd, ddd,
 * dddd, each with the separator before it, or after it when it comes first): "dddd, MMMM dd, yyyy" -> "MMMM, yyyy",
 * "dddd, d. MMMM yyyy" -> "MMMM yyyy", the values Windows 98 has for these locales */
static void year_month_format(LCID lcid, char* out, int size)
{
	char ld[80], res[80];
	int i = 0, o = 0;
	if (GetLocaleInfoA(lcid, LOCALE_SYEARMONTH_98, out, size) > 0)
		return;
	if (GetLocaleInfoA(lcid, LOCALE_SLONGDATE, ld, sizeof(ld)) <= 0)
	{
		lstrcpynA(out, "MMMM yyyy", size);
		return;
	}
	while (ld[i])
	{
		if (ld[i] == 'd')
		{
			while (ld[i] == 'd')
				i++;
			if (o == 0)
			{
				/* first part: drop the separator after it */
				while (ld[i] && ld[i] != '\'' && !IsCharAlphaA(ld[i]))
					i++;
			}
			else
			{
				/* drop the separator before it */
				while (o > 0 && res[o - 1] != '\'' && !IsCharAlphaA(res[o - 1]))
					o--;
			}
			continue;
		}
		if (ld[i] == '\'')
		{
			/* a quoted literal is kept as it is */
			res[o++] = ld[i++];
			while (ld[i] && ld[i] != '\'' && o < (int) sizeof(res) - 2)
				res[o++] = ld[i++];
			if (ld[i])
				res[o++] = ld[i++];
			continue;
		}
		if (o < (int) sizeof(res) - 1)
			res[o++] = ld[i];
		i++;
	}
	while (o > 0 && res[o - 1] == ' ')
		o--;
	res[o] = 0;
	lstrcpynA(out, o ? res : "MMMM yyyy", size);
}

/* the LOCALE_* constant that holds a CAL_* string value, 0 if there is none */
static LCTYPE cal_to_lctype(CALTYPE t)
{
	if (t >= CAL_SDAYNAME1 && t <= CAL_SDAYNAME7)
		return LOCALE_SDAYNAME1 + (t - CAL_SDAYNAME1);
	if (t >= CAL_SABBREVDAYNAME1 && t <= CAL_SABBREVDAYNAME7)
		return LOCALE_SABBREVDAYNAME1 + (t - CAL_SABBREVDAYNAME1);
	if (t >= CAL_SMONTHNAME1 && t <= CAL_SMONTHNAME12)
		return LOCALE_SMONTHNAME1 + (t - CAL_SMONTHNAME1);
	if (t >= CAL_SABBREVMONTHNAME1 && t <= CAL_SABBREVMONTHNAME12)
		return LOCALE_SABBREVMONTHNAME1 + (t - CAL_SABBREVMONTHNAME1);
	if (t == CAL_SSHORTDATE)
		return LOCALE_SSHORTDATE;
	if (t == CAL_SLONGDATE)
		return LOCALE_SLONGDATE;
	return 0;
}

static int put_string(const char* s, LPSTR buf, int cch)
{
	int n = lstrlenA(s) + 1;
	if (!cch)
		return n;
	if (!buf || cch < n)
	{
		SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return 0;
	}
	memcpy(buf, s, n);
	return n;
}

/* every CALTYPE from 95's locale data - used by EnumCalendarInfoExA */
static int cal_info(LCID Locale, CALID Calendar, CALTYPE CalType, LPSTR lpCalData, int cchData, LPDWORD lpValue)
{
	CALTYPE t = CalType & 0xffff;
	DWORD flags = CalType & ~(CAL_RETURN_NUMBER | 0xffff);
	char s[128];
	LCTYPE lt;

	if (!calendar_known(Locale, Calendar) || cchData < 0 || (CalType & CAL_RETURN_NUMBER) && cchData && !lpValue)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return 0;
	}
	if (Calendar == CAL_GREGORIAN_US)
		Locale = MAKELCID(MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), SORT_DEFAULT);
	if (CalType & CAL_RETURN_NUMBER)
	{
		DWORD v;
		if (t == CAL_ICALINTVALUE)
			v = Calendar;
		else if (t == CAL_ITWODIGITYEARMAX)
			v = two_digit_year_max(Calendar);
		else
		{
			SetLastError(ERROR_INVALID_FLAGS);
			return 0;
		}
		if (lpValue)
			*lpValue = v;
		return sizeof(DWORD);
	}
	switch (t)
	{
	case CAL_ICALINTVALUE:
		sprintf(s, "%u", (unsigned) Calendar);
		return put_string(s, lpCalData, cchData);
	case CAL_ITWODIGITYEARMAX:
		sprintf(s, "%u", (unsigned) two_digit_year_max(Calendar));
		return put_string(s, lpCalData, cchData);
	case CAL_SCALNAME:
		return put_string(Calendar == CAL_GREGORIAN_US ? "Gregorian Calendar (U.S. English)" : "Gregorian Calendar",
				lpCalData, cchData);
	case CAL_IYEAROFFSETRANGE:
	case CAL_SERASTRING:
		return put_string("", lpCalData, cchData);       /* the Gregorian calendar has no eras */
	case CAL_SMONTHNAME13:
	case CAL_SABBREVMONTHNAME13:
		return put_string("", lpCalData, cchData);       /* 12-month calendar */
	case CAL_SYEARMONTH:
		year_month_format(Locale, s, sizeof(s));
		return put_string(s, lpCalData, cchData);
	}
	lt = cal_to_lctype(t);
	if (!lt)
	{
		SetLastError(ERROR_INVALID_FLAGS);
		return 0;
	}
	return GetLocaleInfoA(Locale, lt | (flags & LOCALE_NOUSEROVERRIDE), lpCalData, cchData);
}

K95API("KERNEL32", int, GetCalendarInfoA, 24,
		(LCID Locale, CALID Calendar, CALTYPE CalType, LPSTR lpCalData, int cchData, LPDWORD lpValue))
{
	/* as on Windows 98: only the two-digit-year limit */
	if ((CalType & 0xffff) != CAL_ITWODIGITYEARMAX)
	{
		SetLastError(ERROR_INVALID_FLAGS);
		return 0;
	}
	return cal_info(Locale, Calendar, CalType, lpCalData, cchData, lpValue);
}

K95API("KERNEL32", BOOL, SetCalendarInfoA, 16, (LCID Locale, CALID Calendar, CALTYPE CalType, LPCSTR lpCalData))
{
	char name[16];
	HKEY k;
	LONG r;
	int y;
	/* as on Windows 98: only the two-digit-year limit can be set */
	if (!calendar_known(Locale, Calendar) || !lpCalData)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	if ((CalType & 0xffff) != CAL_ITWODIGITYEARMAX)
	{
		SetLastError(ERROR_INVALID_FLAGS);
		return FALSE;
	}
	y = atoi(lpCalData);
	if (y < 99 || y > 9999)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	sprintf(name, "%u", (unsigned) Calendar);
	if (RegCreateKeyExA(HKEY_CURRENT_USER, tdym_key, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL) != ERROR_SUCCESS)
		return FALSE;
	r = RegSetValueExA(k, name, 0, REG_SZ, (const BYTE*) lpCalData, lstrlenA(lpCalData) + 1);
	RegCloseKey(k);
	if (r != ERROR_SUCCESS)
	{
		SetLastError(r);
		return FALSE;
	}
	return TRUE;
}

/* the calendars a locale offers that we can describe: its own (if Gregorian) and its optional Gregorian ones */
static int locale_calendars(LCID lcid, CALID* out)
{
	char s[64];
	int n = 0;
	char* p;
	if (GetLocaleInfoA(lcid, LOCALE_IOPTIONALCALENDAR, s, sizeof(s)) <= 0)
		lstrcpyA(s, "1");
	/* 95 returns the optional calendars as a list of numbers (one or more, NUL- or space-separated) */
	for (p = s ; *p ; )
	{
		CALID c = (CALID) atoi(p);
		int i, dup = 0;
		for (i = 0 ; i < n ; i++)
			dup |= out[i] == c;
		if (!dup && calendar_known(lcid, c) && n < 8)
			out[n++] = c;
		while (*p >= '0' && *p <= '9')
			p++;
		while (*p && (*p < '0' || *p > '9'))
			p++;
	}
	if (!n)
		out[n++] = CAL_GREGORIAN;
	return n;
}

K95API("KERNEL32", BOOL, EnumCalendarInfoExA, 16,
		(CALINFO_ENUMPROCEXA lpCalInfoEnumProcEx, LCID Locale, CALID Calendar, CALTYPE CalType))
{
	CALID cals[8];
	int n, i;
	if (!lpCalInfoEnumProcEx)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	if (Calendar == ENUM_ALL_CALENDARS)
		n = locale_calendars(Locale, cals);
	else if (calendar_known(Locale, Calendar))
	{
		cals[0] = Calendar;
		n = 1;
	}
	else
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	for (i = 0 ; i < n ; i++)
	{
		char s[256];
		if (cal_info(Locale, cals[i], CalType & ~CAL_RETURN_NUMBER, s, sizeof(s), NULL) <= 0)
		{
			if (GetLastError() == ERROR_INVALID_FLAGS)
				return FALSE;
			continue;
		}
		if (!lpCalInfoEnumProcEx(s, cals[i]))
			break;
	}
	return TRUE;
}

/* EnumDateFormatsExA on top of 95's EnumDateFormatsA: the callback gets the locale's calendar id too.
 * EnumDateFormatsA has no context argument, so one enumeration runs at a time in a process (k95.h) */
static BOOL CALLBACK edf_thunk(LPSTR fmt)
{
	k95_proc* p = k95_get_proc();
	return ((DATEFMT_ENUMPROCEXA) p->edf_proc)(fmt, p->edf_cal);
}

K95API("KERNEL32", BOOL, EnumDateFormatsExA, 12, (DATEFMT_ENUMPROCEXA lpDateFmtEnumProcEx, LCID Locale, DWORD dwFlags))
{
	char s[16];
	CALID cal;
	BOOL r;
	k95_proc* p;
	if (!lpDateFmtEnumProcEx)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	cal = GetLocaleInfoA(Locale, LOCALE_ICALENDARTYPE, s, sizeof(s)) > 0 ? atoi(s) : CAL_GREGORIAN;
	if (dwFlags & DATE_YEARMONTH)
	{
		char fmt[80];
		if (dwFlags & ~(DATE_YEARMONTH | LOCALE_USE_CP_ACP))
		{
			SetLastError(ERROR_INVALID_FLAGS);
			return FALSE;
		}
		year_month_format(Locale, fmt, sizeof(fmt));
		lpDateFmtEnumProcEx(fmt, cal);
		return TRUE;
	}
	if (!(p = k95_get_proc()))
	{
		SetLastError(ERROR_NOT_ENOUGH_MEMORY);
		return FALSE;
	}
	EnterCriticalSection(&p->cs);
	{
		void* old_proc = p->edf_proc;          /* a callback may enumerate again (same thread: the CS is recursive) */
		DWORD old_cal = p->edf_cal;
		p->edf_proc = (void*) lpDateFmtEnumProcEx;
		p->edf_cal = cal;
		r = EnumDateFormatsA(edf_thunk, Locale, dwFlags & ~LOCALE_USE_CP_ACP);
		p->edf_proc = old_proc;
		p->edf_cal = old_cal;
	}
	LeaveCriticalSection(&p->cs);
	return r;
}

/* Write watching. Windows 98 has it (measured: VirtualAlloc(MEM_WRITE_WATCH) works and GetWriteWatch reports the
 * written page); Windows 95's VirtualAlloc does not know MEM_WRITE_WATCH. On 95 VirtualAlloc allocates without the
 * flag and remembers the region (per process); GetWriteWatch then reports every committed page of a watched region
 * as written - a superset of the truth, which is what callers like garbage collectors need to stay correct (they
 * only rescan more). Memory that is not watched gives Windows 98's answer: 0, no pages, granularity 4096. */
#ifndef MEM_WRITE_WATCH
#define MEM_WRITE_WATCH 0x00200000
#endif
#ifndef WRITE_WATCH_FLAG_RESET
#define WRITE_WATCH_FLAG_RESET 1
#endif

K95API("KERNEL32", LPVOID, VirtualAlloc, 16, (LPVOID lpAddress, SIZE_T dwSize, DWORD flAllocationType, DWORD flProtect))
{
	LPVOID r;
	k95_proc* p;
	int i;
	if (!(flAllocationType & MEM_WRITE_WATCH))
		return VirtualAlloc(lpAddress, dwSize, flAllocationType, flProtect);
	/* as on NT/98: write watching needs a new reservation */
	if (!(flAllocationType & MEM_RESERVE) || !(p = k95_get_proc()))
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return NULL;
	}
	r = VirtualAlloc(lpAddress, dwSize, flAllocationType & ~MEM_WRITE_WATCH, flProtect);
	if (!r)
		return NULL;
	EnterCriticalSection(&p->cs);
	for (i = 0 ; i < 64 ; i++)
		if (!p->ww[i].base)
		{
			p->ww[i].base = (BYTE*) r;
			p->ww[i].size = (dwSize + 0xfff) & ~0xfff;
			break;
		}
	LeaveCriticalSection(&p->cs);
	if (i == 64)
	{
		VirtualFree(r, 0, MEM_RELEASE);
		SetLastError(ERROR_NOT_ENOUGH_MEMORY);
		return NULL;
	}
	return r;
}

K95API("KERNEL32", BOOL, VirtualFree, 12, (LPVOID lpAddress, SIZE_T dwSize, DWORD dwFreeType))
{
	BOOL r = VirtualFree(lpAddress, dwSize, dwFreeType);
	k95_proc* p;
	int i;
	if (r && (dwFreeType & MEM_RELEASE) && (p = (k95_proc*) k95_get_proc()))
	{
		EnterCriticalSection(&p->cs);
		for (i = 0 ; i < 64 ; i++)
			if (p->ww[i].base == (BYTE*) lpAddress)
				p->ww[i].base = NULL;
		LeaveCriticalSection(&p->cs);
	}
	return r;
}

K95API("KERNEL32", UINT, GetWriteWatch, 24,
		(DWORD dwFlags, PVOID lpBaseAddress, SIZE_T dwRegionSize, PVOID* lpAddresses, ULONG_PTR* lpdwCount,
		 PULONG lpdwGranularity))
{
	k95_proc* p = k95_get_proc();
	BYTE* b = (BYTE*) lpBaseAddress;
	ULONG_PTR n = 0, max;
	BOOL watched = FALSE;
	int i;
	if (!lpdwCount || !lpdwGranularity || (dwFlags & ~WRITE_WATCH_FLAG_RESET) || (*lpdwCount && !lpAddresses))
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return (UINT) -1;
	}
	max = *lpdwCount;
	if (p)
	{
		EnterCriticalSection(&p->cs);
		for (i = 0 ; i < 64 ; i++)
			if (p->ww[i].base && b >= p->ww[i].base && b + dwRegionSize <= p->ww[i].base + p->ww[i].size)
				watched = TRUE;
		LeaveCriticalSection(&p->cs);
	}
	if (watched)
	{
		BYTE* a = (BYTE*) ((DWORD) b & ~0xfff);
		while (a < b + dwRegionSize && n < max)
		{
			MEMORY_BASIC_INFORMATION mbi;
			if (!VirtualQuery(a, &mbi, sizeof(mbi)))
				break;
			if (mbi.State == MEM_COMMIT)
			{
				BYTE* e = (BYTE*) mbi.BaseAddress + mbi.RegionSize;
				for ( ; a < e && a < b + dwRegionSize && n < max ; a += 0x1000)
					lpAddresses[n++] = a;
			}
			else
				a = (BYTE*) mbi.BaseAddress + mbi.RegionSize;
		}
	}
	*lpdwCount = n;
	*lpdwGranularity = 0x1000;
	return 0;
}

K95API("KERNEL32", UINT, ResetWriteWatch, 8, (LPVOID lpBaseAddress, SIZE_T dwRegionSize))
{
	return 0;   /* pages of watched regions always count as written */
}

/* Device wake-up requests: Windows 98 SE returns FALSE for them (measured with a file handle); 95 has no device
 * power management at all */
K95API("KERNEL32", BOOL, RequestDeviceWakeup, 4, (HANDLE hDevice))
{
	return FALSE;
}

K95API("KERNEL32", BOOL, CancelDeviceWakeupRequest, 4, (HANDLE hDevice))
{
	return FALSE;
}
