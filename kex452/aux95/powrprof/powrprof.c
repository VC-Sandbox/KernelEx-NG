/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  POWRPROF.DLL for Windows 95 (Windows 98 has it with ACPI/OnNow power schemes). Windows 95 has APM only:
 *  no power schemes (those functions fail), standby through SetSystemPowerState when APM is there, no
 *  hibernation. GetPwrCapabilities describes that.
 */
#include "../aux95.h"
#include <string.h>

/* SYSTEM_POWER_CAPABILITIES as far as these flags go (the structure is 76 bytes) */
typedef struct
{
	BOOLEAN PowerButtonPresent, SleepButtonPresent, LidPresent, SystemS1, SystemS2, SystemS3, SystemS4, SystemS5,
		HiberFilePresent, FullWake, VideoDimPresent, ApmPresent, UpsPresent, ThermalControl, ProcessorThrottle;
	BYTE rest[76 - 15];
} k95_SPC;

static BOOL apm_present(void)
{
	SYSTEM_POWER_STATUS s;
	/* without APM Windows 95 reports everything as unknown */
	return GetSystemPowerStatus(&s) && (s.ACLineStatus != 255 || s.BatteryFlag != 255);
}

X95 BOOLEAN WINAPI x95_GetPwrCapabilities(k95_SPC* c)
{
	if (!c)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	memset(c, 0, sizeof(*c));
	c->ApmPresent = (BOOLEAN) apm_present();
	c->SystemS1 = c->ApmPresent;       /* standby */
	c->SystemS5 = TRUE;                /* soft off */
	return TRUE;
}

X95 BOOLEAN WINAPI x95_IsPwrSuspendAllowed(void)
{
	return (BOOLEAN) apm_present();
}

X95 BOOLEAN WINAPI x95_IsPwrHibernateAllowed(void)
{
	return FALSE;
}

X95 BOOLEAN WINAPI x95_IsPwrShutdownAllowed(void)
{
	return TRUE;
}

X95 BOOLEAN WINAPI x95_SetSuspendState(BOOLEAN Hibernate, BOOLEAN ForceCritical, BOOLEAN DisableWakeEvent)
{
	if (Hibernate || !apm_present())
	{
		SetLastError(ERROR_NOT_SUPPORTED);
		return FALSE;
	}
	return (BOOLEAN) SetSystemPowerState(TRUE, ForceCritical);
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r)
{
	if (reason == DLL_PROCESS_ATTACH)
		DisableThreadLibraryCalls(h);
	return TRUE;
}
