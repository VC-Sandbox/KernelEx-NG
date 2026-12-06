/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  SETUPAPI.DLL for Windows 95 (Windows 98 SE has it; Windows 95 does not).
 *  - Device information sets (SetupDi*): the devices of the live device tree (aux95 CFGMGR32), with their class
 *    from the device key's ClassGUID, or - Windows 95 has no class GUIDs - the standard GUID of its class name
 *    (devguid.h). Only present devices; Windows 95 has no device interfaces (such a set is empty).
 *  - INF files: SetupOpenInfFile and the line/field functions, following the INF syntax (sections, keys,
 *    comma-separated fields, quotes, line continuation, %strings% from [Strings]).
 *  Installing (file queues, SetupInstallFromInfSection, ...) is left to the generated stubs.
 */
#include "../aux95.h"
#include <setupapi.h>
#include <cfgmgr32.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

static void* xalloc(DWORD n) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n ? n : 1); }
static void* xrealloc(void* p, DWORD n) { return p ? HeapReAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, p, n) : xalloc(n); }
static void xfree(void* p) { if (p) HeapFree(GetProcessHeap(), 0, p); }
static char* xstrdup(const char* s) { char* r = (char*) xalloc(lstrlenA(s) + 1); if (r) lstrcpyA(r, s); return r; }

static char* w2a(LPCWSTR w)
{
	int n;
	char* a;
	if (!w)
		return NULL;
	n = WideCharToMultiByte(CP_ACP, 0, w, -1, NULL, 0, NULL, NULL);
	a = (char*) xalloc(n + 1);
	if (a)
		WideCharToMultiByte(CP_ACP, 0, w, -1, a, n, NULL, NULL);
	return a;
}

/* copy a string to a (buffer, size, required) triple - A and W */
static BOOL out_a(const char* s, PSTR buf, DWORD size, PDWORD req)
{
	DWORD n = lstrlenA(s) + 1;
	if (req)
		*req = n;
	if (!buf || size < n)
	{
		SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return FALSE;
	}
	memcpy(buf, s, n);
	SetLastError(NO_ERROR);          /* Windows 98's SETUPAPI clears the error code on success */
	return TRUE;
}

static BOOL out_w(const char* s, PWSTR buf, DWORD size, PDWORD req)
{
	DWORD n = MultiByteToWideChar(CP_ACP, 0, s, -1, NULL, 0);
	if (req)
		*req = n;
	if (!buf || size < n)
	{
		SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return FALSE;
	}
	MultiByteToWideChar(CP_ACP, 0, s, -1, buf, size);
	SetLastError(NO_ERROR);
	return TRUE;
}

/******************************** classes ********************************/

/* Windows 95 class names and the standard class GUIDs (devguid.h) */
static const struct { const char* name; GUID g; } classes[] =
{
	{ "Adapter",      { 0x4d36e964, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "CDROM",        { 0x4d36e965, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "DiskDrive",    { 0x4d36e967, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "Display",      { 0x4d36e968, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "fdc",          { 0x4d36e969, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "hdc",          { 0x4d36e96a, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "Keyboard",     { 0x4d36e96b, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "MEDIA",        { 0x4d36e96c, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "Modem",        { 0x4d36e96d, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "Monitor",      { 0x4d36e96e, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "Mouse",        { 0x4d36e96f, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "MTD",          { 0x4d36e970, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "MultiFunction",{ 0x4d36e971, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "Net",          { 0x4d36e972, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "NetClient",    { 0x4d36e973, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "NetService",   { 0x4d36e974, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "NetTrans",     { 0x4d36e975, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "PCMCIA",       { 0x4d36e977, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "Ports",        { 0x4d36e978, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "Printer",      { 0x4d36e979, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "SCSIAdapter",  { 0x4d36e97b, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "System",       { 0x4d36e97d, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "Unknown",      { 0x4d36e97e, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "FloppyDisk",   { 0x4d36e980, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "Infrared",     { 0x6bdd1fc5, 0x810f, 0x11d0, { 0xbe, 0xc7, 0x08, 0x00, 0x2b, 0xe2, 0x09, 0x2f } } },
	{ "USB",          { 0x36fc9e60, 0xc465, 0x11cf, { 0x80, 0x56, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } } },
	{ "HID",          { 0x745a17a0, 0x74d3, 0x11d0, { 0xb6, 0xfe, 0x00, 0xa0, 0xc9, 0x0f, 0x57, 0xda } } },
	{ "Image",        { 0x6bdd1fc6, 0x810f, 0x11d0, { 0xbe, 0xc7, 0x08, 0x00, 0x2b, 0xe2, 0x09, 0x2f } } },
	{ "TapeDrive",    { 0x6d807884, 0x7d21, 0x11cf, { 0x80, 0x1c, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } } },
	{ "Battery",      { 0x72631e54, 0x78a4, 0x11d0, { 0xbc, 0xf7, 0x00, 0xaa, 0x00, 0xb7, 0xb3, 0x2a } } },
	{ "1394",         { 0x6bdd1fc1, 0x810f, 0x11d0, { 0xbe, 0xc7, 0x08, 0x00, 0x2b, 0xe2, 0x09, 0x2f } } },
	{ "SmartCardReader", { 0x50dd5230, 0xba8a, 0x11d1, { 0xbf, 0x5d, 0x00, 0x00, 0xf8, 0x05, 0xf5, 0x30 } } },
};
#define NCLASSES (sizeof(classes) / sizeof(classes[0]))

static void guid_str(const GUID* g, char* s)
{
	sprintf(s, "{%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}", (unsigned long) g->Data1, g->Data2, g->Data3,
			g->Data4[0], g->Data4[1], g->Data4[2], g->Data4[3], g->Data4[4], g->Data4[5], g->Data4[6], g->Data4[7]);
}

static BOOL str_guid(const char* s, GUID* g)
{
	unsigned long d1;
	unsigned d2, d3, b[8];
	int i;
	if (sscanf(s, "{%8lx-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x}", &d1, &d2, &d3, &b[0], &b[1], &b[2], &b[3], &b[4], &b[5],
			&b[6], &b[7]) != 11)
		return FALSE;
	g->Data1 = d1;
	g->Data2 = (WORD) d2;
	g->Data3 = (WORD) d3;
	for (i = 0 ; i < 8 ; i++)
		g->Data4[i] = (BYTE) b[i];
	return TRUE;
}

static const char* class_name_of(const GUID* g)
{
	unsigned i;
	for (i = 0 ; i < NCLASSES ; i++)
		if (!memcmp(&classes[i].g, g, sizeof(GUID)))
			return classes[i].name;
	return NULL;
}

static BOOL class_guid_of(const char* name, GUID* g)
{
	unsigned i;
	for (i = 0 ; i < NCLASSES ; i++)
		if (!lstrcmpiA(classes[i].name, name))
		{
			*g = classes[i].g;
			return TRUE;
		}
	return FALSE;
}

/* a device's class: ClassGUID of its key, else the GUID of its class name */
static BOOL device_class(DEVINST dn, GUID* g)
{
	char s[64];
	ULONG len = sizeof(s), type;
	if (CM_Get_DevNode_Registry_PropertyA(dn, CM_DRP_CLASSGUID, &type, s, &len, 0) == CR_SUCCESS && str_guid(s, g))
		return TRUE;
	len = sizeof(s);
	if (CM_Get_DevNode_Registry_PropertyA(dn, CM_DRP_CLASS, &type, s, &len, 0) == CR_SUCCESS && class_guid_of(s, g))
		return TRUE;
	memset(g, 0, sizeof(*g));
	return FALSE;
}

/******************************** device information sets ********************************/

typedef struct
{
	DWORD magic;
	GUID cls;
	BOOL has_cls;
	int n, cap;
	struct devent { DEVINST dn; GUID cls; } *dev;
} devset;

#define SET_MAGIC 0x53443935    /* "59DS" */

static devset* to_set(HDEVINFO h)
{
	devset* s = (devset*) h;
	if (!s || h == INVALID_HANDLE_VALUE || IsBadReadPtr(s, sizeof(*s)) || s->magic != SET_MAGIC)
		return NULL;
	return s;
}

static devset* new_set(const GUID* cls)
{
	devset* s = (devset*) xalloc(sizeof(devset));
	if (!s)
		return NULL;
	s->magic = SET_MAGIC;
	if (cls)
	{
		s->cls = *cls;
		s->has_cls = TRUE;
	}
	return s;
}

static void set_add(devset* s, DEVINST dn, const GUID* cls)
{
	if (s->n == s->cap)
	{
		int c = s->cap ? s->cap * 2 : 32;
		void* p = xrealloc(s->dev, c * sizeof(s->dev[0]));
		if (!p)
			return;
		s->dev = (struct devent*) p;
		s->cap = c;
	}
	s->dev[s->n].dn = dn;
	s->dev[s->n].cls = *cls;
	s->n++;
}

static BOOL id_has_enumerator(const char* id, const char* e)
{
	char head[MAX_DEVICE_ID_LEN];
	int n = lstrlenA(e);
	lstrcpynA(head, id, n + 1);
	return !lstrcmpiA(head, e) && id[n] == '\\';
}

static void walk(devset* s, DEVINST dn, const GUID* cls, const char* enumerator, int depth)
{
	while (dn && depth < 64)
	{
		DEVINST child = 0, sib = 0;
		GUID g;
		char id[MAX_DEVICE_ID_LEN];
		BOOL known = device_class(dn, &g);
		HKEY dk = NULL;
		/* the tree's own nodes (HTREE\...) have no device key or no class and are no devices (as Windows 98) */
		BOOL device = known && CM_Open_DevNode_Key(dn, KEY_READ, 0, RegDisposition_OpenExisting, &dk, CM_REGISTRY_HARDWARE) == CR_SUCCESS;
		if (dk)
			RegCloseKey(dk);
		if (device && (!cls || (known && !memcmp(&g, cls, sizeof(GUID)))) &&
				(!enumerator || (CM_Get_Device_IDA(dn, id, sizeof(id), 0) == CR_SUCCESS &&
				id_has_enumerator(id, enumerator))))
			set_add(s, dn, &g);
		if (CM_Get_Child(&child, dn, 0) == CR_SUCCESS)
			walk(s, child, cls, enumerator, depth + 1);
		if (CM_Get_Sibling(&sib, dn, 0) != CR_SUCCESS)
			break;
		dn = sib;
	}
}

static HDEVINFO get_class_devs(const GUID* ClassGuid, const char* Enumerator, DWORD Flags, devset* into)
{
	devset* s = into ? into : new_set((Flags & DIGCF_ALLCLASSES) ? NULL : ClassGuid);
	DEVINST root;
	if (!s)
	{
		SetLastError(ERROR_NOT_ENOUGH_MEMORY);
		return INVALID_HANDLE_VALUE;
	}
	if (!(Flags & DIGCF_ALLCLASSES) && !ClassGuid && !(Flags & DIGCF_DEVICEINTERFACE))
	{
		if (!into)
			xfree(s);
		SetLastError(ERROR_INVALID_PARAMETER);
		return INVALID_HANDLE_VALUE;
	}
	/* Windows 95 has no device interfaces: such a set stays empty */
	if (!(Flags & DIGCF_DEVICEINTERFACE) && CM_Locate_DevNodeA(&root, NULL, 0) == CR_SUCCESS)
		walk(s, root, (Flags & DIGCF_ALLCLASSES) ? NULL : ClassGuid, Enumerator && *Enumerator ? Enumerator : NULL, 0);
	return (HDEVINFO) s;
}

X95 HDEVINFO WINAPI x95_SetupDiGetClassDevsA(const GUID* ClassGuid, PCSTR Enumerator, HWND hwndParent, DWORD Flags)
{
	return get_class_devs(ClassGuid, Enumerator, Flags, NULL);
}

X95 HDEVINFO WINAPI x95_SetupDiGetClassDevsW(const GUID* ClassGuid, PCWSTR Enumerator, HWND hwndParent, DWORD Flags)
{
	char* e = w2a(Enumerator);
	HDEVINFO h = get_class_devs(ClassGuid, e, Flags, NULL);
	xfree(e);
	return h;
}

X95 HDEVINFO WINAPI x95_SetupDiGetClassDevsExA(const GUID* ClassGuid, PCSTR Enumerator, HWND hwndParent, DWORD Flags,
		HDEVINFO DeviceInfoSet, PCSTR MachineName, PVOID Reserved)
{
	if (MachineName && *MachineName)
	{
		SetLastError(ERROR_INVALID_MACHINENAME);
		return INVALID_HANDLE_VALUE;
	}
	return get_class_devs(ClassGuid, Enumerator, Flags, DeviceInfoSet ? to_set(DeviceInfoSet) : NULL);
}

X95 HDEVINFO WINAPI x95_SetupDiGetClassDevsExW(const GUID* ClassGuid, PCWSTR Enumerator, HWND hwndParent, DWORD Flags,
		HDEVINFO DeviceInfoSet, PCWSTR MachineName, PVOID Reserved)
{
	char* e = w2a(Enumerator);
	HDEVINFO h;
	if (MachineName && *MachineName)
	{
		xfree(e);
		SetLastError(ERROR_INVALID_MACHINENAME);
		return INVALID_HANDLE_VALUE;
	}
	h = get_class_devs(ClassGuid, e, Flags, DeviceInfoSet ? to_set(DeviceInfoSet) : NULL);
	xfree(e);
	return h;
}

X95 HDEVINFO WINAPI x95_SetupDiCreateDeviceInfoList(const GUID* ClassGuid, HWND hwndParent)
{
	devset* s = new_set(ClassGuid);
	if (!s)
	{
		SetLastError(ERROR_NOT_ENOUGH_MEMORY);
		return INVALID_HANDLE_VALUE;
	}
	return (HDEVINFO) s;
}

X95 BOOL WINAPI x95_SetupDiDestroyDeviceInfoList(HDEVINFO DeviceInfoSet)
{
	devset* s = to_set(DeviceInfoSet);
	if (!s)
	{
		SetLastError(ERROR_INVALID_HANDLE);
		return FALSE;
	}
	s->magic = 0;
	xfree(s->dev);
	xfree(s);
	return TRUE;
}

X95 BOOL WINAPI x95_SetupDiGetDeviceInfoListClass(HDEVINFO DeviceInfoSet, LPGUID ClassGuid)
{
	devset* s = to_set(DeviceInfoSet);
	if (!s || !ClassGuid)
	{
		SetLastError(s ? ERROR_INVALID_PARAMETER : ERROR_INVALID_HANDLE);
		return FALSE;
	}
	if (!s->has_cls)
	{
		SetLastError(ERROR_NO_ASSOCIATED_CLASS);
		return FALSE;
	}
	*ClassGuid = s->cls;
	return TRUE;
}

X95 BOOL WINAPI x95_SetupDiEnumDeviceInfo(HDEVINFO DeviceInfoSet, DWORD MemberIndex, PSP_DEVINFO_DATA DeviceInfoData)
{
	devset* s = to_set(DeviceInfoSet);
	if (!s)
	{
		SetLastError(ERROR_INVALID_HANDLE);
		return FALSE;
	}
	if (!DeviceInfoData || DeviceInfoData->cbSize != sizeof(SP_DEVINFO_DATA))
	{
		SetLastError(ERROR_INVALID_USER_BUFFER);
		return FALSE;
	}
	if ((int) MemberIndex >= s->n)
	{
		SetLastError(ERROR_NO_MORE_ITEMS);
		return FALSE;
	}
	DeviceInfoData->ClassGuid = s->dev[MemberIndex].cls;
	DeviceInfoData->DevInst = s->dev[MemberIndex].dn;
	DeviceInfoData->Reserved = 0;
	return TRUE;
}

static BOOL check_data(HDEVINFO h, PSP_DEVINFO_DATA d)
{
	if (!to_set(h))
	{
		SetLastError(ERROR_INVALID_HANDLE);
		return FALSE;
	}
	if (!d || d->cbSize != sizeof(SP_DEVINFO_DATA))
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	return TRUE;
}

X95 BOOL WINAPI x95_SetupDiGetDeviceInstanceIdA(HDEVINFO DeviceInfoSet, PSP_DEVINFO_DATA DeviceInfoData, PSTR DeviceInstanceId,
		DWORD DeviceInstanceIdSize, PDWORD RequiredSize)
{
	char id[MAX_DEVICE_ID_LEN];
	if (!check_data(DeviceInfoSet, DeviceInfoData))
		return FALSE;
	if (CM_Get_Device_IDA(DeviceInfoData->DevInst, id, sizeof(id), 0) != CR_SUCCESS)
	{
		SetLastError(ERROR_NO_SUCH_DEVINST);
		return FALSE;
	}
	return out_a(id, DeviceInstanceId, DeviceInstanceIdSize, RequiredSize);
}

X95 BOOL WINAPI x95_SetupDiGetDeviceInstanceIdW(HDEVINFO DeviceInfoSet, PSP_DEVINFO_DATA DeviceInfoData, PWSTR DeviceInstanceId,
		DWORD DeviceInstanceIdSize, PDWORD RequiredSize)
{
	char id[MAX_DEVICE_ID_LEN];
	if (!check_data(DeviceInfoSet, DeviceInfoData))
		return FALSE;
	if (CM_Get_Device_IDA(DeviceInfoData->DevInst, id, sizeof(id), 0) != CR_SUCCESS)
	{
		SetLastError(ERROR_NO_SUCH_DEVINST);
		return FALSE;
	}
	return out_w(id, DeviceInstanceId, DeviceInstanceIdSize, RequiredSize);
}

/* SPDRP_x = CM_DRP_x - 1 */
static BOOL get_prop(HDEVINFO h, PSP_DEVINFO_DATA d, DWORD prop, PDWORD type, PBYTE buf, DWORD size, PDWORD req, BOOL wide)
{
	ULONG len = size, t = 0;
	CONFIGRET r;
	if (!check_data(h, d))
		return FALSE;
	if (prop == SPDRP_CLASSGUID)
	{
		/* Windows 95 device keys have no ClassGUID: the GUID of the class */
		char s[64];
		ULONG l2 = sizeof(s), t2;
		if (CM_Get_DevNode_Registry_PropertyA(d->DevInst, CM_DRP_CLASSGUID, &t2, s, &l2, 0) != CR_SUCCESS)
		{
			static const GUID null_guid = { 0 };
			if (!memcmp(&d->ClassGuid, &null_guid, sizeof(GUID)) && !class_name_of(&d->ClassGuid))
			{
				SetLastError(ERROR_INVALID_DATA);
				return FALSE;
			}
			guid_str(&d->ClassGuid, s);
			if (type)
				*type = REG_SZ;
			return wide ? out_w(s, (PWSTR) buf, size / sizeof(WCHAR), req) : out_a(s, (PSTR) buf, size, req);
		}
	}
	if (wide)
		r = CM_Get_DevNode_Registry_PropertyW(d->DevInst, prop + 1, &t, buf, &len, 0);
	else
		r = CM_Get_DevNode_Registry_PropertyA(d->DevInst, prop + 1, &t, buf, &len, 0);
	if (type)
		*type = t;
	if (req)
		*req = len;
	switch (r)
	{
	case CR_SUCCESS: return TRUE;
	case CR_BUFFER_SMALL: SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE;
	case CR_INVALID_PROPERTY: SetLastError(ERROR_INVALID_REG_PROPERTY); return FALSE;
	default: SetLastError(ERROR_INVALID_DATA); return FALSE;
	}
}

X95 BOOL WINAPI x95_SetupDiGetDeviceRegistryPropertyA(HDEVINFO h, PSP_DEVINFO_DATA d, DWORD Property, PDWORD PropertyRegDataType,
		PBYTE PropertyBuffer, DWORD PropertyBufferSize, PDWORD RequiredSize)
{
	return get_prop(h, d, Property, PropertyRegDataType, PropertyBuffer, PropertyBufferSize, RequiredSize, FALSE);
}

X95 BOOL WINAPI x95_SetupDiGetDeviceRegistryPropertyW(HDEVINFO h, PSP_DEVINFO_DATA d, DWORD Property, PDWORD PropertyRegDataType,
		PBYTE PropertyBuffer, DWORD PropertyBufferSize, PDWORD RequiredSize)
{
	return get_prop(h, d, Property, PropertyRegDataType, PropertyBuffer, PropertyBufferSize, RequiredSize, TRUE);
}

X95 HKEY WINAPI x95_SetupDiOpenDevRegKey(HDEVINFO h, PSP_DEVINFO_DATA d, DWORD Scope, DWORD HwProfile, DWORD KeyType, REGSAM samDesired)
{
	HKEY k = NULL;
	if (!check_data(h, d))
		return (HKEY) INVALID_HANDLE_VALUE;
	if (CM_Open_DevNode_Key(d->DevInst, samDesired, 0, RegDisposition_OpenExisting, &k,
			KeyType == DIREG_DRV ? CM_REGISTRY_SOFTWARE : CM_REGISTRY_HARDWARE) != CR_SUCCESS)
	{
		SetLastError(ERROR_KEY_DOES_NOT_EXIST);
		return (HKEY) INVALID_HANDLE_VALUE;
	}
	return k;
}

/* classes: Windows 95 keeps them by name under Services\Class */
static const char class_key[] = "System\\CurrentControlSet\\Services\\Class";

/* the class name as the registry spells it (Services\Class\<name>) */
static const char* class_key_name(const GUID* g, char* buf, DWORD size)
{
	const char* n = g ? class_name_of(g) : NULL;
	HKEY k;
	DWORD i;
	char name[64];
	if (!n)
		return NULL;
	lstrcpynA(buf, n, size);
	if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, class_key, 0, KEY_READ, &k) == ERROR_SUCCESS)
	{
		for (i = 0 ; RegEnumKeyA(k, i, name, sizeof(name)) == ERROR_SUCCESS ; i++)
			if (!lstrcmpiA(name, n))
			{
				lstrcpynA(buf, name, size);
				break;
			}
		RegCloseKey(k);
	}
	return buf;
}

X95 BOOL WINAPI x95_SetupDiClassNameFromGuidA(const GUID* ClassGuid, PSTR ClassName, DWORD ClassNameSize, PDWORD RequiredSize)
{
	char kn[64];
	const char* n = class_key_name(ClassGuid, kn, sizeof(kn));
	if (!n)
	{
		SetLastError(ERROR_INVALID_CLASS);
		return FALSE;
	}
	return out_a(n, ClassName, ClassNameSize, RequiredSize);
}

X95 BOOL WINAPI x95_SetupDiClassNameFromGuidW(const GUID* ClassGuid, PWSTR ClassName, DWORD ClassNameSize, PDWORD RequiredSize)
{
	char kn[64];
	const char* n = class_key_name(ClassGuid, kn, sizeof(kn));
	if (!n)
	{
		SetLastError(ERROR_INVALID_CLASS);
		return FALSE;
	}
	return out_w(n, ClassName, ClassNameSize, RequiredSize);
}

X95 BOOL WINAPI x95_SetupDiClassGuidsFromNameA(PCSTR ClassName, LPGUID ClassGuidList, DWORD ClassGuidListSize, PDWORD RequiredSize)
{
	GUID g;
	DWORD n = ClassName && class_guid_of(ClassName, &g) ? 1 : 0;
	if (RequiredSize)
		*RequiredSize = n;
	if (n && ClassGuidListSize >= 1 && ClassGuidList)
		ClassGuidList[0] = g;
	if (n && ClassGuidListSize < 1)
	{
		SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return FALSE;
	}
	return TRUE;
}

X95 BOOL WINAPI x95_SetupDiClassGuidsFromNameW(PCWSTR ClassName, LPGUID ClassGuidList, DWORD ClassGuidListSize, PDWORD RequiredSize)
{
	char* a = w2a(ClassName);
	BOOL r = x95_SetupDiClassGuidsFromNameA(a, ClassGuidList, ClassGuidListSize, RequiredSize);
	xfree(a);
	return r;
}

static BOOL class_desc(const GUID* g, char* out, DWORD size)
{
	const char* n = g ? class_name_of(g) : NULL;
	char path[MAX_PATH];
	HKEY k;
	LONG sz = size;
	if (!n)
		return FALSE;
	sprintf(path, "%s\\%s", class_key, n);
	if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &k))
		return FALSE;
	if (RegQueryValueA(k, NULL, out, &sz) || !out[0])
		lstrcpynA(out, n, size);
	RegCloseKey(k);
	return TRUE;
}

X95 BOOL WINAPI x95_SetupDiGetClassDescriptionA(const GUID* ClassGuid, PSTR ClassDescription, DWORD ClassDescriptionSize, PDWORD RequiredSize)
{
	char d[LINE_LEN];
	if (!class_desc(ClassGuid, d, sizeof(d)))
	{
		SetLastError(ERROR_INVALID_CLASS);
		return FALSE;
	}
	return out_a(d, ClassDescription, ClassDescriptionSize, RequiredSize);
}

X95 BOOL WINAPI x95_SetupDiGetClassDescriptionW(const GUID* ClassGuid, PWSTR ClassDescription, DWORD ClassDescriptionSize, PDWORD RequiredSize)
{
	char d[LINE_LEN];
	if (!class_desc(ClassGuid, d, sizeof(d)))
	{
		SetLastError(ERROR_INVALID_CLASS);
		return FALSE;
	}
	return out_w(d, ClassDescription, ClassDescriptionSize, RequiredSize);
}

X95 BOOL WINAPI x95_SetupDiBuildClassInfoList(DWORD Flags, LPGUID ClassGuidList, DWORD ClassGuidListSize, PDWORD RequiredSize)
{
	HKEY k;
	char name[64];
	DWORD i, n = 0;
	if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, class_key, 0, KEY_READ, &k))
	{
		SetLastError(ERROR_INVALID_CLASS);
		return FALSE;
	}
	for (i = 0 ; RegEnumKeyA(k, i, name, sizeof(name)) == ERROR_SUCCESS ; i++)
	{
		GUID g;
		if (!class_guid_of(name, &g))
			continue;
		if (ClassGuidList && n < ClassGuidListSize)
			ClassGuidList[n] = g;
		n++;
	}
	RegCloseKey(k);
	if (RequiredSize)
		*RequiredSize = n;
	if (n > ClassGuidListSize)
	{
		SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return FALSE;
	}
	return TRUE;
}

/******************************** INF files ********************************/

typedef struct { char* key; int nfields; char** fields; } inf_line;
typedef struct { char* name; int n, cap; inf_line* lines; } inf_section;
typedef struct { DWORD magic; int n, cap; inf_section* sec; } inf_file;
#define INF_MAGIC 0x46494E39    /* "9NIF" */

static inf_file* to_inf(HINF h)
{
	inf_file* f = (inf_file*) h;
	if (!f || h == INVALID_HANDLE_VALUE || IsBadReadPtr(f, sizeof(*f)) || f->magic != INF_MAGIC)
		return NULL;
	return f;
}

static inf_section* find_section(inf_file* f, const char* name)
{
	int i;
	for (i = 0 ; i < f->n ; i++)
		if (!lstrcmpiA(f->sec[i].name, name))
			return &f->sec[i];
	return NULL;
}

static inf_section* add_section(inf_file* f, const char* name)
{
	inf_section* s = find_section(f, name);
	if (s)
		return s;                                   /* sections of the same name are one section */
	if (f->n == f->cap)
	{
		int c = f->cap ? f->cap * 2 : 16;
		void* p = xrealloc(f->sec, c * sizeof(inf_section));
		if (!p)
			return NULL;
		f->sec = (inf_section*) p;
		f->cap = c;
	}
	s = &f->sec[f->n++];
	memset(s, 0, sizeof(*s));
	s->name = xstrdup(name);
	return s;
}

/* one raw field: trimmed, quotes removed ("" inside quotes is a quote) */
static char* clean_field(const char* b, const char* e)
{
	char* r = (char*) xalloc(e - b + 1);
	int o = 0;
	BOOL q = FALSE;
	while (b < e && (*b == ' ' || *b == '\t'))
		b++;
	while (e > b && (e[-1] == ' ' || e[-1] == '\t'))
		e--;
	for ( ; b < e ; b++)
	{
		if (*b == '"')
		{
			if (q && b + 1 < e && b[1] == '"')
			{
				r[o++] = '"';
				b++;
			}
			else
				q = !q;
			continue;
		}
		r[o++] = *b;
	}
	r[o] = 0;
	return r;
}

static void add_line(inf_section* s, char* text)
{
	inf_line* l;
	char *p, *eq = NULL, *start;
	BOOL q = FALSE;
	if (!s)
		return;
	for (p = text ; *p ; p++)
	{
		if (*p == '"')
			q = !q;
		else if (*p == '=' && !q)
		{
			eq = p;
			break;
		}
	}
	if (s->n == s->cap)
	{
		int c = s->cap ? s->cap * 2 : 16;
		void* np = xrealloc(s->lines, c * sizeof(inf_line));
		if (!np)
			return;
		s->lines = (inf_line*) np;
		s->cap = c;
	}
	l = &s->lines[s->n++];
	memset(l, 0, sizeof(*l));
	if (eq)
		l->key = clean_field(text, eq);
	start = eq ? eq + 1 : text;
	q = FALSE;
	for (p = start ; ; p++)
	{
		if (*p == '"')
			q = !q;
		if ((*p == ',' && !q) || !*p)
		{
			char** nf = (char**) xrealloc(l->fields, (l->nfields + 1) * sizeof(char*));
			if (!nf)
				return;
			l->fields = nf;
			l->fields[l->nfields++] = clean_field(start, p);
			if (!*p)
				break;
			start = p + 1;
		}
	}
	/* a line "key =" with nothing after it has one empty field; a line of only spaces has none */
}

/* %name% from [Strings]; %% is a percent sign */
static char* substitute(inf_file* f, const char* s)
{
	inf_section* str = find_section(f, "Strings");
	char out[4096];
	int o = 0;
	while (*s && o < (int) sizeof(out) - 1)
	{
		if (*s == '%')
		{
			const char* e = strchr(s + 1, '%');
			if (e == s + 1)
			{
				out[o++] = '%';
				s += 2;
				continue;
			}
			if (e && str)
			{
				char name[256];
				int i, found = 0;
				lstrcpynA(name, s + 1, min(e - s, (int) sizeof(name)));
				for (i = 0 ; i < str->n ; i++)
					if (str->lines[i].key && !lstrcmpiA(str->lines[i].key, name) && str->lines[i].nfields)
					{
						const char* v = str->lines[i].fields[0];
						while (*v && o < (int) sizeof(out) - 1)
							out[o++] = *v++;
						found = 1;
						break;
					}
				if (found)
				{
					s = e + 1;
					continue;
				}
			}
		}
		out[o++] = *s++;
	}
	out[o] = 0;
	return xstrdup(out);
}

static BOOL parse_inf(inf_file* f, char* text)
{
	inf_section* cur = NULL;
	char* p = text;
	char line[8192];
	int i, j, k;
	while (*p)
	{
		/* one logical line: comments cut, a trailing backslash continues it */
		int o = 0;
		BOOL q = FALSE, more;
		do
		{
			BOOL comment = FALSE;
			more = FALSE;
			while (*p && *p != '\n' && *p != '\r')
			{
				if (*p == '"')
					q = !q;
				if (*p == ';' && !q)
					comment = TRUE;
				if (!comment && o < (int) sizeof(line) - 1)
					line[o++] = *p;
				p++;
			}
			while (o > 0 && (line[o - 1] == ' ' || line[o - 1] == '\t'))
				o--;
			if (o > 0 && line[o - 1] == '\\' && !q)
			{
				/* a continued line joins the next one with no space between (as Windows 98) */
				o--;
				while (o > 0 && (line[o - 1] == ' ' || line[o - 1] == '\t'))
					o--;
				more = TRUE;
			}
			if (*p == '\r')
				p++;
			if (*p == '\n')
				p++;
			if (more)
				while (*p == ' ' || *p == '\t')
					p++;
		}
		while (more && *p);
		line[o] = 0;
		{
			char* t = line;
			while (*t == ' ' || *t == '\t')
				t++;
			if (!*t)
				continue;
			if (*t == '[')
			{
				char* e = strchr(t, ']');
				if (e)
				{
					*e = 0;
					cur = add_section(f, clean_field(t + 1, e));
				}
				continue;
			}
			add_line(cur, t);
		}
	}
	/* substitute strings everywhere but in [Strings] */
	for (i = 0 ; i < f->n ; i++)
	{
		if (!lstrcmpiA(f->sec[i].name, "Strings"))
			continue;
		for (j = 0 ; j < f->sec[i].n ; j++)
		{
			inf_line* l = &f->sec[i].lines[j];
			if (l->key)
			{
				char* n = substitute(f, l->key);
				xfree(l->key);
				l->key = n;
			}
			for (k = 0 ; k < l->nfields ; k++)
			{
				char* n = substitute(f, l->fields[k]);
				xfree(l->fields[k]);
				l->fields[k] = n;
			}
		}
	}
	return TRUE;
}

static void free_inf(inf_file* f)
{
	int i, j, k;
	for (i = 0 ; i < f->n ; i++)
	{
		for (j = 0 ; j < f->sec[i].n ; j++)
		{
			for (k = 0 ; k < f->sec[i].lines[j].nfields ; k++)
				xfree(f->sec[i].lines[j].fields[k]);
			xfree(f->sec[i].lines[j].fields);
			xfree(f->sec[i].lines[j].key);
		}
		xfree(f->sec[i].lines);
		xfree(f->sec[i].name);
	}
	xfree(f->sec);
	f->magic = 0;
	xfree(f);
}

X95 HINF WINAPI x95_SetupOpenInfFileA(PCSTR FileName, PCSTR InfClass, DWORD InfStyle, PUINT ErrorLine)
{
	char path[MAX_PATH];
	HANDLE h;
	DWORD size, got;
	char* text;
	inf_file* f;
	if (ErrorLine)
		*ErrorLine = 0;
	if (!FileName)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return INVALID_HANDLE_VALUE;
	}
	/* a plain name is looked for in the INF folder */
	if (!strchr(FileName, '\\') && !strchr(FileName, ':') && GetFileAttributesA(FileName) == 0xFFFFFFFF)
	{
		GetWindowsDirectoryA(path, MAX_PATH - 16 - lstrlenA(FileName));
		lstrcatA(path, "\\INF\\");
		lstrcatA(path, FileName);
	}
	else
		lstrcpynA(path, FileName, sizeof(path));
	h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
	if (h == INVALID_HANDLE_VALUE)
		return INVALID_HANDLE_VALUE;
	size = GetFileSize(h, NULL);
	text = (char*) xalloc(size + 2);
	f = (inf_file*) xalloc(sizeof(inf_file));
	if (!text || !f || !ReadFile(h, text, size, &got, NULL))
	{
		CloseHandle(h);
		xfree(text);
		xfree(f);
		SetLastError(ERROR_NOT_ENOUGH_MEMORY);
		return INVALID_HANDLE_VALUE;
	}
	CloseHandle(h);
	text[got] = 0;
	f->magic = INF_MAGIC;
	parse_inf(f, text);
	xfree(text);
	if (InfClass && *InfClass)
	{
		/* the file must be of that class ([Version] Class=) */
		inf_section* v = find_section(f, "Version");
		int i;
		BOOL ok = FALSE;
		for (i = 0 ; v && i < v->n ; i++)
			if (v->lines[i].key && !lstrcmpiA(v->lines[i].key, "Class") && v->lines[i].nfields &&
					!lstrcmpiA(v->lines[i].fields[0], InfClass))
				ok = TRUE;
		if (!ok)
		{
			free_inf(f);
			SetLastError(ERROR_CLASS_MISMATCH);
			return INVALID_HANDLE_VALUE;
		}
	}
	return (HINF) f;
}

X95 HINF WINAPI x95_SetupOpenInfFileW(PCWSTR FileName, PCWSTR InfClass, DWORD InfStyle, PUINT ErrorLine)
{
	char *a = w2a(FileName), *c = w2a(InfClass);
	HINF h = x95_SetupOpenInfFileA(a, c, InfStyle, ErrorLine);
	xfree(a);
	xfree(c);
	return h;
}

X95 void WINAPI x95_SetupCloseInfFile(HINF InfHandle)
{
	inf_file* f = to_inf(InfHandle);
	if (f)
		free_inf(f);
}

/* INFCONTEXT: Inf, CurrentInf, Section (index), Line (index) */
static inf_line* ctx_line(PINFCONTEXT c)
{
	inf_file* f = c ? to_inf(c->CurrentInf) : NULL;
	if (!f || (int) c->Section >= f->n || (int) c->Line >= f->sec[c->Section].n)
		return NULL;
	return &f->sec[c->Section].lines[c->Line];
}

static BOOL find_line(inf_file* f, int sec, int from, const char* key, PINFCONTEXT c)
{
	int i;
	if (sec < 0)
	{
		SetLastError(ERROR_LINE_NOT_FOUND);       /* also for a missing section (as Windows 98) */
		return FALSE;
	}
	for (i = from ; i < f->sec[sec].n ; i++)
		if (!key || (f->sec[sec].lines[i].key && !lstrcmpiA(f->sec[sec].lines[i].key, key)))
		{
			c->Inf = c->CurrentInf = (PVOID) f;
			c->Section = sec;
			c->Line = i;
			return TRUE;
		}
	SetLastError(ERROR_LINE_NOT_FOUND);
	return FALSE;
}

static int section_index(inf_file* f, const char* name)
{
	inf_section* s = name ? find_section(f, name) : NULL;
	return s ? (int) (s - f->sec) : -1;
}

X95 BOOL WINAPI x95_SetupFindFirstLineA(HINF InfHandle, PCSTR Section, PCSTR Key, PINFCONTEXT Context)
{
	inf_file* f = to_inf(InfHandle);
	if (!f || !Context)
	{
		SetLastError(ERROR_INVALID_HANDLE);
		return FALSE;
	}
	return find_line(f, section_index(f, Section), 0, Key, Context);
}

X95 BOOL WINAPI x95_SetupFindFirstLineW(HINF InfHandle, PCWSTR Section, PCWSTR Key, PINFCONTEXT Context)
{
	char *s = w2a(Section), *k = w2a(Key);
	BOOL r = x95_SetupFindFirstLineA(InfHandle, s, k, Context);
	xfree(s);
	xfree(k);
	return r;
}

X95 BOOL WINAPI x95_SetupFindNextLine(PINFCONTEXT ContextIn, PINFCONTEXT ContextOut)
{
	inf_file* f = ContextIn ? to_inf(ContextIn->CurrentInf) : NULL;
	INFCONTEXT c;
	if (!f || !ContextOut)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	if (!find_line(f, ContextIn->Section, ContextIn->Line + 1, NULL, &c))
		return FALSE;
	*ContextOut = c;
	return TRUE;
}

X95 BOOL WINAPI x95_SetupFindNextMatchLineA(PINFCONTEXT ContextIn, PCSTR Key, PINFCONTEXT ContextOut)
{
	inf_file* f = ContextIn ? to_inf(ContextIn->CurrentInf) : NULL;
	INFCONTEXT c;
	if (!f || !ContextOut)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	if (!find_line(f, ContextIn->Section, ContextIn->Line + 1, Key && *Key ? Key : NULL, &c))
		return FALSE;
	*ContextOut = c;
	return TRUE;
}

X95 BOOL WINAPI x95_SetupFindNextMatchLineW(PINFCONTEXT ContextIn, PCWSTR Key, PINFCONTEXT ContextOut)
{
	char* k = w2a(Key);
	BOOL r = x95_SetupFindNextMatchLineA(ContextIn, k, ContextOut);
	xfree(k);
	return r;
}

X95 BOOL WINAPI x95_SetupGetLineByIndexA(HINF InfHandle, PCSTR Section, DWORD Index, PINFCONTEXT Context)
{
	inf_file* f = to_inf(InfHandle);
	int s;
	if (!f || !Context)
	{
		SetLastError(ERROR_INVALID_HANDLE);
		return FALSE;
	}
	s = section_index(f, Section);
	if (s < 0)
	{
		SetLastError(ERROR_SECTION_NOT_FOUND);
		return FALSE;
	}
	if ((int) Index >= f->sec[s].n)
	{
		SetLastError(ERROR_LINE_NOT_FOUND);
		return FALSE;
	}
	Context->Inf = Context->CurrentInf = (PVOID) f;
	Context->Section = s;
	Context->Line = Index;
	return TRUE;
}

X95 BOOL WINAPI x95_SetupGetLineByIndexW(HINF InfHandle, PCWSTR Section, DWORD Index, PINFCONTEXT Context)
{
	char* s = w2a(Section);
	BOOL r = x95_SetupGetLineByIndexA(InfHandle, s, Index, Context);
	xfree(s);
	return r;
}

X95 LONG WINAPI x95_SetupGetLineCountA(HINF InfHandle, PCSTR Section)
{
	inf_file* f = to_inf(InfHandle);
	int s;
	if (!f)
	{
		SetLastError(ERROR_INVALID_HANDLE);
		return -1;
	}
	s = section_index(f, Section);
	if (s < 0)
	{
		SetLastError(ERROR_SECTION_NOT_FOUND);
		return -1;
	}
	return f->sec[s].n;
}

X95 LONG WINAPI x95_SetupGetLineCountW(HINF InfHandle, PCWSTR Section)
{
	char* s = w2a(Section);
	LONG r = x95_SetupGetLineCountA(InfHandle, s);
	xfree(s);
	return r;
}

X95 DWORD WINAPI x95_SetupGetFieldCount(PINFCONTEXT Context)
{
	inf_line* l = ctx_line(Context);
	if (!l)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return 0;
	}
	return l->nfields;
}

/* field 0 is the key; a line without a key has none (as Windows 98) */
static const char* field(inf_line* l, DWORD i)
{
	if (!i)
		return l->key;
	return (int) i <= l->nfields ? l->fields[i - 1] : NULL;
}

X95 BOOL WINAPI x95_SetupGetStringFieldA(PINFCONTEXT Context, DWORD FieldIndex, PSTR ReturnBuffer, DWORD ReturnBufferSize, PDWORD RequiredSize)
{
	inf_line* l = ctx_line(Context);
	const char* s = l ? field(l, FieldIndex) : NULL;
	if (!s)
		return FALSE;               /* Windows 98 sets no error code here */
	return out_a(s, ReturnBuffer, ReturnBufferSize, RequiredSize);
}

X95 BOOL WINAPI x95_SetupGetStringFieldW(PINFCONTEXT Context, DWORD FieldIndex, PWSTR ReturnBuffer, DWORD ReturnBufferSize, PDWORD RequiredSize)
{
	inf_line* l = ctx_line(Context);
	const char* s = l ? field(l, FieldIndex) : NULL;
	if (!s)
		return FALSE;
	return out_w(s, ReturnBuffer, ReturnBufferSize, RequiredSize);
}

X95 BOOL WINAPI x95_SetupGetIntField(PINFCONTEXT Context, DWORD FieldIndex, PINT IntegerValue)
{
	inf_line* l = ctx_line(Context);
	const char* s = l ? field(l, FieldIndex) : NULL;
	char* end;
	long v;
	if (!s || !IntegerValue)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	/* decimal, or hex with 0x: "077" is 77 (as Windows 98) */
	{
		const char* t = s;
		int neg = 0;
		if (*t == '-' || *t == '+')
			neg = *t++ == '-';
		if (t[0] == '0' && (t[1] == 'x' || t[1] == 'X'))
			v = (long) strtoul(t + 2, &end, 16);
		else
			v = strtol(t, &end, 10);
		if (end == t + (t[0] == '0' && (t[1] | 0x20) == 'x' ? 2 : 0))
			end = (char*) s;
		if (neg)
			v = -v;
	}
	if (end == s || *end)
	{
		SetLastError(ERROR_INVALID_DATA);
		return FALSE;
	}
	*IntegerValue = (INT) v;
	SetLastError(NO_ERROR);
	return TRUE;
}

static BOOL line_text(PINFCONTEXT c, HINF inf, const char* sec, const char* key, char* out, DWORD size)
{
	INFCONTEXT tmp;
	inf_line* l;
	int i, o = 0;
	if (!c)
	{
		if (!x95_SetupFindFirstLineA(inf, sec, key, &tmp))
			return FALSE;
		c = &tmp;
	}
	if (!(l = ctx_line(c)))
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	out[0] = 0;
	for (i = 0 ; i < l->nfields ; i++)
	{
		int n = lstrlenA(l->fields[i]);
		if (o + n + 2 >= (int) size)
			break;
		if (i)
			out[o++] = ',';
		memcpy(out + o, l->fields[i], n + 1);
		o += n;
	}
	return TRUE;
}

X95 BOOL WINAPI x95_SetupGetLineTextA(PINFCONTEXT Context, HINF InfHandle, PCSTR Section, PCSTR Key, PSTR ReturnBuffer,
		DWORD ReturnBufferSize, PDWORD RequiredSize)
{
	char t[4096];
	if (!line_text(Context, InfHandle, Section, Key, t, sizeof(t)))
		return FALSE;
	return out_a(t, ReturnBuffer, ReturnBufferSize, RequiredSize);
}

X95 BOOL WINAPI x95_SetupGetLineTextW(PINFCONTEXT Context, HINF InfHandle, PCWSTR Section, PCWSTR Key, PWSTR ReturnBuffer,
		DWORD ReturnBufferSize, PDWORD RequiredSize)
{
	char t[4096], *s = w2a(Section), *k = w2a(Key);
	BOOL r = line_text(Context, InfHandle, s, k, t, sizeof(t));
	xfree(s);
	xfree(k);
	return r ? out_w(t, ReturnBuffer, ReturnBufferSize, RequiredSize) : FALSE;
}

X95 BOOL WINAPI x95_SetupGetMultiSzFieldA(PINFCONTEXT Context, DWORD FieldIndex, PSTR ReturnBuffer, DWORD ReturnBufferSize, LPDWORD RequiredSize)
{
	inf_line* l = ctx_line(Context);
	DWORD n = 1, i;
	if (!l || !FieldIndex)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	for (i = FieldIndex ; (int) i <= l->nfields ; i++)
		n += lstrlenA(l->fields[i - 1]) + 1;
	if (RequiredSize)
		*RequiredSize = n;
	if (!ReturnBuffer || ReturnBufferSize < n)
	{
		SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return FALSE;
	}
	n = 0;
	for (i = FieldIndex ; (int) i <= l->nfields ; i++)
	{
		lstrcpyA(ReturnBuffer + n, l->fields[i - 1]);
		n += lstrlenA(l->fields[i - 1]) + 1;
	}
	ReturnBuffer[n] = 0;
	SetLastError(NO_ERROR);
	return TRUE;
}

X95 BOOL WINAPI x95_SetupGetBinaryField(PINFCONTEXT Context, DWORD FieldIndex, PBYTE ReturnBuffer, DWORD ReturnBufferSize, LPDWORD RequiredSize)
{
	inf_line* l = ctx_line(Context);
	DWORD n, i;
	if (!l || !FieldIndex)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	n = (int) FieldIndex <= l->nfields ? l->nfields - FieldIndex + 1 : 0;
	if (RequiredSize)
		*RequiredSize = n;
	if (!ReturnBuffer || ReturnBufferSize < n)
	{
		SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return FALSE;
	}
	for (i = 0 ; i < n ; i++)
	{
		char* end;
		unsigned long v = strtoul(l->fields[FieldIndex - 1 + i], &end, 16);
		if (*end || v > 255)
		{
			SetLastError(ERROR_INVALID_DATA);
			return FALSE;
		}
		ReturnBuffer[i] = (BYTE) v;
	}
	SetLastError(NO_ERROR);
	return TRUE;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r)
{
	if (reason == DLL_PROCESS_ATTACH)
		DisableThreadLibraryCalls(h);
	return TRUE;
}
