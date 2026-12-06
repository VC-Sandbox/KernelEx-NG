/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  CFGMGR32.DLL for Windows 95 (Windows 98 SE has it; Windows 95 does not). Windows 95's Configuration Manager
 *  publishes its live device tree under HKEY_DYN_DATA\Config Manager\Enum: one key per devnode, named by its
 *  handle in hex, with HardWareKey (the device instance ID), Status, Problem, Allocation and the Child, Sibling
 *  and Parent devnodes (measured; Windows 98 has the same keys). The reading functions are built on that and on
 *  the device keys under HKLM\Enum; a DEVINST is the devnode handle, as on 98. Functions that change devices
 *  (enable, disable, re-enumerate, resources) are left to the generated stubs (CR_CALL_NOT_IMPLEMENTED).
 */
#include "../aux95.h"
#include <cfgmgr32.h>
#include <string.h>
#include <stdio.h>

#define DYN_ENUM "Config Manager\\Enum"

static HKEY open_node(DEVINST dn)
{
	char path[64];
	HKEY k;
	if (!dn)
		return NULL;
	sprintf(path, DYN_ENUM "\\%08lX", (unsigned long) dn);
	return RegOpenKeyExA(HKEY_DYN_DATA, path, 0, KEY_READ, &k) == ERROR_SUCCESS ? k : NULL;
}

static BOOL node_dword(DEVINST dn, const char* value, DWORD* out)
{
	HKEY k = open_node(dn);
	DWORD sz = sizeof(*out);
	BOOL r;
	if (!k)
		return FALSE;
	*out = 0;
	r = RegQueryValueExA(k, value, NULL, NULL, (BYTE*) out, &sz) == ERROR_SUCCESS;
	RegCloseKey(k);
	return r;
}

/* the device instance ID: HardWareKey, upper case as Windows 98 gives it */
static BOOL node_id(DEVINST dn, char* id, DWORD size)
{
	HKEY k = open_node(dn);
	DWORD sz = size;
	BOOL r;
	if (!k)
		return FALSE;
	r = RegQueryValueExA(k, "HardWareKey", NULL, NULL, (BYTE*) id, &sz) == ERROR_SUCCESS;
	RegCloseKey(k);
	if (r)
		CharUpperA(id);
	return r;
}

static DEVINST root_node(void)
{
	HKEY e;
	char name[32];
	DWORD i;
	DEVINST r = 0;
	if (RegOpenKeyExA(HKEY_DYN_DATA, DYN_ENUM, 0, KEY_READ, &e))
		return 0;
	for (i = 0 ; !r && RegEnumKeyA(e, i, name, sizeof(name)) == ERROR_SUCCESS ; i++)
	{
		DEVINST dn = (DEVINST) strtoul(name, NULL, 16);
		DWORD parent = 1;
		if (node_dword(dn, "Parent", &parent) && !parent)
			r = dn;
	}
	RegCloseKey(e);
	return r;
}

static int wtoa(LPCWSTR w, char* a, int size)
{
	if (!w)
	{
		a[0] = 0;
		return 0;
	}
	return WideCharToMultiByte(CP_ACP, 0, w, -1, a, size, NULL, NULL);
}

/******************************** locating and walking ********************************/

X95 CONFIGRET WINAPI x95_CM_Locate_DevNodeA(PDEVINST pdnDevInst, DEVINSTID_A pDeviceID, ULONG ulFlags)
{
	HKEY e;
	char name[32], id[MAX_DEVICE_ID_LEN];
	DWORD i;
	if (!pdnDevInst)
		return CR_INVALID_POINTER;
	*pdnDevInst = 0;
	if (!pDeviceID || !*pDeviceID)
	{
		*pdnDevInst = root_node();
		return *pdnDevInst ? CR_SUCCESS : CR_NO_SUCH_DEVNODE;
	}
	if (RegOpenKeyExA(HKEY_DYN_DATA, DYN_ENUM, 0, KEY_READ, &e))
		return CR_REGISTRY_ERROR;
	for (i = 0 ; RegEnumKeyA(e, i, name, sizeof(name)) == ERROR_SUCCESS ; i++)
	{
		DEVINST dn = (DEVINST) strtoul(name, NULL, 16);
		if (node_id(dn, id, sizeof(id)) && !lstrcmpiA(id, pDeviceID))
		{
			*pdnDevInst = dn;
			break;
		}
	}
	RegCloseKey(e);
	return *pdnDevInst ? CR_SUCCESS : CR_NO_SUCH_DEVNODE;
}

X95 CONFIGRET WINAPI x95_CM_Locate_DevNodeW(PDEVINST pdnDevInst, DEVINSTID_W pDeviceID, ULONG ulFlags)
{
	char a[MAX_DEVICE_ID_LEN];
	wtoa(pDeviceID, a, sizeof(a));
	return x95_CM_Locate_DevNodeA(pdnDevInst, a, ulFlags);
}

X95 CONFIGRET WINAPI x95_CM_Locate_DevNode_ExA(PDEVINST p, DEVINSTID_A id, ULONG f, HMACHINE m) { return x95_CM_Locate_DevNodeA(p, id, f); }
X95 CONFIGRET WINAPI x95_CM_Locate_DevNode_ExW(PDEVINST p, DEVINSTID_W id, ULONG f, HMACHINE m) { return x95_CM_Locate_DevNodeW(p, id, f); }

static CONFIGRET relative(PDEVINST pdn, DEVINST dn, const char* which)
{
	DWORD v = 0;
	if (!pdn)
		return CR_INVALID_POINTER;
	*pdn = 0;
	if (!node_dword(dn, which, &v))
		return CR_INVALID_DEVNODE;
	if (!v)
		return CR_NO_SUCH_DEVNODE;
	*pdn = v;
	return CR_SUCCESS;
}

X95 CONFIGRET WINAPI x95_CM_Get_Child(PDEVINST pdn, DEVINST dn, ULONG f) { return relative(pdn, dn, "Child"); }
X95 CONFIGRET WINAPI x95_CM_Get_Sibling(PDEVINST pdn, DEVINST dn, ULONG f) { return relative(pdn, dn, "Sibling"); }
X95 CONFIGRET WINAPI x95_CM_Get_Parent(PDEVINST pdn, DEVINST dn, ULONG f) { return relative(pdn, dn, "Parent"); }
X95 CONFIGRET WINAPI x95_CM_Get_Child_Ex(PDEVINST pdn, DEVINST dn, ULONG f, HMACHINE m) { return relative(pdn, dn, "Child"); }
X95 CONFIGRET WINAPI x95_CM_Get_Sibling_Ex(PDEVINST pdn, DEVINST dn, ULONG f, HMACHINE m) { return relative(pdn, dn, "Sibling"); }
X95 CONFIGRET WINAPI x95_CM_Get_Parent_Ex(PDEVINST pdn, DEVINST dn, ULONG f, HMACHINE m) { return relative(pdn, dn, "Parent"); }

X95 CONFIGRET WINAPI x95_CM_Get_Depth(PULONG pulDepth, DEVINST dn, ULONG f)
{
	DWORD p;
	ULONG d = 0;
	if (!pulDepth)
		return CR_INVALID_POINTER;
	if (!node_dword(dn, "Parent", &p))
		return CR_INVALID_DEVNODE;
	while (p && d < 64)
	{
		d++;
		if (!node_dword(p, "Parent", &p))
			break;
	}
	*pulDepth = d;
	return CR_SUCCESS;
}

X95 CONFIGRET WINAPI x95_CM_Get_Depth_Ex(PULONG pulDepth, DEVINST dn, ULONG f, HMACHINE m) { return x95_CM_Get_Depth(pulDepth, dn, f); }

/******************************** IDs and status ********************************/

X95 CONFIGRET WINAPI x95_CM_Get_Device_ID_Size(PULONG pulLen, DEVINST dn, ULONG f)
{
	char id[MAX_DEVICE_ID_LEN];
	if (!pulLen)
		return CR_INVALID_POINTER;
	if (!node_id(dn, id, sizeof(id)))
		return CR_INVALID_DEVNODE;
	*pulLen = lstrlenA(id);
	return CR_SUCCESS;
}

X95 CONFIGRET WINAPI x95_CM_Get_Device_ID_Size_Ex(PULONG pulLen, DEVINST dn, ULONG f, HMACHINE m) { return x95_CM_Get_Device_ID_Size(pulLen, dn, f); }

X95 CONFIGRET WINAPI x95_CM_Get_Device_IDA(DEVINST dn, PCHAR Buffer, ULONG BufferLen, ULONG f)
{
	char id[MAX_DEVICE_ID_LEN];
	ULONG n;
	if (!Buffer)
		return CR_INVALID_POINTER;
	if (!node_id(dn, id, sizeof(id)))
		return CR_INVALID_DEVNODE;
	n = lstrlenA(id);
	lstrcpynA(Buffer, id, BufferLen);
	return n < BufferLen ? CR_SUCCESS : CR_BUFFER_SMALL;
}

X95 CONFIGRET WINAPI x95_CM_Get_Device_IDW(DEVINST dn, PWCHAR Buffer, ULONG BufferLen, ULONG f)
{
	char id[MAX_DEVICE_ID_LEN];
	ULONG n;
	if (!Buffer)
		return CR_INVALID_POINTER;
	if (!node_id(dn, id, sizeof(id)))
		return CR_INVALID_DEVNODE;
	n = lstrlenA(id);
	if (BufferLen)
		MultiByteToWideChar(CP_ACP, 0, id, -1, Buffer, BufferLen);
	if (n >= BufferLen && BufferLen)
		Buffer[BufferLen - 1] = 0;
	return n < BufferLen ? CR_SUCCESS : CR_BUFFER_SMALL;
}

X95 CONFIGRET WINAPI x95_CM_Get_Device_ID_ExA(DEVINST dn, PCHAR b, ULONG l, ULONG f, HMACHINE m) { return x95_CM_Get_Device_IDA(dn, b, l, f); }
X95 CONFIGRET WINAPI x95_CM_Get_Device_ID_ExW(DEVINST dn, PWCHAR b, ULONG l, ULONG f, HMACHINE m) { return x95_CM_Get_Device_IDW(dn, b, l, f); }

X95 CONFIGRET WINAPI x95_CM_Get_DevNode_Status(PULONG pulStatus, PULONG pulProblemNumber, DEVINST dn, ULONG f)
{
	DWORD s, p = 0;
	if (!pulStatus || !pulProblemNumber)
		return CR_INVALID_POINTER;
	if (!node_dword(dn, "Status", &s))
		return CR_INVALID_DEVNODE;
	node_dword(dn, "Problem", &p);
	*pulStatus = s;
	*pulProblemNumber = p;
	return CR_SUCCESS;
}

X95 CONFIGRET WINAPI x95_CM_Get_DevNode_Status_Ex(PULONG s, PULONG p, DEVINST dn, ULONG f, HMACHINE m) { return x95_CM_Get_DevNode_Status(s, p, dn, f); }

/* 0 when the device ID belongs to the enumerator (the part before the first backslash), like "ROOT" */
static int k95_prefix(const char* id, const char* filter)
{
	int n = lstrlenA(filter);
	char head[MAX_DEVICE_ID_LEN];
	lstrcpynA(head, id, n + 1);
	if (lstrcmpiA(head, filter))
		return 1;
	return (id[n] == '\\' || !id[n]) ? 0 : 1;
}

/* every device ID as a multi-string: walking the tree from the root, depth first */
static ULONG id_list(char* out, ULONG size, const char* filter)
{
	DEVINST stack[256];
	int top = 0;
	ULONG n = 0;
	DEVINST dn = root_node();
	while (dn)
	{
		char id[MAX_DEVICE_ID_LEN];
		DWORD child = 0, sib = 0;
		if (node_id(dn, id, sizeof(id)) && (!filter || !*filter || !k95_prefix(id, filter)))
		{
			ULONG l = lstrlenA(id) + 1;
			if (out && n + l < size)
				memcpy(out + n, id, l);
			n += l;
		}
		node_dword(dn, "Child", &child);
		node_dword(dn, "Sibling", &sib);
		if (child)
		{
			if (sib && top < 256)
				stack[top++] = sib;
			dn = child;
		}
		else if (sib)
			dn = sib;
		else
			dn = top ? stack[--top] : 0;
	}
	if (out && n < size)
		out[n] = 0;
	return n + 1;
}

X95 CONFIGRET WINAPI x95_CM_Get_Device_ID_List_SizeA(PULONG pulLen, PCSTR pszFilter, ULONG f)
{
	if (!pulLen)
		return CR_INVALID_POINTER;
	*pulLen = id_list(NULL, 0, (f & CM_GETIDLIST_FILTER_ENUMERATOR) ? pszFilter : NULL);
	return CR_SUCCESS;
}

X95 CONFIGRET WINAPI x95_CM_Get_Device_ID_ListA(PCSTR pszFilter, PCHAR Buffer, ULONG BufferLen, ULONG f)
{
	ULONG need;
	if (!Buffer)
		return CR_INVALID_POINTER;
	need = id_list(Buffer, BufferLen, (f & CM_GETIDLIST_FILTER_ENUMERATOR) ? pszFilter : NULL);
	return need <= BufferLen ? CR_SUCCESS : CR_BUFFER_SMALL;
}

X95 CONFIGRET WINAPI x95_CM_Get_Device_ID_List_SizeW(PULONG pulLen, PCWSTR pszFilter, ULONG f)
{
	char a[MAX_DEVICE_ID_LEN];
	wtoa(pszFilter, a, sizeof(a));
	return x95_CM_Get_Device_ID_List_SizeA(pulLen, a, f);
}

X95 CONFIGRET WINAPI x95_CM_Get_Device_ID_ListW(PCWSTR pszFilter, PWCHAR Buffer, ULONG BufferLen, ULONG f)
{
	char fa[MAX_DEVICE_ID_LEN];
	char* a;
	ULONG need;
	CONFIGRET r;
	if (!Buffer)
		return CR_INVALID_POINTER;
	wtoa(pszFilter, fa, sizeof(fa));
	need = id_list(NULL, 0, (f & CM_GETIDLIST_FILTER_ENUMERATOR) ? fa : NULL);
	if (need > BufferLen)
		return CR_BUFFER_SMALL;
	a = (char*) HeapAlloc(GetProcessHeap(), 0, need + 1);
	if (!a)
		return CR_OUT_OF_MEMORY;
	id_list(a, need + 1, (f & CM_GETIDLIST_FILTER_ENUMERATOR) ? fa : NULL);
	r = MultiByteToWideChar(CP_ACP, 0, a, need, Buffer, BufferLen) ? CR_SUCCESS : CR_BUFFER_SMALL;
	HeapFree(GetProcessHeap(), 0, a);
	return r;
}

/******************************** properties ********************************/

/* CM_DRP_* -> the value names of a device key under HKLM\Enum (Windows 9x) */
static const char* drp_value(ULONG p)
{
	switch (p)
	{
	case CM_DRP_DEVICEDESC: return "DeviceDesc";
	case CM_DRP_HARDWAREID: return "HardwareID";
	case CM_DRP_COMPATIBLEIDS: return "CompatibleIDs";
	case CM_DRP_SERVICE: return "Service";
	case CM_DRP_CLASS: return "Class";
	case CM_DRP_CLASSGUID: return "ClassGUID";
	case CM_DRP_DRIVER: return "Driver";
	case CM_DRP_CONFIGFLAGS: return "ConfigFlags";
	case CM_DRP_MFG: return "Mfg";
	case CM_DRP_FRIENDLYNAME: return "FriendlyName";
	case CM_DRP_LOCATION_INFORMATION: return "LocationInformation";
	case CM_DRP_UPPERFILTERS: return "UpperFilters";
	case CM_DRP_LOWERFILTERS: return "LowerFilters";
	}
	return NULL;
}

static HKEY open_enum_key(DEVINST dn, REGSAM sam)
{
	char id[MAX_DEVICE_ID_LEN], path[MAX_DEVICE_ID_LEN + 8];
	HKEY k;
	if (!node_id(dn, id, sizeof(id)))
		return NULL;
	sprintf(path, "Enum\\%s", id);
	return RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0, sam, &k) == ERROR_SUCCESS ? k : NULL;
}

X95 CONFIGRET WINAPI x95_CM_Get_DevNode_Registry_PropertyA(DEVINST dn, ULONG ulProperty, PULONG pulRegDataType,
		PVOID Buffer, PULONG pulLength, ULONG f)
{
	const char* v = drp_value(ulProperty);
	BYTE data[2048];
	DWORD sz = sizeof(data) - 2, type;
	HKEY k;
	if (!pulLength)
		return CR_INVALID_POINTER;
	if (!v)
		return CR_INVALID_PROPERTY;
	if (!(k = open_enum_key(dn, KEY_READ)))
		return CR_INVALID_DEVNODE;
	if (RegQueryValueExA(k, v, NULL, &type, data, &sz) != ERROR_SUCCESS)
	{
		RegCloseKey(k);
		if (pulRegDataType)
			*pulRegDataType = 0;
		return CR_NO_SUCH_VALUE;             /* the length is left as it was (as Windows 98) */
	}
	RegCloseKey(k);
	if (ulProperty == CM_DRP_HARDWAREID || ulProperty == CM_DRP_COMPATIBLEIDS)
	{
		/* Windows 9x keeps the ID lists comma-separated: a multi-string for the caller */
		DWORD i;
		if (type == REG_SZ)
		{
			for (i = 0 ; i < sz && data[i] ; i++)
				if (data[i] == ',')
					data[i] = 0;
			if (sz && data[sz - 1])
				data[sz++] = 0;
			data[sz++] = 0;
			type = REG_MULTI_SZ;
		}
	}
	if (pulRegDataType)
		*pulRegDataType = type;
	if (!Buffer || *pulLength < sz)
	{
		*pulLength = sz;
		return CR_BUFFER_SMALL;
	}
	memcpy(Buffer, data, sz);
	*pulLength = sz;
	return CR_SUCCESS;
}

X95 CONFIGRET WINAPI x95_CM_Get_DevNode_Registry_PropertyW(DEVINST dn, ULONG ulProperty, PULONG pulRegDataType,
		PVOID Buffer, PULONG pulLength, ULONG f)
{
	BYTE a[2048];
	ULONG al = sizeof(a), type = 0, need;
	CONFIGRET r;
	if (!pulLength)
		return CR_INVALID_POINTER;
	r = x95_CM_Get_DevNode_Registry_PropertyA(dn, ulProperty, &type, a, &al, f);
	if (r != CR_SUCCESS)
	{
		if (pulRegDataType)
			*pulRegDataType = 0;
		return r;
	}
	if (pulRegDataType)
		*pulRegDataType = type;
	if (type == REG_SZ || type == REG_MULTI_SZ || type == REG_EXPAND_SZ)
		need = MultiByteToWideChar(CP_ACP, 0, (char*) a, al, NULL, 0) * sizeof(WCHAR);
	else
		need = al;
	if (!Buffer || *pulLength < need)
	{
		*pulLength = need;
		return CR_BUFFER_SMALL;
	}
	if (type == REG_SZ || type == REG_MULTI_SZ || type == REG_EXPAND_SZ)
		MultiByteToWideChar(CP_ACP, 0, (char*) a, al, (LPWSTR) Buffer, need / sizeof(WCHAR));
	else
		memcpy(Buffer, a, al);
	*pulLength = need;
	return CR_SUCCESS;
}

X95 CONFIGRET WINAPI x95_CM_Get_DevNode_Registry_Property_ExA(DEVINST dn, ULONG p, PULONG t, PVOID b, PULONG l, ULONG f, HMACHINE m)
{
	return x95_CM_Get_DevNode_Registry_PropertyA(dn, p, t, b, l, f);
}

X95 CONFIGRET WINAPI x95_CM_Get_DevNode_Registry_Property_ExW(DEVINST dn, ULONG p, PULONG t, PVOID b, PULONG l, ULONG f, HMACHINE m)
{
	return x95_CM_Get_DevNode_Registry_PropertyW(dn, p, t, b, l, f);
}

/* the device's hardware key (HKLM\Enum\<id>) or software key (HKLM\System\CurrentControlSet\Services\Class\<Driver>) */
X95 CONFIGRET WINAPI x95_CM_Open_DevNode_Key(DEVINST dn, REGSAM samDesired, ULONG ulHardwareProfile, REGDISPOSITION Disposition,
		PHKEY phkDevice, ULONG f)
{
	HKEY k;
	if (!phkDevice)
		return CR_INVALID_POINTER;
	*phkDevice = NULL;
	if (!(k = open_enum_key(dn, (f & CM_REGISTRY_SOFTWARE) ? KEY_READ : samDesired)))
		return CR_INVALID_DEVNODE;
	if (f & CM_REGISTRY_SOFTWARE)
	{
		char drv[MAX_PATH], path[MAX_PATH + 48];
		DWORD sz = sizeof(drv);
		LONG e = RegQueryValueExA(k, "Driver", NULL, NULL, (BYTE*) drv, &sz);
		RegCloseKey(k);
		if (e)
			return CR_NO_SUCH_REGISTRY_KEY;
		sprintf(path, "System\\CurrentControlSet\\Services\\Class\\%s", drv);
		if (Disposition == RegDisposition_OpenAlways)
			e = RegCreateKeyExA(HKEY_LOCAL_MACHINE, path, 0, NULL, 0, samDesired, NULL, &k, NULL);
		else
			e = RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0, samDesired, &k);
		if (e)
			return CR_NO_SUCH_REGISTRY_KEY;
	}
	*phkDevice = k;
	return CR_SUCCESS;
}

/******************************** misc ********************************/

X95 WORD WINAPI x95_CM_Get_Version(void)
{
	return 0x0400;
}

X95 CONFIGRET WINAPI x95_CM_Connect_MachineA(PCSTR UNCServerName, PHMACHINE phMachine)
{
	if (!phMachine)
		return CR_INVALID_POINTER;
	*phMachine = NULL;
	return (UNCServerName && *UNCServerName) ? CR_REMOTE_COMM_FAILURE : CR_SUCCESS;   /* local only */
}

X95 CONFIGRET WINAPI x95_CM_Connect_MachineW(PCWSTR UNCServerName, PHMACHINE phMachine)
{
	if (!phMachine)
		return CR_INVALID_POINTER;
	*phMachine = NULL;
	return (UNCServerName && *UNCServerName) ? CR_REMOTE_COMM_FAILURE : CR_SUCCESS;
}

X95 CONFIGRET WINAPI x95_CM_Disconnect_Machine(HMACHINE hMachine)
{
	return CR_SUCCESS;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r)
{
	if (reason == DLL_PROCESS_ATTACH)
		DisableThreadLibraryCalls(h);
	return TRUE;
}
