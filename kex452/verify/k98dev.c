/*
 *  k98dev - CFGMGR32 and SETUPAPI test (GPL v2): the device tree (CM_*), device information sets (SetupDi*) and
 *  INF parsing (SetupOpenInfFile & co. on an INF the test writes). Windows 98 SE's own DLLs, or on Windows 95
 *  KernelEx's aux95 ones. The INF part must give the same lines on both; devices differ with the hardware.
 *  Output k98dev.log in the current directory. Build (no SSE, Windows 4.0):
 *    i686-w64-mingw32-gcc -O1 -march=i586 -mno-sse -Wl,--subsystem,console:4.0 -o k98dev.exe k98dev.c
 *      -lcfgmgr32 -lsetupapi -ladvapi32 -lkernel32   (cfgmgr32 first: mingw's libsetupapi also has CM_*)
 */
#include <windows.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <stdio.h>
#include <string.h>

static FILE* g;
#define P(...) do { fprintf(g, __VA_ARGS__); fprintf(g, "\n"); fflush(g); } while (0)

static const char inf_text[] =
	"; a test INF\r\n"
	"[Version]\r\n"
	"Signature=\"$CHICAGO$\"\r\n"
	"Class=TestClass ; comment after\r\n"
	"\r\n"
	"[Main]\r\n"
	"Key1 = value1, value2 ,  value3\r\n"
	"Key2=\"quoted, with comma\",\"say \"\"hi\"\"\"\r\n"
	"KeyNum = 0x1F, -12, 077, abc\r\n"
	"NoKeyLine, second, third\r\n"
	"Key3 = %Str1%, %STR2%, %%literal%%, %Missing%\r\n"
	"Key4 = long, line \\\r\n"
	"   continued, here\r\n"
	"Empty =\r\n"
	"Key1 = again\r\n"
	"Bin = 0a, ff, 7\r\n"
	"  ; only a comment\r\n"
	"\"Quoted Key\" = q\r\n"
	"[Main]\r\n"
	"Merged = yes\r\n"
	"[Strings]\r\n"
	"Str1 = \"First String\"\r\n"
	"str2 = second\r\n";

static void dump_line(INFCONTEXT* c)
{
	char s[512];
	DWORD n = GetLastError(), req = 0, k;
	DWORD cnt = SetupGetFieldCount(c);
	char line[2048] = "";
	for (k = 0 ; k <= cnt ; k++)
	{
		BOOL r = SetupGetStringFieldA(c, k, s, sizeof(s), &req);
		sprintf(line + strlen(line), " [%lu:%s%s]", k, r ? s : "FAIL", r ? "" : "");
	}
	SetupGetLineTextA(c, NULL, NULL, NULL, s, sizeof(s), &req);
	P("  fields %lu:%s | text \"%s\" (%lu)", cnt, line, s, req);
	(void) n;
}

static void t_inf(void)
{
	char path[MAX_PATH], s[256];
	HANDLE f;
	DWORD w, req;
	HINF inf;
	INFCONTEXT c, c2;
	INT iv;
	BYTE bin[16];
	UINT err = 0;
	BOOL r;
	int i;

	P("[INF]");
	GetTempPathA(sizeof(path), path);
	lstrcatA(path, "K98DEV.INF");
	f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
	WriteFile(f, inf_text, sizeof(inf_text) - 1, &w, NULL);
	CloseHandle(f);
	inf = SetupOpenInfFileA(path, NULL, INF_STYLE_WIN4, &err);
	P("SetupOpenInfFileA = %s err %lu line %u", inf != INVALID_HANDLE_VALUE ? "ok" : "FAIL", inf != INVALID_HANDLE_VALUE ? 0 : GetLastError(), err);
	if (inf == INVALID_HANDLE_VALUE)
		return;
	P("SetupOpenInfFileA(class OtherClass) = %s", SetupOpenInfFileA(path, "OtherClass", INF_STYLE_WIN4, &err) != INVALID_HANDLE_VALUE ? "ok" : "refused");
	P("line counts: Main %ld Version %ld Strings %ld Nope %ld", SetupGetLineCountA(inf, "Main"), SetupGetLineCountA(inf, "version"),
			SetupGetLineCountA(inf, "Strings"), SetupGetLineCountA(inf, "Nope"));
	for (i = 0 ; i < 20 ; i++)
	{
		if (!SetupGetLineByIndexA(inf, "Main", i, &c))
		{
			P("line %d: end, err %lu", i, GetLastError());
			break;
		}
		P("line %d:", i);
		dump_line(&c);
	}
	r = SetupFindFirstLineA(inf, "Main", "key1", &c);
	P("SetupFindFirstLineA(Main, key1) = %d line %lu", r, r ? c.Line : 0);
	r = r && SetupFindNextMatchLineA(&c, "Key1", &c2);
	P("SetupFindNextMatchLineA(Key1) = %d line %lu", r, r ? c2.Line : 0);
	r = SetupFindFirstLineA(inf, "Main", "Nokey", &c);
	P("SetupFindFirstLineA(Main, Nokey) = %d err %lu", r, r ? 0 : GetLastError());
	r = SetupFindFirstLineA(inf, "Nope", NULL, &c);
	P("SetupFindFirstLineA(Nope) = %d err %lu", r, r ? 0 : GetLastError());
	if (SetupFindFirstLineA(inf, "Main", "KeyNum", &c))
		for (i = 1 ; i <= 4 ; i++)
		{
			iv = 12345;
			r = SetupGetIntField(&c, i, &iv);
			P("SetupGetIntField(KeyNum, %d) = %d %d err %lu", i, r, iv, r ? 0 : GetLastError());
		}
	if (SetupFindFirstLineA(inf, "Main", "Key1", &c))
	{
		char ms[256];
		r = SetupGetMultiSzFieldA(&c, 2, ms, sizeof(ms), &req);
		P("SetupGetMultiSzFieldA(Key1, 2) = %d size %lu \"%s\" \"%s\"", r, req, ms, ms + strlen(ms) + 1);
		r = SetupGetStringFieldA(&c, 9, s, sizeof(s), &req);
		P("SetupGetStringFieldA(Key1, 9) = %d err %lu", r, r ? 0 : GetLastError());
		r = SetupGetStringFieldA(&c, 1, s, 3, &req);
		P("SetupGetStringFieldA(Key1, 1, small) = %d err %lu need %lu", r, r ? 0 : GetLastError(), req);
	}
	if (SetupFindFirstLineA(inf, "Main", "Bin", &c))
	{
		r = SetupGetBinaryField(&c, 1, bin, sizeof(bin), &req);
		P("SetupGetBinaryField(Bin) = %d size %lu %02x %02x %02x", r, req, bin[0], bin[1], bin[2]);
	}
	r = SetupGetLineTextA(NULL, inf, "Main", "Key3", s, sizeof(s), &req);
	P("SetupGetLineTextA(Main, Key3) = %d \"%s\"", r, s);
	SetupCloseInfFile(inf);
	DeleteFileA(path);
}

static void t_cm(void)
{
	DEVINST root, dn, child;
	char id[MAX_DEVICE_ID_LEN], buf[1024];
	ULONG st, pr, len, type, n = 0, depth;
	CONFIGRET r;

	P("[CFGMGR32]");
	r = CM_Locate_DevNodeA(&root, NULL, 0);
	CM_Get_Device_IDA(root, id, sizeof(id), 0);
	P("CM_Locate_DevNodeA(root) = %lx \"%s\"", r, id);
	r = CM_Get_Child(&child, root, 0);
	P("CM_Get_Child(root) = %lx", r);
	for (dn = child ; r == CR_SUCCESS && n < 200 ; n++)
	{
		DEVINST next;
		if (CM_Get_Sibling(&next, dn, 0) != CR_SUCCESS)
		{
			n++;
			break;
		}
		dn = next;
	}
	P("children of the root: %lu", n);
	if (CM_Get_Child(&child, root, 0) == CR_SUCCESS)
	{
		DEVINST parent = 0;
		CM_Get_Device_IDA(child, id, sizeof(id), 0);
		CM_Get_DevNode_Status(&st, &pr, child, 0);
		CM_Get_Parent(&parent, child, 0);
		CM_Get_Depth(&depth, child, 0);
		P("first child \"%s\" status has DN_STARTED %d problem %lu parent is root %d depth %lu", id, (st & DN_STARTED) != 0, pr,
				parent == root, depth);
		r = CM_Locate_DevNodeA(&dn, id, 0);
		P("CM_Locate_DevNodeA(that id) = %lx same %d", r, dn == child);
		len = sizeof(buf);
		r = CM_Get_DevNode_Registry_PropertyA(child, CM_DRP_DEVICEDESC, &type, buf, &len, 0);
		P("DEVICEDESC = %lx type %lu len>0 %d", r, type, len > 0);
		len = sizeof(buf);
		r = CM_Get_DevNode_Registry_PropertyA(child, CM_DRP_HARDWAREID, &type, buf, &len, 0);
		P("HARDWAREID = %lx type %lu", r, type);
		len = 0;
		r = CM_Get_DevNode_Registry_PropertyA(child, CM_DRP_DEVICEDESC, &type, NULL, &len, 0);
		P("DEVICEDESC size query = %lx len>0 %d", r, len > 0);
		len = sizeof(buf);
		r = CM_Get_DevNode_Registry_PropertyA(child, CM_DRP_FRIENDLYNAME + 40, &type, buf, &len, 0);
		P("bad property = %lx", r);
	}
	r = CM_Locate_DevNodeA(&dn, "NO\\SUCH\\DEVICE", 0);
	P("CM_Locate_DevNodeA(missing) = %lx", r);
	r = CM_Get_Device_ID_List_SizeA(&len, NULL, 0);
	P("CM_Get_Device_ID_List_SizeA = %lx size>100 %d", r, len > 100);
	P("CM_Get_Version = %x", CM_Get_Version());
}

static void t_setupdi(void)
{
	HDEVINFO s;
	SP_DEVINFO_DATA d;
	DWORD i, n = 0, req, type;
	char id[MAX_DEVICE_ID_LEN], buf[512], name[64];
	GUID gl[64];
	static const GUID system_class = { 0x4d36e97d, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
	BOOL r;

	P("[SETUPAPI devices]");
	s = SetupDiGetClassDevsA(NULL, NULL, NULL, DIGCF_ALLCLASSES | DIGCF_PRESENT);
	P("SetupDiGetClassDevsA(all, present) = %s", s != INVALID_HANDLE_VALUE ? "ok" : "FAIL");
	if (s != INVALID_HANDLE_VALUE)
	{
		d.cbSize = sizeof(d);
		for (i = 0 ; SetupDiEnumDeviceInfo(s, i, &d) ; i++)
		{
			if (i < 3)
			{
				SetupDiGetDeviceInstanceIdA(s, &d, id, sizeof(id), &req);
				r = SetupDiGetDeviceRegistryPropertyA(s, &d, SPDRP_CLASS, &type, (BYTE*) buf, sizeof(buf), &req);
				P("  \"%s\" class %s", id, r ? buf : "-");
			}
			n++;
		}
		P("devices %lu (>5 %d), end err %lu", n, n > 5, GetLastError());
		SetupDiDestroyDeviceInfoList(s);
	}
	s = SetupDiGetClassDevsA(&system_class, NULL, NULL, DIGCF_PRESENT);
	n = 0;
	d.cbSize = sizeof(d);
	for (i = 0 ; s != INVALID_HANDLE_VALUE && SetupDiEnumDeviceInfo(s, i, &d) ; i++)
		n++;
	P("System class devices %lu (>2 %d)", n, n > 2);
	if (n)
	{
		SetupDiEnumDeviceInfo(s, 0, &d);
		r = SetupDiGetDeviceRegistryPropertyA(s, &d, SPDRP_CLASSGUID, &type, (BYTE*) buf, sizeof(buf), &req);
		P("  CLASSGUID = %d \"%s\"", r, r ? buf : "");
		r = SetupDiGetDeviceRegistryPropertyA(s, &d, SPDRP_DEVICEDESC, &type, (BYTE*) buf, sizeof(buf), &req);
		P("  DEVICEDESC = %d type %lu", r, type);
		{
			HKEY k = SetupDiOpenDevRegKey(s, &d, DICS_FLAG_GLOBAL, 0, DIREG_DEV, KEY_READ);
			P("  SetupDiOpenDevRegKey(DEV) = %s", k != INVALID_HANDLE_VALUE ? "ok" : "FAIL");
			if (k != INVALID_HANDLE_VALUE)
				RegCloseKey(k);
		}
	}
	if (s != INVALID_HANDLE_VALUE)
		SetupDiDestroyDeviceInfoList(s);
	r = SetupDiClassNameFromGuidA(&system_class, name, sizeof(name), &req);
	P("SetupDiClassNameFromGuidA(System) = %d \"%s\"", r, r ? name : "");
	r = SetupDiClassGuidsFromNameA("Display", gl, 64, &req);
	P("SetupDiClassGuidsFromNameA(Display) = %d %lu %08lx", r, req, req ? gl[0].Data1 : 0);
	r = SetupDiGetClassDescriptionA(&system_class, buf, sizeof(buf), &req);
	P("SetupDiGetClassDescriptionA(System) = %d \"%s\"", r, r ? buf : "");
	r = SetupDiBuildClassInfoList(0, gl, 64, &req);
	P("SetupDiBuildClassInfoList = %d classes>5 %d", r, req > 5);
	s = SetupDiCreateDeviceInfoList(&system_class, NULL);
	d.cbSize = sizeof(d);
	P("SetupDiCreateDeviceInfoList = %s, enum 0 = %d err %lu", s != INVALID_HANDLE_VALUE ? "ok" : "FAIL",
			SetupDiEnumDeviceInfo(s, 0, &d), GetLastError());
	SetupDiDestroyDeviceInfoList(s);
}

int main(void)
{
	g = fopen("k98dev.log", "w");
	if (!g)
		return 99;
	t_inf();
	t_cm();
	t_setupdi();
	P("END");
	fclose(g);
	return 0;
}
