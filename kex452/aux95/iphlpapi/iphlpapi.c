/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  IPHLPAPI.DLL for Windows 95 (Windows 98 has it; 95 does not). The TCP/IP stack of Windows 95 (MSTCP) answers
 *  the TDI "query information" requests through WSOCK32's WsControl - the same way Windows 98's IPHLPAPI and
 *  WINIPCFG ask it. The tables and statistics come from there (entities: interfaces, IP, ARP, TCP, UDP, ICMP);
 *  adapter and network parameters add 95's TCP/IP registry settings (Services\VxD\MSTCP).
 *  Request and reply layouts are the TDI ones of the public headers (tdiinfo.h, ipinfo/tcpinfo); the MIB_ rows
 *  of iprtrmib.h have the same layouts for addresses, routes, ARP, TCP and UDP.
 */
#include "../aux95.h"
#include <iphlpapi.h>
#include <string.h>
#include <stdlib.h>

/* byte order without WSOCK32 */
static DWORD k95_ntohl(DWORD v) { return (v >> 24) | ((v >> 8) & 0xff00) | ((v << 8) & 0xff0000) | (v << 24); }
#undef ntohl
#define ntohl k95_ntohl
#ifndef IPPROTO_TCP
#define IPPROTO_TCP 6
#endif

/* kexcrt has no qsort: an insertion sort (the tables are short) */
static void k95_sort(void* base, DWORD n, DWORD size, int (*cmp)(const void*, const void*))
{
	BYTE tmp[1024];
	BYTE* b = (BYTE*) base;
	DWORD i, j;
	if (size > sizeof(tmp))
		return;
	for (i = 1 ; i < n ; i++)
	{
		memcpy(tmp, b + i * size, size);
		for (j = i ; j > 0 && cmp(b + (j - 1) * size, tmp) > 0 ; j--)
			memcpy(b + j * size, b + (j - 1) * size, size);
		memcpy(b + j * size, tmp, size);
	}
}
#define qsort k95_sort

/******************************** TDI queries ********************************/

typedef struct { ULONG tei_entity, tei_instance; } TDIEntityID;
typedef struct { TDIEntityID toi_entity; ULONG toi_class, toi_type, toi_id; } TDIObjectID;
typedef struct { TDIObjectID ID; BYTE Context[16]; } TCP_REQ_QUERY;

#define GENERIC_ENTITY 0
#define AT_ENTITY 0x280
#define CL_NL_ENTITY 0x301
#define CO_TL_ENTITY 0x400
#define CL_TL_ENTITY 0x401
#define ER_ENTITY 0x380
#define IF_ENTITY 0x200
#define ENTITY_LIST_ID 0
#define ENTITY_TYPE_ID 1
#define INFO_CLASS_GENERIC 0x100
#define INFO_CLASS_PROTOCOL 0x200
#define INFO_TYPE_PROVIDER 0x100
#define IF_MIB 0x202
#define CL_NL_IP 0x303
#define AT_ARP 0x280
#define CO_TL_TCP 0x404
#define CL_TL_UDP 0x403
#define ER_ICMP 0x380
#define IF_MIB_STATS_ID 1
#define IP_MIB_STATS_ID 1
#define IP_MIB_RTTABLE_ENTRY_ID 0x101
#define IP_MIB_ADDRTABLE_ENTRY_ID 0x102
#define AT_MIB_ADDRXLAT_INFO_ID 1
#define AT_MIB_ADDRXLAT_ENTRY_ID 0x101
#define TCP_MIB_STATS_ID 1
#define TCP_MIB_TABLE_ID 0x101
#define UDP_MIB_STATS_ID 1
#define UDP_MIB_TABLE_ID 0x101
#define ICMP_MIB_STATS_ID 1

/* IFEntry: the interface record MSTCP returns (MIB_IFROW without the name, description at the end) */
typedef struct
{
	ULONG if_index, if_type, if_mtu, if_speed, if_physaddrlen;
	BYTE if_physaddr[8];
	ULONG if_adminstatus, if_operstatus, if_lastchange, if_inoctets, if_inucastpkts, if_innucastpkts, if_indiscards,
		if_inerrors, if_inunknownprotos, if_outoctets, if_outucastpkts, if_outnucastpkts, if_outdiscards,
		if_outerrors, if_outqlen, if_descrlen;
	BYTE if_descr[256];
} k95_IFEntry;

typedef struct { ULONG atie_addrnum, atie_index; } AddrXlatInfo;

typedef DWORD (WINAPI* WSCONTROL)(DWORD, DWORD, LPVOID, LPDWORD, LPVOID, LPDWORD);

static WSCONTROL wscontrol(void)
{
	static HMODULE ws;          /* this DLL is not shared: per-process statics are fine */
	if (!ws)
		ws = LoadLibraryA("WSOCK32.DLL");
	return ws ? (WSCONTROL) GetProcAddress(ws, "WsControl") : NULL;
}

/* one query; out/size in and out */
static DWORD tdi_query(ULONG entity, ULONG instance, ULONG cls, ULONG id, void* out, DWORD* size)
{
	TCP_REQ_QUERY req;
	DWORD reqlen = sizeof(req);
	WSCONTROL f = wscontrol();
	if (!f)
		return ERROR_NOT_SUPPORTED;
	memset(&req, 0, sizeof(req));
	req.ID.toi_entity.tei_entity = entity;
	req.ID.toi_entity.tei_instance = instance;
	req.ID.toi_class = cls;
	req.ID.toi_type = INFO_TYPE_PROVIDER;
	req.ID.toi_id = id;
	return f(IPPROTO_TCP, 0 /* WSCNTL_TCPIP_QUERY_INFO */, &req, &reqlen, out, size);
}

/* the entities with a given type: their instance numbers */
static int find_entities(ULONG entity, ULONG type, ULONG* inst, int max)
{
	TDIEntityID list[64];
	DWORD sz = sizeof(list);
	int i, n = 0, count;
	if (tdi_query(GENERIC_ENTITY, 0, INFO_CLASS_GENERIC, ENTITY_LIST_ID, list, &sz))
		return 0;
	count = sz / sizeof(TDIEntityID);
	for (i = 0 ; i < count && n < max ; i++)
	{
		ULONG t = 0;
		DWORD ts = sizeof(t);
		if (list[i].tei_entity != entity)
			continue;
		if (tdi_query(entity, list[i].tei_instance, INFO_CLASS_GENERIC, ENTITY_TYPE_ID, &t, &ts) || t != type)
			continue;
		inst[n++] = list[i].tei_instance;
	}
	return n;
}

static void* xalloc(DWORD n) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n ? n : 1); }
static void xfree(void* p) { if (p) HeapFree(GetProcessHeap(), 0, p); }

/* IP statistics of the (first) IP entity */
static DWORD ip_stats(MIB_IPSTATS* st, ULONG* inst)
{
	ULONG i[4];
	DWORD sz = sizeof(*st);
	if (find_entities(CL_NL_ENTITY, CL_NL_IP, i, 4) < 1)
		return ERROR_NOT_SUPPORTED;
	if (inst)
		*inst = i[0];
	memset(st, 0, sizeof(*st));
	return tdi_query(CL_NL_ENTITY, i[0], INFO_CLASS_PROTOCOL, IP_MIB_STATS_ID, st, &sz);
}

/* a table of n rows of rowsize, read with one query; caller frees */
static void* read_table(ULONG entity, ULONG inst, ULONG id, DWORD rowsize, DWORD n, DWORD* got)
{
	DWORD sz = (n + 8) * rowsize;
	void* t = xalloc(sz);
	*got = 0;
	if (!t)
		return NULL;
	if (tdi_query(entity, inst, INFO_CLASS_PROTOCOL, id, t, &sz))
	{
		xfree(t);
		return NULL;
	}
	*got = sz / rowsize;
	return t;
}

/******************************** interfaces ********************************/

static int if_list(ULONG* inst, int max)
{
	return find_entities(IF_ENTITY, IF_MIB, inst, max);
}

static BOOL if_row(ULONG inst, MIB_IFROW* row)
{
	k95_IFEntry e;
	DWORD sz = sizeof(e);
	memset(&e, 0, sizeof(e));
	if (tdi_query(IF_ENTITY, inst, INFO_CLASS_PROTOCOL, IF_MIB_STATS_ID, &e, &sz))
		return FALSE;
	memset(row, 0, sizeof(*row));
	row->dwIndex = e.if_index;
	row->dwType = e.if_type;
	row->dwMtu = e.if_mtu;
	row->dwSpeed = e.if_speed;
	row->dwPhysAddrLen = min(e.if_physaddrlen, MAXLEN_PHYSADDR);
	memcpy(row->bPhysAddr, e.if_physaddr, row->dwPhysAddrLen);
	row->dwAdminStatus = e.if_adminstatus;
	row->dwOperStatus = e.if_operstatus;
	row->dwLastChange = e.if_lastchange;
	row->dwInOctets = e.if_inoctets;
	row->dwInUcastPkts = e.if_inucastpkts;
	row->dwInNUcastPkts = e.if_innucastpkts;
	row->dwInDiscards = e.if_indiscards;
	row->dwInErrors = e.if_inerrors;
	row->dwInUnknownProtos = e.if_inunknownprotos;
	row->dwOutOctets = e.if_outoctets;
	row->dwOutUcastPkts = e.if_outucastpkts;
	row->dwOutNUcastPkts = e.if_outnucastpkts;
	row->dwOutDiscards = e.if_outdiscards;
	row->dwOutErrors = e.if_outerrors;
	row->dwOutQLen = e.if_outqlen;
	row->dwDescrLen = min(e.if_descrlen, MAXLEN_IFDESCR);
	memcpy(row->bDescr, e.if_descr, row->dwDescrLen);
	return TRUE;
}

X95 DWORD WINAPI x95_GetNumberOfInterfaces(PDWORD pdwNumIf)
{
	ULONG inst[64];
	if (!pdwNumIf)
		return ERROR_INVALID_PARAMETER;
	if (!wscontrol())
		return ERROR_NOT_SUPPORTED;
	*pdwNumIf = if_list(inst, 64);
	return NO_ERROR;
}

X95 DWORD WINAPI x95_GetIfEntry(PMIB_IFROW pIfRow)
{
	ULONG inst[64];
	int n, i;
	if (!pIfRow)
		return ERROR_INVALID_PARAMETER;
	n = if_list(inst, 64);
	for (i = 0 ; i < n ; i++)
	{
		MIB_IFROW r;
		if (if_row(inst[i], &r) && r.dwIndex == pIfRow->dwIndex)
		{
			*pIfRow = r;
			return NO_ERROR;
		}
	}
	return ERROR_INVALID_DATA;
}

static int cmp_ifrow(const void* a, const void* b)
{
	return (int) ((const MIB_IFROW*) a)->dwIndex - (int) ((const MIB_IFROW*) b)->dwIndex;
}

X95 DWORD WINAPI x95_GetIfTable(PMIB_IFTABLE pIfTable, PULONG pdwSize, BOOL bOrder)
{
	ULONG inst[64];
	int n, i, k = 0;
	DWORD need;
	if (!pdwSize)
		return ERROR_INVALID_PARAMETER;
	n = if_list(inst, 64);
	need = sizeof(DWORD) + n * sizeof(MIB_IFROW);
	if (!pIfTable || *pdwSize < need)
	{
		*pdwSize = need;
		return ERROR_INSUFFICIENT_BUFFER;
	}
	for (i = 0 ; i < n ; i++)
		if (if_row(inst[i], &pIfTable->table[k]))
			k++;
	pIfTable->dwNumEntries = k;
	if (bOrder)
		qsort(pIfTable->table, k, sizeof(MIB_IFROW), cmp_ifrow);
	return NO_ERROR;
}

/******************************** IP ********************************/

X95 DWORD WINAPI x95_GetIpStatistics(PMIB_IPSTATS pStats)
{
	if (!pStats)
		return ERROR_INVALID_PARAMETER;
	return ip_stats(pStats, NULL);
}

static int cmp_addr(const void* a, const void* b)
{
	DWORD x = ntohl(((const MIB_IPADDRROW*) a)->dwAddr), y = ntohl(((const MIB_IPADDRROW*) b)->dwAddr);
	return x < y ? -1 : x > y;
}

static MIB_IPADDRROW* addr_rows(DWORD* n)
{
	MIB_IPSTATS st;
	ULONG inst;
	*n = 0;
	if (ip_stats(&st, &inst))
		return NULL;
	return (MIB_IPADDRROW*) read_table(CL_NL_ENTITY, inst, IP_MIB_ADDRTABLE_ENTRY_ID, sizeof(MIB_IPADDRROW),
			st.dwNumAddr, n);
}

X95 DWORD WINAPI x95_GetIpAddrTable(PMIB_IPADDRTABLE pIpAddrTable, PULONG pdwSize, BOOL bOrder)
{
	DWORD n, need;
	MIB_IPADDRROW* rows;
	if (!pdwSize)
		return ERROR_INVALID_PARAMETER;
	if (!(rows = addr_rows(&n)))
		return ERROR_NOT_SUPPORTED;
	need = sizeof(DWORD) + n * sizeof(MIB_IPADDRROW);
	if (!pIpAddrTable || *pdwSize < need)
	{
		xfree(rows);
		*pdwSize = need;
		return ERROR_INSUFFICIENT_BUFFER;
	}
	pIpAddrTable->dwNumEntries = n;
	memcpy(pIpAddrTable->table, rows, n * sizeof(MIB_IPADDRROW));
	if (bOrder)
		qsort(pIpAddrTable->table, n, sizeof(MIB_IPADDRROW), cmp_addr);
	xfree(rows);
	return NO_ERROR;
}

/* IPRouteEntry: MSTCP's route record - 12 DWORDs on Windows 95 (no ire_context; measured: 7 routes = 336 bytes) */
typedef struct
{
	ULONG ire_addr, ire_index, ire_metric1, ire_metric2, ire_metric3, ire_metric4, ire_nexthop, ire_type, ire_proto,
		ire_age, ire_mask, ire_metric5;
} k95_IPRouteEntry;

static MIB_IPFORWARDROW* route_rows(DWORD* n)
{
	MIB_IPSTATS st;
	ULONG inst;
	k95_IPRouteEntry* r;
	MIB_IPFORWARDROW* out;
	DWORD i, got;
	*n = 0;
	if (ip_stats(&st, &inst))
		return NULL;
	r = (k95_IPRouteEntry*) read_table(CL_NL_ENTITY, inst, IP_MIB_RTTABLE_ENTRY_ID, sizeof(k95_IPRouteEntry),
			st.dwNumRoutes, &got);
	if (!r)
		return NULL;
	out = (MIB_IPFORWARDROW*) xalloc(got * sizeof(MIB_IPFORWARDROW));
	if (!out)
	{
		xfree(r);
		return NULL;
	}
	for (i = 0 ; i < got ; i++)
	{
		out[i].dwForwardDest = r[i].ire_addr;
		out[i].dwForwardMask = r[i].ire_mask;
		out[i].dwForwardPolicy = 0;
		out[i].dwForwardNextHop = r[i].ire_nexthop;
		out[i].dwForwardIfIndex = r[i].ire_index;
		out[i].dwForwardType = r[i].ire_type;
		out[i].dwForwardProto = r[i].ire_proto;
		out[i].dwForwardAge = r[i].ire_age;
		out[i].dwForwardNextHopAS = 0;
		out[i].dwForwardMetric1 = r[i].ire_metric1;
		out[i].dwForwardMetric2 = r[i].ire_metric2;
		out[i].dwForwardMetric3 = r[i].ire_metric3;
		out[i].dwForwardMetric4 = r[i].ire_metric4;
		out[i].dwForwardMetric5 = r[i].ire_metric5;
	}
	xfree(r);
	*n = got;
	return out;
}

static int cmp_route(const void* a, const void* b)
{
	DWORD x = ntohl(((const MIB_IPFORWARDROW*) a)->dwForwardDest), y = ntohl(((const MIB_IPFORWARDROW*) b)->dwForwardDest);
	return x < y ? -1 : x > y;
}

X95 DWORD WINAPI x95_GetIpForwardTable(PMIB_IPFORWARDTABLE pIpForwardTable, PULONG pdwSize, BOOL bOrder)
{
	DWORD n, need;
	MIB_IPFORWARDROW* rows;
	if (!pdwSize)
		return ERROR_INVALID_PARAMETER;
	if (!(rows = route_rows(&n)))
		return ERROR_NOT_SUPPORTED;
	need = sizeof(DWORD) + n * sizeof(MIB_IPFORWARDROW);
	if (!pIpForwardTable || *pdwSize < need)
	{
		xfree(rows);
		*pdwSize = need;
		return ERROR_INSUFFICIENT_BUFFER;
	}
	pIpForwardTable->dwNumEntries = n;
	memcpy(pIpForwardTable->table, rows, n * sizeof(MIB_IPFORWARDROW));
	if (bOrder)
		qsort(pIpForwardTable->table, n, sizeof(MIB_IPFORWARDROW), cmp_route);
	xfree(rows);
	return NO_ERROR;
}

X95 DWORD WINAPI x95_GetBestRoute(DWORD dwDestAddr, DWORD dwSourceAddr, PMIB_IPFORWARDROW pBestRoute)
{
	DWORD n, i, best = (DWORD) -1, bestlen = 0;
	MIB_IPFORWARDROW* rows;
	if (!pBestRoute)
		return ERROR_INVALID_PARAMETER;
	if (!(rows = route_rows(&n)))
		return ERROR_NOT_SUPPORTED;
	for (i = 0 ; i < n ; i++)
	{
		DWORD m = ntohl(rows[i].dwForwardMask), len = 0;
		if ((dwDestAddr & rows[i].dwForwardMask) != (rows[i].dwForwardDest & rows[i].dwForwardMask))
			continue;
		while (m & 0x80000000)
		{
			len++;
			m <<= 1;
		}
		if (best == (DWORD) -1 || len > bestlen ||
				(len == bestlen && rows[i].dwForwardMetric1 < rows[best].dwForwardMetric1))
		{
			best = i;
			bestlen = len;
		}
	}
	if (best != (DWORD) -1)
		*pBestRoute = rows[best];
	xfree(rows);
	return best != (DWORD) -1 ? NO_ERROR : ERROR_NOT_FOUND;
}

X95 DWORD WINAPI x95_GetBestInterface(DWORD dwDestAddr, PDWORD pdwBestIfIndex)
{
	MIB_IPFORWARDROW r;
	DWORD e;
	if (!pdwBestIfIndex)
		return ERROR_INVALID_PARAMETER;
	if ((e = x95_GetBestRoute(dwDestAddr, 0, &r)) != NO_ERROR)
		return e;
	*pdwBestIfIndex = r.dwForwardIfIndex;
	return NO_ERROR;
}

/******************************** ARP ********************************/

X95 DWORD WINAPI x95_GetIpNetTable(PMIB_IPNETTABLE pIpNetTable, PULONG pdwSize, BOOL bOrder)
{
	ULONG at[16];
	int na = find_entities(AT_ENTITY, AT_ARP, at, 16), i;
	MIB_IPNETROW* all = NULL;
	DWORD total = 0, need, k;
	if (!pdwSize)
		return ERROR_INVALID_PARAMETER;
	if (!wscontrol())
		return ERROR_NOT_SUPPORTED;
	for (i = 0 ; i < na ; i++)
	{
		AddrXlatInfo xi;
		DWORD sz = sizeof(xi), got;
		MIB_IPNETROW* rows;
		if (tdi_query(AT_ENTITY, at[i], INFO_CLASS_PROTOCOL, AT_MIB_ADDRXLAT_INFO_ID, &xi, &sz) || !xi.atie_addrnum)
			continue;
		rows = (MIB_IPNETROW*) read_table(AT_ENTITY, at[i], AT_MIB_ADDRXLAT_ENTRY_ID, sizeof(MIB_IPNETROW),
				xi.atie_addrnum, &got);
		if (!rows)
			continue;
		{
			MIB_IPNETROW* n2 = (MIB_IPNETROW*) xalloc((total + got) * sizeof(MIB_IPNETROW));
			if (n2)
			{
				if (all)
					memcpy(n2, all, total * sizeof(MIB_IPNETROW));
				memcpy(n2 + total, rows, got * sizeof(MIB_IPNETROW));
				xfree(all);
				all = n2;
				total += got;
			}
		}
		xfree(rows);
	}
	need = sizeof(DWORD) + total * sizeof(MIB_IPNETROW);
	if (!pIpNetTable || *pdwSize < need)
	{
		xfree(all);
		*pdwSize = need;
		return ERROR_INSUFFICIENT_BUFFER;
	}
	pIpNetTable->dwNumEntries = total;
	for (k = 0 ; k < total ; k++)
		pIpNetTable->table[k] = all[k];
	xfree(all);
	return NO_ERROR;
}

/******************************** TCP / UDP / ICMP ********************************/

static BOOL find_one(ULONG entity, ULONG type, ULONG* inst)
{
	return find_entities(entity, type, inst, 1) == 1;
}

X95 DWORD WINAPI x95_GetTcpStatistics(PMIB_TCPSTATS pStats)
{
	ULONG inst;
	DWORD sz = sizeof(*pStats);
	if (!pStats)
		return ERROR_INVALID_PARAMETER;
	if (!find_one(CO_TL_ENTITY, CO_TL_TCP, &inst))
		return ERROR_NOT_SUPPORTED;
	memset(pStats, 0, sizeof(*pStats));
	return tdi_query(CO_TL_ENTITY, inst, INFO_CLASS_PROTOCOL, TCP_MIB_STATS_ID, pStats, &sz);
}

X95 DWORD WINAPI x95_GetUdpStatistics(PMIB_UDPSTATS pStats)
{
	ULONG inst;
	DWORD sz = sizeof(*pStats);
	if (!pStats)
		return ERROR_INVALID_PARAMETER;
	if (!find_one(CL_TL_ENTITY, CL_TL_UDP, &inst))
		return ERROR_NOT_SUPPORTED;
	memset(pStats, 0, sizeof(*pStats));
	return tdi_query(CL_TL_ENTITY, inst, INFO_CLASS_PROTOCOL, UDP_MIB_STATS_ID, pStats, &sz);
}

X95 DWORD WINAPI x95_GetIcmpStatistics(PMIB_ICMP pStats)
{
	ULONG inst;
	DWORD sz = sizeof(*pStats);
	if (!pStats)
		return ERROR_INVALID_PARAMETER;
	if (!find_one(ER_ENTITY, ER_ICMP, &inst))
		return ERROR_NOT_SUPPORTED;
	memset(pStats, 0, sizeof(*pStats));
	return tdi_query(ER_ENTITY, inst, INFO_CLASS_PROTOCOL, ICMP_MIB_STATS_ID, pStats, &sz);
}

static int cmp_tcp(const void* a, const void* b)
{
	const MIB_TCPROW *x = (const MIB_TCPROW*) a, *y = (const MIB_TCPROW*) b;
	if (x->dwLocalAddr != y->dwLocalAddr) return ntohl(x->dwLocalAddr) < ntohl(y->dwLocalAddr) ? -1 : 1;
	if (x->dwLocalPort != y->dwLocalPort) return ntohl(x->dwLocalPort) < ntohl(y->dwLocalPort) ? -1 : 1;
	if (x->dwRemoteAddr != y->dwRemoteAddr) return ntohl(x->dwRemoteAddr) < ntohl(y->dwRemoteAddr) ? -1 : 1;
	return ntohl(x->dwRemotePort) < ntohl(y->dwRemotePort) ? -1 : ntohl(x->dwRemotePort) > ntohl(y->dwRemotePort);
}

X95 DWORD WINAPI x95_GetTcpTable(PMIB_TCPTABLE pTcpTable, PDWORD pdwSize, BOOL bOrder)
{
	MIB_TCPSTATS st;
	ULONG inst;
	DWORD got, need;
	MIB_TCPROW* rows;
	if (!pdwSize)
		return ERROR_INVALID_PARAMETER;
	if (x95_GetTcpStatistics(&st) || !find_one(CO_TL_ENTITY, CO_TL_TCP, &inst))
		return ERROR_NOT_SUPPORTED;
	rows = (MIB_TCPROW*) read_table(CO_TL_ENTITY, inst, TCP_MIB_TABLE_ID, sizeof(MIB_TCPROW), st.dwNumConns, &got);
	if (!rows && st.dwNumConns)
		return ERROR_NOT_SUPPORTED;
	need = sizeof(DWORD) + got * sizeof(MIB_TCPROW);
	if (!pTcpTable || *pdwSize < need)
	{
		xfree(rows);
		*pdwSize = need;
		return ERROR_INSUFFICIENT_BUFFER;
	}
	pTcpTable->dwNumEntries = got;
	if (got)
		memcpy(pTcpTable->table, rows, got * sizeof(MIB_TCPROW));
	if (bOrder)
		qsort(pTcpTable->table, got, sizeof(MIB_TCPROW), cmp_tcp);
	xfree(rows);
	return NO_ERROR;
}

static int cmp_udp(const void* a, const void* b)
{
	const MIB_UDPROW *x = (const MIB_UDPROW*) a, *y = (const MIB_UDPROW*) b;
	if (x->dwLocalAddr != y->dwLocalAddr) return ntohl(x->dwLocalAddr) < ntohl(y->dwLocalAddr) ? -1 : 1;
	return ntohl(x->dwLocalPort) < ntohl(y->dwLocalPort) ? -1 : ntohl(x->dwLocalPort) > ntohl(y->dwLocalPort);
}

X95 DWORD WINAPI x95_GetUdpTable(PMIB_UDPTABLE pUdpTable, PDWORD pdwSize, BOOL bOrder)
{
	MIB_UDPSTATS st;
	ULONG inst;
	DWORD got, need;
	MIB_UDPROW* rows;
	if (!pdwSize)
		return ERROR_INVALID_PARAMETER;
	if (x95_GetUdpStatistics(&st) || !find_one(CL_TL_ENTITY, CL_TL_UDP, &inst))
		return ERROR_NOT_SUPPORTED;
	rows = (MIB_UDPROW*) read_table(CL_TL_ENTITY, inst, UDP_MIB_TABLE_ID, sizeof(MIB_UDPROW), st.dwNumAddrs, &got);
	if (!rows && st.dwNumAddrs)
		return ERROR_NOT_SUPPORTED;
	need = sizeof(DWORD) + got * sizeof(MIB_UDPROW);
	if (!pUdpTable || *pdwSize < need)
	{
		xfree(rows);
		*pdwSize = need;
		return ERROR_INSUFFICIENT_BUFFER;
	}
	pUdpTable->dwNumEntries = got;
	if (got)
		memcpy(pUdpTable->table, rows, got * sizeof(MIB_UDPROW));
	if (bOrder)
		qsort(pUdpTable->table, got, sizeof(MIB_UDPROW), cmp_udp);
	xfree(rows);
	return NO_ERROR;
}

/******************************** adapters and parameters ********************************/

static const char mstcp_key[] = "System\\CurrentControlSet\\Services\\VxD\\MSTCP";

static void reg_str(const char* key, const char* value, char* out, DWORD size)
{
	HKEY k;
	DWORD type;
	out[0] = 0;
	if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, key, 0, KEY_READ, &k) == ERROR_SUCCESS)
	{
		if (RegQueryValueExA(k, value, NULL, &type, (BYTE*) out, &size) != ERROR_SUCCESS || type != REG_SZ)
			out[0] = 0;
		RegCloseKey(k);
	}
}

static void ip_string(DWORD a, char* s)
{
	BYTE* b = (BYTE*) &a;
	wsprintfA(s, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

/* Windows 95's DHCP client keeps each lease under Services\VxD\DHCP\DhcpInfoNN (measured): DhcpIPAddress,
 * DhcpServer, LeaseObtainedTime/LeaseTerminatesTime (time_t), HardwareAddress, OptionInfo (the raw DHCP options) */
typedef struct { BOOL found; DWORD ip, server, obtained, expires, dns[4]; int ndns; } k95_lease;

static BOOL dhcp_lease(const BYTE* mac, DWORD maclen, k95_lease* l)
{
	HKEY dk, k;
	char name[32];
	DWORD i;
	memset(l, 0, sizeof(*l));
	if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "System\\CurrentControlSet\\Services\\VxD\\DHCP", 0, KEY_READ, &dk))
		return FALSE;
	for (i = 0 ; !l->found && RegEnumKeyA(dk, i, name, sizeof(name)) == ERROR_SUCCESS ; i++)
	{
		BYTE hw[16], opt[512];
		DWORD sz = sizeof(hw), osz = sizeof(opt), j;
		if (RegOpenKeyExA(dk, name, 0, KEY_READ, &k))
			continue;
		if (!RegQueryValueExA(k, "HardwareAddress", NULL, NULL, hw, &sz) && (!mac || (sz == maclen && !memcmp(hw, mac, sz))))
		{
			l->found = TRUE;
			sz = 4; RegQueryValueExA(k, "DhcpIPAddress", NULL, NULL, (BYTE*) &l->ip, &sz);
			sz = 4; RegQueryValueExA(k, "DhcpServer", NULL, NULL, (BYTE*) &l->server, &sz);
			sz = 4; RegQueryValueExA(k, "LeaseObtainedTime", NULL, NULL, (BYTE*) &l->obtained, &sz);
			sz = 4; RegQueryValueExA(k, "LeaseTerminatesTime", NULL, NULL, (BYTE*) &l->expires, &sz);
			if (!RegQueryValueExA(k, "OptionInfo", NULL, NULL, opt, &osz))
				for (j = 0 ; j + 1 < osz && opt[j] != 0xff ; j += 2 + opt[j + 1])
					if (opt[j] == 6)            /* domain name servers */
					{
						DWORD m;
						for (m = 0 ; m + 4 <= opt[j + 1] && l->ndns < 4 && j + 2 + m + 4 <= osz ; m += 4)
							memcpy(&l->dns[l->ndns++], opt + j + 2 + m, 4);
					}
		}
		RegCloseKey(k);
	}
	RegCloseKey(dk);
	return l->found;
}

X95 DWORD WINAPI x95_GetNetworkParams(PFIXED_INFO pFixedInfo, PULONG pOutBufLen)
{
	char host[MAX_HOSTNAME_LEN + 4], dom[MAX_DOMAIN_NAME_LEN + 4], ns[256], *p;
	DWORD need = sizeof(FIXED_INFO), extra = 0;
	int count = 0;
	PIP_ADDR_STRING last;
	if (!pOutBufLen)
		return ERROR_INVALID_PARAMETER;
	reg_str(mstcp_key, "HostName", host, sizeof(host));
	reg_str(mstcp_key, "Domain", dom, sizeof(dom));
	reg_str(mstcp_key, "NameServer", ns, sizeof(ns));
	if (!host[0])
	{
		/* no DNS host name set: the computer name (as Windows 98 reports it) */
		DWORD hn = sizeof(host);
		if (!GetComputerNameA(host, &hn))
			host[0] = 0;
	}
	if (!ns[0])
	{
		/* the DNS servers the DHCP server gave */
		k95_lease l;
		int d;
		if (dhcp_lease(NULL, 0, &l))
			for (d = 0 ; d < l.ndns ; d++)
			{
				if (d)
					lstrcatA(ns, ",");
				ip_string(l.dns[d], ns + lstrlenA(ns));
			}
	}
	for (p = ns ; *p ; )
	{
		while (*p == ',' || *p == ' ')
			p++;
		if (*p)
			count++;
		while (*p && *p != ',' && *p != ' ')
			p++;
	}
	if (count > 1)
		extra = (count - 1) * sizeof(IP_ADDR_STRING);
	need += extra;
	if (!pFixedInfo || *pOutBufLen < need)
	{
		*pOutBufLen = need;
		return ERROR_BUFFER_OVERFLOW;
	}
	memset(pFixedInfo, 0, need);
	lstrcpynA(pFixedInfo->HostName, host, sizeof(pFixedInfo->HostName));
	lstrcpynA(pFixedInfo->DomainName, dom, sizeof(pFixedInfo->DomainName));
	pFixedInfo->NodeType = BROADCAST_NODETYPE;      /* no WINS: broadcast, as Windows 98 reports */
	last = NULL;
	for (p = ns, count = 0 ; *p ; )
	{
		PIP_ADDR_STRING s;
		int i = 0;
		while (*p == ',' || *p == ' ')
			p++;
		if (!*p)
			break;
		s = count ? (PIP_ADDR_STRING) ((BYTE*) (pFixedInfo + 1) + (count - 1) * sizeof(IP_ADDR_STRING))
				: &pFixedInfo->DnsServerList;
		while (*p && *p != ',' && *p != ' ' && i < 15)
			s->IpAddress.String[i++] = *p++;
		while (*p && *p != ',' && *p != ' ')
			p++;
		if (last)
			last->Next = s;
		last = s;
		count++;
	}
	pFixedInfo->CurrentDnsServer = count ? &pFixedInfo->DnsServerList : NULL;
	return NO_ERROR;
}

X95 DWORD WINAPI x95_GetAdaptersInfo(PIP_ADAPTER_INFO pAdapterInfo, PULONG pOutBufLen)
{
	ULONG inst[64];
	MIB_IFROW ifr[64];
	MIB_IPADDRROW* addrs;
	MIB_IPFORWARDROW* routes;
	DWORD naddr = 0, nroute = 0, need;
	int n, i, k = 0;
	if (!pOutBufLen)
		return ERROR_INVALID_PARAMETER;
	if (!wscontrol())
		return ERROR_NOT_SUPPORTED;
	n = if_list(inst, 64);
	for (i = 0 ; i < n ; i++)
		if (if_row(inst[i], &ifr[k]) && ifr[k].dwType != MIB_IF_TYPE_LOOPBACK)
			k++;
	if (!k)
		return ERROR_NO_DATA;
	need = k * sizeof(IP_ADAPTER_INFO);
	if (!pAdapterInfo || *pOutBufLen < need)
	{
		*pOutBufLen = need;
		return ERROR_BUFFER_OVERFLOW;
	}
	memset(pAdapterInfo, 0, need);
	addrs = addr_rows(&naddr);
	routes = route_rows(&nroute);
	for (i = 0 ; i < k ; i++)
	{
		PIP_ADAPTER_INFO a = pAdapterInfo + i;
		DWORD j;
		BOOL first = TRUE;
		a->Next = i + 1 < k ? a + 1 : NULL;
		a->ComboIndex = ifr[i].dwIndex;
		a->Index = ifr[i].dwIndex;
		a->AdapterName[0] = 0;                     /* Windows 98 gives no adapter name either */
		lstrcpynA(a->Description, (const char*) ifr[i].bDescr, min(ifr[i].dwDescrLen + 1, sizeof(a->Description)));
		a->AddressLength = min(ifr[i].dwPhysAddrLen, sizeof(a->Address));
		memcpy(a->Address, ifr[i].bPhysAddr, a->AddressLength);
		a->Type = ifr[i].dwType;
		for (j = 0 ; j < naddr ; j++)
			if (addrs[j].dwIndex == ifr[i].dwIndex && first)
			{
				ip_string(addrs[j].dwAddr, a->IpAddressList.IpAddress.String);
				ip_string(addrs[j].dwMask, a->IpAddressList.IpMask.String);
				a->IpAddressList.Context = addrs[j].dwAddr;
				first = FALSE;
			}
		if (first)
		{
			lstrcpyA(a->IpAddressList.IpAddress.String, "0.0.0.0");
			lstrcpyA(a->IpAddressList.IpMask.String, "0.0.0.0");
		}
		for (j = 0 ; j < nroute ; j++)
			if (routes[j].dwForwardDest == 0 && routes[j].dwForwardMask == 0 && routes[j].dwForwardIfIndex == ifr[i].dwIndex)
			{
				ip_string(routes[j].dwForwardNextHop, a->GatewayList.IpAddress.String);
				lstrcpyA(a->GatewayList.IpMask.String, "255.255.255.255");
				break;
			}
		{
			k95_lease l;
			if (dhcp_lease(a->Address, a->AddressLength, &l))
			{
				a->DhcpEnabled = TRUE;
				ip_string(l.server, a->DhcpServer.IpAddress.String);
				lstrcpyA(a->DhcpServer.IpMask.String, "255.255.255.255");
				a->LeaseObtained = l.obtained;
				a->LeaseExpires = l.expires;
			}
			else
				lstrcpyA(a->DhcpServer.IpAddress.String, "0.0.0.0");
		}
		lstrcpyA(a->PrimaryWinsServer.IpAddress.String, "0.0.0.0");
		lstrcpyA(a->SecondaryWinsServer.IpAddress.String, "0.0.0.0");
	}
	xfree(addrs);
	xfree(routes);
	return NO_ERROR;
}

X95 DWORD WINAPI x95_GetInterfaceInfo(PIP_INTERFACE_INFO pIfTable, PULONG dwOutBufLen)
{
	ULONG inst[64];
	MIB_IFROW r;
	int n, i, k = 0;
	DWORD need;
	if (!dwOutBufLen)
		return ERROR_INVALID_PARAMETER;
	n = if_list(inst, 64);
	need = sizeof(LONG) + n * sizeof(IP_ADAPTER_INDEX_MAP);
	if (!pIfTable || *dwOutBufLen < need)
	{
		*dwOutBufLen = need;
		return ERROR_INSUFFICIENT_BUFFER;
	}
	for (i = 0 ; i < n ; i++)
		if (if_row(inst[i], &r) && r.dwType != MIB_IF_TYPE_LOOPBACK)
		{
			pIfTable->Adapter[k].Index = r.dwIndex;
			MultiByteToWideChar(CP_ACP, 0, (const char*) r.bDescr, r.dwDescrLen, pIfTable->Adapter[k].Name, MAX_ADAPTER_NAME - 1);
			k++;
		}
	pIfTable->NumAdapters = k;
	return NO_ERROR;
}

X95 DWORD WINAPI x95_GetFriendlyIfIndex(DWORD IfIndex)
{
	return IfIndex & 0x00ffffff;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r)
{
	if (reason == DLL_PROCESS_ATTACH)
		DisableThreadLibraryCalls(h);
	return TRUE;
}
