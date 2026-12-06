/*
 *  k98iph - IPHLPAPI test (GPL v2): prints what IPHLPAPI's tables and parameters return - Windows 98 SE's own
 *  IPHLPAPI, or on Windows 95 KernelEx's aux95 one (built on WsControl). Output k98iph.log in the current
 *  directory. Build (no SSE, Windows 4.0):
 *    i686-w64-mingw32-gcc -O1 -march=i586 -mno-sse -Wl,--subsystem,console:4.0 -o k98iph.exe k98iph.c
 *      -liphlpapi -lkernel32
 */
#include <windows.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <string.h>

static FILE* g;
#define P(...) do { fprintf(g, __VA_ARGS__); fprintf(g, "\n"); fflush(g); } while (0)

static const char* ip(DWORD a)
{
	static char s[4][20];
	static int k;
	BYTE* b = (BYTE*) &a;
	k = (k + 1) & 3;
	sprintf(s[k], "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
	return s[k];
}

static BYTE buf[65536];

int main(void)
{
	ULONG sz;
	DWORD r, n = 0, i;

	g = fopen("k98iph.log", "w");
	if (!g)
		return 99;
	r = GetNumberOfInterfaces(&n);
	P("GetNumberOfInterfaces = %lu: %lu", r, n);

	sz = 0;
	r = GetIfTable(NULL, &sz, FALSE);
	P("GetIfTable(size) = %lu size %lu", r, sz);
	sz = sizeof(buf);
	r = GetIfTable((PMIB_IFTABLE) buf, &sz, TRUE);
	P("GetIfTable = %lu", r);
	if (!r)
	{
		PMIB_IFTABLE t = (PMIB_IFTABLE) buf;
		for (i = 0 ; i < t->dwNumEntries ; i++)
		{
			MIB_IFROW* x = &t->table[i];
			MIB_IFROW y;
			P("  if %lu type %lu mtu %lu speed %lu phys %lu:%02x%02x%02x.. admin %lu oper %lu descr \"%.*s\" in>0 %d",
					x->dwIndex, x->dwType, x->dwMtu, x->dwSpeed, x->dwPhysAddrLen, x->bPhysAddr[0], x->bPhysAddr[1],
					x->bPhysAddr[2], x->dwAdminStatus, x->dwOperStatus, (int) x->dwDescrLen, x->bDescr, x->dwInOctets > 0);
			y.dwIndex = x->dwIndex;
			P("  GetIfEntry(%lu) = %lu", x->dwIndex, GetIfEntry(&y));
		}
	}

	sz = sizeof(buf);
	r = GetIpAddrTable((PMIB_IPADDRTABLE) buf, &sz, TRUE);
	P("GetIpAddrTable = %lu", r);
	if (!r)
	{
		PMIB_IPADDRTABLE t = (PMIB_IPADDRTABLE) buf;
		for (i = 0 ; i < t->dwNumEntries ; i++)
			P("  addr %s if %lu mask %s bcast %lu reasm %lu", ip(t->table[i].dwAddr), t->table[i].dwIndex,
					ip(t->table[i].dwMask), t->table[i].dwBCastAddr, t->table[i].dwReasmSize);
	}

	sz = sizeof(buf);
	r = GetIpForwardTable((PMIB_IPFORWARDTABLE) buf, &sz, TRUE);
	P("GetIpForwardTable = %lu", r);
	if (!r)
	{
		PMIB_IPFORWARDTABLE t = (PMIB_IPFORWARDTABLE) buf;
		for (i = 0 ; i < t->dwNumEntries ; i++)
			P("  route %s/%s via %s if %lu type %lu proto %lu metric %lu", ip(t->table[i].dwForwardDest),
					ip(t->table[i].dwForwardMask), ip(t->table[i].dwForwardNextHop), t->table[i].dwForwardIfIndex,
					t->table[i].dwForwardType, t->table[i].dwForwardProto, t->table[i].dwForwardMetric1);
	}
	{
		MIB_IPFORWARDROW best;
		DWORD idx = 0;
		r = GetBestRoute(0x08080808, 0, &best);
		P("GetBestRoute(8.8.8.8) = %lu via %s if %lu", r, r ? "" : ip(best.dwForwardNextHop), r ? 0 : best.dwForwardIfIndex);
		r = GetBestInterface(0x08080808, &idx);
		P("GetBestInterface(8.8.8.8) = %lu: %lu", r, idx);
	}

	sz = sizeof(buf);
	r = GetIpNetTable((PMIB_IPNETTABLE) buf, &sz, TRUE);
	P("GetIpNetTable = %lu: %lu entries", r, r ? 0 : ((PMIB_IPNETTABLE) buf)->dwNumEntries);

	{
		MIB_IPSTATS is;
		MIB_TCPSTATS ts;
		MIB_UDPSTATS us;
		MIB_ICMP ic;
		r = GetIpStatistics(&is);
		P("GetIpStatistics = %lu: forwarding %lu ttl %lu numif %lu numaddr %lu numroutes %lu inreceives>0 %d", r,
				is.dwForwarding, is.dwDefaultTTL, is.dwNumIf, is.dwNumAddr, is.dwNumRoutes, is.dwInReceives > 0);
		r = GetTcpStatistics(&ts);
		P("GetTcpStatistics = %lu: rto %lu %lu-%lu maxconn %ld", r, ts.dwRtoAlgorithm, ts.dwRtoMin, ts.dwRtoMax,
				(long) ts.dwMaxConn);
		r = GetUdpStatistics(&us);
		P("GetUdpStatistics = %lu", r);
		r = GetIcmpStatistics(&ic);
		P("GetIcmpStatistics = %lu", r);
	}
	sz = sizeof(buf);
	r = GetTcpTable((PMIB_TCPTABLE) buf, &sz, TRUE);
	P("GetTcpTable = %lu: %lu", r, r ? 0 : ((PMIB_TCPTABLE) buf)->dwNumEntries);
	sz = sizeof(buf);
	r = GetUdpTable((PMIB_UDPTABLE) buf, &sz, TRUE);
	P("GetUdpTable = %lu: %lu", r, r ? 0 : ((PMIB_UDPTABLE) buf)->dwNumEntries);

	sz = 0;
	r = GetAdaptersInfo(NULL, &sz);
	P("GetAdaptersInfo(size) = %lu size>0 %d", r, sz > 0);
	sz = sizeof(buf);
	r = GetAdaptersInfo((PIP_ADAPTER_INFO) buf, &sz);
	P("GetAdaptersInfo = %lu", r);
	if (!r)
	{
		PIP_ADAPTER_INFO a;
		for (a = (PIP_ADAPTER_INFO) buf ; a ; a = a->Next)
			P("  adapter \"%s\" \"%s\" index %lu type %u addrlen %u ip %s/%s gw %s dhcp %u", a->AdapterName, a->Description,
					a->Index, a->Type, a->AddressLength, a->IpAddressList.IpAddress.String, a->IpAddressList.IpMask.String,
					a->GatewayList.IpAddress.String, a->DhcpEnabled);
	}
	sz = sizeof(buf);
	r = GetNetworkParams((PFIXED_INFO) buf, &sz);
	P("GetNetworkParams = %lu", r);
	if (!r)
	{
		PFIXED_INFO f = (PFIXED_INFO) buf;
		P("  host \"%s\" domain \"%s\" dns \"%s\" node %u", f->HostName, f->DomainName, f->DnsServerList.IpAddress.String,
				f->NodeType);
	}
	P("END");
	fclose(g);
	return 0;
}
