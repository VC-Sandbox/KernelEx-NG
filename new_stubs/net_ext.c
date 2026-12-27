/*
 * net_ext.c - KernelEx-NG build 128: GetAdaptersAddresses (and if_indextoname / if_nametoindex) on Windows 98.
 *
 * Why. kexnt answered GetAdaptersAddresses with ERROR_NO_DATA (build 30 stub). Chromium's WebRTC (network manager)
 * and net::GetNetworkList build their list of local networks from it: with none, a peer connection has no local
 * address to gather ICE candidates from, so it never connects - Discord voice stayed at "RTC Connecting" (build 127
 * user report). Chrome's DNS config reader also reads its name servers from here ("Failed to read DnsConfig").
 *
 * What. Windows 98 SE's IPHLPAPI.DLL has GetAdaptersInfo (IPv4 adapters with addresses, masks, gateways, MAC) and
 * GetNetworkParams (DNS servers). Each adapter that has an address becomes one IP_ADAPTER_ADDRESSES (Vista layout,
 * the caller's SDK decides how much it reads; Length tells it) with its unicast addresses (prefix length from the
 * mask), gateways (GAA_FLAG_INCLUDE_GATEWAYS) and DNS servers, status Up, IPv4 enabled. IPv6 (AF_INET6): no data,
 * as on a machine without IPv6. The loopback interface is not listed (Windows 98 has none in GetAdaptersInfo).
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include "kexnt_common.h"

typedef DWORD (WINAPI *T_GAI)(PIP_ADAPTER_INFO, PULONG);
typedef DWORD (WINAPI *T_GNP)(PFIXED_INFO, PULONG);

static ULONG a4(const char *s)                /* dotted quad -> network order; 0 if not one */
{
    ULONG v = 0, part = 0; int dots = 0, digits = 0;
    for (;; s++) {
        if (*s >= '0' && *s <= '9') { part = part * 10 + (*s - '0'); digits++; if (part > 255) return 0; }
        else if (*s == '.' || !*s) {
            if (!digits) return 0;
            v |= part << (8 * dots); part = 0; digits = 0;
            if (!*s) break;
            if (++dots > 3) return 0;
        } else return 0;
    }
    return dots == 3 ? v : 0;
}
static UINT8 prefix_len(ULONG mask_net)
{
    ULONG m = ((mask_net & 0xFF) << 24) | ((mask_net & 0xFF00) << 8) | ((mask_net >> 8) & 0xFF00) | (mask_net >> 24);
    UINT8 n = 0;
    while (m & 0x80000000UL) { n++; m <<= 1; }
    return n;
}
/* a bump allocator over the caller's buffer (or a counting pass with no buffer) */
typedef struct { BYTE *p; ULONG used, cap; } BUMP;
static void *take(BUMP *b, ULONG n)
{
    void *r = NULL;
    b->used = (b->used + 7) & ~7UL;
    if (b->p && b->used + n <= b->cap) { r = b->p + b->used; ZeroMemory(r, n); }
    b->used += n;
    return r;
}
static WCHAR *wdup(BUMP *b, const char *s)
{
    int n = MultiByteToWideChar(CP_ACP, 0, s, -1, NULL, 0); WCHAR *w;
    if (n <= 0) n = 1;
    w = (WCHAR *)take(b, n * sizeof(WCHAR));
    if (w) { if (!MultiByteToWideChar(CP_ACP, 0, s, -1, w, n)) w[0] = 0; }
    return w;
}
static SOCKADDR *sa4(BUMP *b, ULONG addr)
{
    struct sockaddr_in *s = (struct sockaddr_in *)take(b, sizeof(*s));
    if (s) { s->sin_family = AF_INET; s->sin_addr.s_addr = addr; }
    return (SOCKADDR *)s;
}

/* one pass: count (b->p NULL) or fill */
static ULONG build(BUMP *b, IP_ADAPTER_INFO *ai, FIXED_INFO *fi, ULONG flags)
{
    IP_ADAPTER_ADDRESSES *first = NULL, *prev = NULL; ULONG n = 0;
    for (; ai; ai = ai->Next) {
        IP_ADAPTER_ADDRESSES *a; IP_ADDR_STRING *ip; ULONG addr0 = a4(ai->IpAddressList.IpAddress.String);
        if (!addr0) continue;                                   /* no address (cable unplugged / DHCP pending) */
        a = (IP_ADAPTER_ADDRESSES *)take(b, sizeof(IP_ADAPTER_ADDRESSES));
        {   /* build 207: taken in the counting pass too (before, only when filling - the size from the counting pass came
             * out short by the name and the DHCP server address of every adapter, and with several adapters the last
             * one lost its addresses: a real laptop with PPP, Bluetooth, Ethernet and Wi-Fi adapters) */
            char *nm = (char *)take(b, lstrlenA(ai->AdapterName) + 1); ULONG d = ai->DhcpEnabled ? a4(ai->DhcpServer.IpAddress.String) : 0;
            SOCKADDR *ds = d ? sa4(b, d) : NULL;
            if (nm) lstrcpyA(nm, ai->AdapterName);
            if (a) { a->AdapterName = nm; if (ds) { a->Dhcpv4Server.lpSockaddr = ds; a->Dhcpv4Server.iSockaddrLength = sizeof(struct sockaddr_in); } }
        }
        if (a) {
            ULONG k;
            a->Length = sizeof(IP_ADAPTER_ADDRESSES); a->IfIndex = ai->Index;
            for (k = 0; k < ai->AddressLength && k < MAX_ADAPTER_ADDRESS_LENGTH; k++) a->PhysicalAddress[k] = ai->Address[k];
            a->PhysicalAddressLength = ai->AddressLength > 8 ? 8 : ai->AddressLength;
            a->Flags = IP_ADAPTER_IPV4_ENABLED | (ai->DhcpEnabled ? IP_ADAPTER_DHCP_ENABLED : 0);
            a->Mtu = 1500;
            a->IfType = ai->Type == MIB_IF_TYPE_PPP ? IF_TYPE_PPP : ai->Type == MIB_IF_TYPE_LOOPBACK ? IF_TYPE_SOFTWARE_LOOPBACK : IF_TYPE_ETHERNET_CSMACD;
            a->OperStatus = IfOperStatusUp;
            a->TransmitLinkSpeed = a->ReceiveLinkSpeed = 100000000ULL;
            a->Ipv4Metric = 20;
            a->Luid.Info.NetLuidIndex = ai->Index; a->Luid.Info.IfType = a->IfType;
            a->ConnectionType = NET_IF_CONNECTION_DEDICATED;
            a->TunnelType = TUNNEL_TYPE_NONE;
        }
        {   WCHAR *dsfx = (WCHAR *)take(b, sizeof(WCHAR)), *desc, *fr;
            desc = wdup(b, ai->Description);
            fr = wdup(b, ai->Description);
            if (a) { a->DnsSuffix = dsfx; a->Description = desc; a->FriendlyName = fr; } }
        if (!(flags & GAA_FLAG_SKIP_UNICAST)) {
            IP_ADAPTER_UNICAST_ADDRESS *pu = NULL;
            for (ip = &ai->IpAddressList; ip; ip = ip->Next) {
                ULONG ad = a4(ip->IpAddress.String); IP_ADAPTER_UNICAST_ADDRESS *u;
                if (!ad) continue;
                u = (IP_ADAPTER_UNICAST_ADDRESS *)take(b, sizeof(IP_ADAPTER_UNICAST_ADDRESS));
                {   SOCKADDR *s = sa4(b, ad);
                    if (u) {
                        u->Length = sizeof(*u); u->Flags = 0;
                        u->Address.lpSockaddr = s; u->Address.iSockaddrLength = sizeof(struct sockaddr_in);
                        u->PrefixOrigin = ai->DhcpEnabled ? IpPrefixOriginDhcp : IpPrefixOriginManual;
                        u->SuffixOrigin = ai->DhcpEnabled ? IpSuffixOriginDhcp : IpSuffixOriginManual;
                        u->DadState = IpDadStatePreferred;
                        u->ValidLifetime = u->PreferredLifetime = u->LeaseLifetime = 0xFFFFFFFFUL;
                        u->OnLinkPrefixLength = prefix_len(a4(ip->IpMask.String));
                        if (pu) pu->Next = u; else if (a) a->FirstUnicastAddress = u;
                        pu = u;
                    } }
            }
        }
        if (flags & GAA_FLAG_INCLUDE_GATEWAYS) {
            IP_ADAPTER_GATEWAY_ADDRESS_LH *pg = NULL;
            for (ip = &ai->GatewayList; ip; ip = ip->Next) {
                ULONG ad = a4(ip->IpAddress.String); IP_ADAPTER_GATEWAY_ADDRESS_LH *g;
                if (!ad) continue;
                g = (IP_ADAPTER_GATEWAY_ADDRESS_LH *)take(b, sizeof(*g));
                {   SOCKADDR *s = sa4(b, ad);
                    if (g) { g->Length = sizeof(*g); g->Address.lpSockaddr = s; g->Address.iSockaddrLength = sizeof(struct sockaddr_in);
                             if (pg) pg->Next = g; else if (a) a->FirstGatewayAddress = g; pg = g; } }
            }
        }
        if (!(flags & GAA_FLAG_SKIP_DNS_SERVER) && fi) {
            IP_ADAPTER_DNS_SERVER_ADDRESS *pd = NULL;
            for (ip = &fi->DnsServerList; ip; ip = ip->Next) {
                ULONG ad = a4(ip->IpAddress.String); IP_ADAPTER_DNS_SERVER_ADDRESS *d;
                if (!ad) continue;
                d = (IP_ADAPTER_DNS_SERVER_ADDRESS *)take(b, sizeof(*d));
                {   SOCKADDR *s = sa4(b, ad);
                    if (d) { d->Length = sizeof(*d); d->Address.lpSockaddr = s; d->Address.iSockaddrLength = sizeof(struct sockaddr_in);
                             if (pd) pd->Next = d; else if (a) a->FirstDnsServerAddress = d; pd = d; } }
            }
        }
        if (a) { if (prev) prev->Next = a; else first = a; prev = a; }
        n++;
    }
    (void)first;
    return n;
}

static ULONG get_info(IP_ADAPTER_INFO **ai, FIXED_INFO **fi)
{
    T_GAI gai = (T_GAI)(void *)kex_sysproc("IPHLPAPI.DLL", "GetAdaptersInfo");
    T_GNP gnp = (T_GNP)(void *)kex_sysproc("IPHLPAPI.DLL", "GetNetworkParams");
    ULONG sz = 0, r;
    *ai = NULL; *fi = NULL;
    if (!gai) return ERROR_NOT_SUPPORTED;
    r = gai(NULL, &sz);
    if (r != ERROR_BUFFER_OVERFLOW || !sz) return r == ERROR_SUCCESS ? ERROR_NO_DATA : r;
    if (!(*ai = (IP_ADAPTER_INFO *)HeapAlloc(GetProcessHeap(), 0, sz + 64))) return ERROR_NOT_ENOUGH_MEMORY;
    if ((r = gai(*ai, &sz)) != ERROR_SUCCESS) { HeapFree(GetProcessHeap(), 0, *ai); *ai = NULL; return r; }
    if (gnp) {
        ULONG fs = 0;
        if (gnp(NULL, &fs) == ERROR_BUFFER_OVERFLOW && fs && (*fi = (FIXED_INFO *)HeapAlloc(GetProcessHeap(), 0, fs + 64)) != NULL &&
            gnp(*fi, &fs) != ERROR_SUCCESS) { HeapFree(GetProcessHeap(), 0, *fi); *fi = NULL; }
    }
    return ERROR_SUCCESS;
}

void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
ULONG KEXAPI kex_GetAdaptersAddresses(ULONG fam, ULONG flags, PVOID res, PVOID addrs, PULONG size)
{
    IP_ADAPTER_INFO *ai; FIXED_INFO *fi; BUMP b; ULONG r, n;
    (void)res;
    if (!size) return ERROR_INVALID_PARAMETER;
    if (fam != AF_UNSPEC && fam != AF_INET) return fam == AF_INET6 ? ERROR_NO_DATA : ERROR_INVALID_PARAMETER;
    if ((r = get_info(&ai, &fi)) != ERROR_SUCCESS) return r;
    b.p = NULL; b.used = 0; b.cap = 0;
    n = build(&b, ai, fi, flags);
    if (!n) r = ERROR_NO_DATA;
    else if (!addrs || *size < b.used) { *size = b.used; r = ERROR_BUFFER_OVERFLOW; }
    else {
        b.p = (BYTE *)addrs; b.cap = *size; b.used = 0;
        build(&b, ai, fi, flags);
        r = ERROR_SUCCESS;
    }
    {   static LONG k; if (InterlockedIncrement(&k) <= 3)
            kex_crashnote("GetAdaptersAddresses from Windows 98's GetAdaptersInfo (family, flags, adapters, result)", fam, flags, n, r); }
    if (ai) HeapFree(GetProcessHeap(), 0, ai);
    if (fi) HeapFree(GetProcessHeap(), 0, fi);
    return r;
}

/* build 217: GetIfTable / GetIfEntry. Windows 98 gives dwOperStatus as MIB-II numbers it (1 up, 2 down; measured: 1 for every
 * adapter), Windows NT as its own list: 0 not operational, 2 disconnected, 4 connected, 5 operational. Outlook 2010 looks for
 * 4 or 5 and said "Network Connection Not Available" in the new-account wizard with the network working (OLMAPI32 408a693b). An adapter
 * that is up counts as operational when it has an address (the dial-up adapter is always "up" on Windows 98). For every program kexnt
 * runs as modern: Windows 2000 and XP have NT's numbers already. A Windows 98 program gets Windows 98's. */
int kex_peb_active(void);
static DWORD oper_nt(DWORD idx, DWORD type, DWORD v)
{
    typedef DWORD (WINAPI *T_GIAT)(MIB_IPADDRTABLE *, ULONG *, BOOL);
    T_GIAT f; ULONG n = 0; MIB_IPADDRTABLE *t; DWORD i, r = 2;                        /* MIB_IF_OPER_STATUS_DISCONNECTED */
    if (v != 1) return v == 2 ? 0 : v;
    if (type == 24) return 5;                                                         /* loopback */
    if (!(f = (T_GIAT)(void *)kex_sysproc("IPHLPAPI.DLL", "GetIpAddrTable"))) return 5;
    if (f(NULL, &n, FALSE) != ERROR_INSUFFICIENT_BUFFER || !(t = (MIB_IPADDRTABLE *)HeapAlloc(GetProcessHeap(), 0, n + 256))) return 5;
    n += 256;
    if (f(t, &n, FALSE)) r = 5;
    else for (i = 0; i < t->dwNumEntries; i++) if (t->table[i].dwIndex == idx && t->table[i].dwAddr) { r = 5; break; }
    HeapFree(GetProcessHeap(), 0, t);
    return r;
}
DWORD KEXAPI kex_GetIfTable(MIB_IFTABLE *t, ULONG *size, BOOL order)
{
    typedef DWORD (WINAPI *T_GIT)(MIB_IFTABLE *, ULONG *, BOOL); static T_GIT f; DWORD r, i;
    if (!f && !(f = (T_GIT)(void *)kex_sysproc("IPHLPAPI.DLL", "GetIfTable"))) return ERROR_NOT_SUPPORTED;
    r = f(t, size, order);
    if (r == ERROR_SUCCESS && t && kex_peb_active())
        for (i = 0; i < t->dwNumEntries; i++) t->table[i].dwOperStatus = oper_nt(t->table[i].dwIndex, t->table[i].dwType, t->table[i].dwOperStatus);
    return r;
}
DWORD KEXAPI kex_GetIfEntry(MIB_IFROW *e)
{
    typedef DWORD (WINAPI *T_GIE)(MIB_IFROW *); static T_GIE f; DWORD r;
    if (!f && !(f = (T_GIE)(void *)kex_sysproc("IPHLPAPI.DLL", "GetIfEntry"))) return ERROR_NOT_SUPPORTED;
    r = f(e);
    if (r == ERROR_SUCCESS && e && kex_peb_active()) e->dwOperStatus = oper_nt(e->dwIndex, e->dwType, e->dwOperStatus);
    return r;
}

/* build 217: GetBestInterfaceEx (Vista) through Windows 98's GetBestInterface; build 189 answered "not supported". Outlook 2010 asks
 * for the way to 0.0.0.0 before it connects to an Exchange server, and said "Your network adapter does not have a default
 * gateway" (OLMAPI32 40887769). IPv6 does not exist on Windows 98. */
DWORD KEXAPI kex_GetBestInterfaceEx(struct sockaddr *dest, DWORD *index)
{
    typedef DWORD (WINAPI *T_GBI)(DWORD, DWORD *); static T_GBI f;
    if (!dest || !index) return ERROR_INVALID_PARAMETER;
    *index = 0;
    if (dest->sa_family != AF_INET) return ERROR_NOT_SUPPORTED;
    if (!f && !(f = (T_GBI)(void *)kex_sysproc("IPHLPAPI.DLL", "GetBestInterface"))) return ERROR_NOT_SUPPORTED;
    return f(((struct sockaddr_in *)dest)->sin_addr.s_addr, index);
}

/* the adapter's name for an index and back (names as GetAdaptersInfo has them) */
PCHAR KEXAPI kex_if_indextoname(ULONG idx, PCHAR name)
{
    IP_ADAPTER_INFO *ai, *p; FIXED_INFO *fi; PCHAR r = NULL;
    if (!name || get_info(&ai, &fi) != ERROR_SUCCESS) return NULL;
    for (p = ai; p; p = p->Next) if (p->Index == idx) { lstrcpynA(name, p->AdapterName, 256); r = name; break; }
    if (ai) HeapFree(GetProcessHeap(), 0, ai);
    if (fi) HeapFree(GetProcessHeap(), 0, fi);
    return r;
}
ULONG KEXAPI kex_if_nametoindex(PCSTR name)
{
    IP_ADAPTER_INFO *ai, *p; FIXED_INFO *fi; ULONG r = 0;
    if (!name || get_info(&ai, &fi) != ERROR_SUCCESS) return 0;
    for (p = ai; p; p = p->Next) if (!lstrcmpiA(p->AdapterName, name)) { r = p->Index; break; }
    if (ai) HeapFree(GetProcessHeap(), 0, ai);
    if (fi) HeapFree(GetProcessHeap(), 0, fi);
    return r;
}

/* build 183: interface LUID <-> index / name / GUID (Vista), as GetAdaptersAddresses above numbers them: NetLuidIndex =
 * the Windows 98 adapter index, IfType from the adapter type. Names are NT's "<type>_<index>" form. Qt 5's network
 * module (Qt5Network.dll, Prism Launcher 7.2 Legacy) imports all five, so the DLL could not load at all. */
static int if_find(ULONG idx, ULONG *type)
{
    IP_ADAPTER_INFO *ai, *p; FIXED_INFO *fi; int r = 0;
    if (get_info(&ai, &fi) != ERROR_SUCCESS) return 0;
    for (p = ai; p; p = p->Next) if (p->Index == idx) {
        if (type) *type = p->Type == MIB_IF_TYPE_PPP ? IF_TYPE_PPP : p->Type == MIB_IF_TYPE_LOOPBACK ? IF_TYPE_SOFTWARE_LOOPBACK : IF_TYPE_ETHERNET_CSMACD;
        r = 1; break;
    }
    if (ai) HeapFree(GetProcessHeap(), 0, ai);
    if (fi) HeapFree(GetProcessHeap(), 0, fi);
    return r;
}
static const char *if_typename(ULONG t) { return t == IF_TYPE_PPP ? "ppp" : t == IF_TYPE_SOFTWARE_LOOPBACK ? "loopback" : "ethernet"; }
DWORD KEXAPI kex_ConvertInterfaceIndexToLuid(ULONG idx, NET_LUID *luid)
{
    ULONG t;
    if (!luid) return ERROR_INVALID_PARAMETER;
    luid->Value = 0;
    if (!if_find(idx, &t)) return ERROR_FILE_NOT_FOUND;
    luid->Info.NetLuidIndex = idx; luid->Info.IfType = t;
    return NO_ERROR;
}
DWORD KEXAPI kex_ConvertInterfaceLuidToIndex(const NET_LUID *luid, ULONG *idx)
{
    if (!luid || !idx) return ERROR_INVALID_PARAMETER;
    *idx = 0;
    if (!if_find((ULONG)luid->Info.NetLuidIndex, NULL)) return ERROR_FILE_NOT_FOUND;
    *idx = (ULONG)luid->Info.NetLuidIndex;
    return NO_ERROR;
}
DWORD KEXAPI kex_ConvertInterfaceLuidToNameW(const NET_LUID *luid, PWSTR name, SIZE_T len)
{
    char a[64], d[12]; int n, i, k = 0; ULONG v;
    if (!luid || !name) return ERROR_INVALID_PARAMETER;
    v = (ULONG)luid->Info.NetLuidIndex;
    lstrcpyA(a, if_typename((ULONG)luid->Info.IfType)); lstrcatA(a, "_");   /* no wsprintfA: kexnt imports no USER32 */
    do { d[k++] = (char)('0' + v % 10); v /= 10; } while (v);
    n = lstrlenA(a); while (k) a[n++] = d[--k]; a[n] = 0;
    if ((SIZE_T)n + 1 > len) return ERROR_NOT_ENOUGH_MEMORY;
    for (i = 0; i <= n; i++) name[i] = (WCHAR)(BYTE)a[i];
    return NO_ERROR;
}
DWORD KEXAPI kex_ConvertInterfaceNameToLuidW(PCWSTR name, NET_LUID *luid)
{
    static const char *const types[3] = { "ethernet_", "loopback_", "ppp_" };
    static const ULONG tv[3] = { IF_TYPE_ETHERNET_CSMACD, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_PPP };
    int k, i; ULONG idx = 0;
    if (!name || !luid) return ERROR_INVALID_PARAMETER;
    luid->Value = 0;
    for (k = 0; k < 3; k++) {
        for (i = 0; types[k][i] && (char)name[i] == types[k][i]; i++) ;
        if (types[k][i]) continue;
        if (name[i] < '0' || name[i] > '9') break;
        for (; name[i] >= '0' && name[i] <= '9'; i++) idx = idx * 10 + (name[i] - '0');
        if (name[i] || !if_find(idx, NULL)) break;
        luid->Info.NetLuidIndex = idx; luid->Info.IfType = tv[k];
        return NO_ERROR;
    }
    return ERROR_INVALID_NAME;
}
DWORD KEXAPI kex_ConvertInterfaceLuidToGuid(const NET_LUID *luid, GUID *g)
{
    if (!luid || !g) return ERROR_INVALID_PARAMETER;
    if (!if_find((ULONG)luid->Info.NetLuidIndex, NULL)) return ERROR_FILE_NOT_FOUND;
    ZeroMemory(g, sizeof(*g));                                   /* a stable GUID per interface (Wine does the same) */
    g->Data1 = (ULONG)luid->Info.NetLuidIndex; g->Data2 = (WORD)luid->Info.IfType; g->Data4[7] = 0x98;
    return NO_ERROR;
}
DWORD KEXAPI kex_ConvertInterfaceGuidToLuid(const GUID *g, NET_LUID *luid)      /* the GUIDs above */
{
    GUID t; DWORD r;
    if (!g || !luid) return ERROR_INVALID_PARAMETER;
    if ((r = kex_ConvertInterfaceIndexToLuid(g->Data1, luid)) == NO_ERROR && (kex_ConvertInterfaceLuidToGuid(luid, &t) || memcmp(&t, g, sizeof(t)))) { luid->Value = 0; r = ERROR_FILE_NOT_FOUND; }
    return r;
}
