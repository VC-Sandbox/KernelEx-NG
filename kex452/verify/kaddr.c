/*
 *  kaddr - KernelEx's getaddrinfo/getnameinfo fallback (apilibs/kexbasen/ws2_32/addinfo.c, compiled in here)
 *  against the getaddrinfo/getnameinfo the program imports from WS2_32 - on Windows 98 with stock KernelEx 4.5.2
 *  those are the release's own (GPL v2): the same inputs through both, every result printed and each pair
 *  compared. Output kaddr.log in the EXE's folder. Build (no SSE, Windows 4.0):
 *    i686-w64-mingw32-gcc -O1 -march=i586 -mno-sse -Wl,--subsystem,console:4.0 -o kaddr.exe kaddr.c -lws2_32
 */
#include "../apilibs/kexbasen/ws2_32/addinfo.c"

static FILE* g;
static int same, diff;
#define P(...) do { fprintf(g, __VA_ARGS__); fflush(g); } while (0)

static void show_ai(char* out, int r, struct addrinfo* ai)
{
	sprintf(out, "r=%d", r);
	for ( ; ai ; ai = ai->ai_next)
	{
		struct sockaddr_in* sin = (struct sockaddr_in*) ai->ai_addr;
		sprintf(out + strlen(out), " [f%x fam%d st%d pr%d len%u canon=%s %s:%u]", ai->ai_flags, ai->ai_family,
				ai->ai_socktype, ai->ai_protocol, (unsigned) ai->ai_addrlen, ai->ai_canonname ? ai->ai_canonname : "-",
				sin ? inet_ntoa(sin->sin_addr) : "-", sin ? ntohs(sin->sin_port) : 0);
	}
}

static void t_gai(const char* node, const char* serv, const struct addrinfo* hints, const char* what)
{
	static char a[4096], b[4096];
	struct addrinfo* r1 = (struct addrinfo*) 1;
	struct addrinfo* r2 = (struct addrinfo*) 1;
	int e1 = getaddrinfo(node, serv, hints, &r1);
	int e2 = legacy_getaddrinfo(node, serv, hints, &r2);
	show_ai(a, e1, r1);
	show_ai(b, e2, r2);
	if (!strcmp(a, b))
		{ same++; P("SAME gai(%s, %s, %s): %s\n", node ? node : "NULL", serv ? serv : "NULL", what, a); }
	else
		{ diff++; P("DIFF gai(%s, %s, %s):\n  ref  %s\n  ours %s\n", node ? node : "NULL", serv ? serv : "NULL", what, a, b); }
	if (!e1 && r1)
		freeaddrinfo(r1);
	if (!e2 && r2)
		legacy_freeaddrinfo(r2);
}

static void t_gni(const char* ip, int port, int salen, int fam, int flags, int hl, int sl, const char* what)
{
	struct sockaddr_in sin;
	char h1[256] = "~", s1[256] = "~", h2[256] = "~", s2[256] = "~", a[700], b[700];
	int e1, e2;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = (short) fam;
	sin.sin_port = htons((u_short) port);
	sin.sin_addr.s_addr = inet_addr(ip);
	e1 = getnameinfo((struct sockaddr*) &sin, salen, hl < 0 ? NULL : h1, hl < 0 ? 0 : hl,
			sl < 0 ? NULL : s1, sl < 0 ? 0 : sl, flags);
	e2 = legacy_getnameinfo((struct sockaddr*) &sin, salen, hl < 0 ? NULL : h2, hl < 0 ? 0 : hl, sl < 0 ? NULL : s2,
			sl < 0 ? 0 : sl, flags);
	sprintf(a, "r=%d host '%s' serv '%s'", e1, h1, s1);
	sprintf(b, "r=%d host '%s' serv '%s'", e2, h2, s2);
	if (!strcmp(a, b))
		{ same++; P("SAME gni(%s:%d len %d fam %d flags %x hl %d sl %d %s): %s\n", ip, port, salen, fam, flags, hl, sl, what, a); }
	else
		{ diff++; P("DIFF gni(%s:%d len %d fam %d flags %x hl %d sl %d %s):\n  ref  %s\n  ours %s\n", ip, port, salen, fam,
				flags, hl, sl, what, a, b); }
}

int main(void)
{
	static const char* nodes[] = { NULL, "127.0.0.1", "10.0.2.15", "1.2", "255.255.255.255", "0x7f.0.0.1", "", "HOST",
			"localhost" };
	static const char* servs[] = { NULL, "80", "http", "ftp", "domain", "bogus", "", "65536", "21x", "8080abc",
			"0x15", "21 ", " 21", "-1", "+21", "4294967297", "1.5", "00x", "65537x" };
	static const struct { int flags, family, socktype, protocol, addrlen; const char* what; } h[] = {
		{ 0, 0, 0, 0, 0, "hints 0" }, { AI_PASSIVE, 0, 0, 0, 0, "passive" }, { AI_CANONNAME, 0, 0, 0, 0, "canon" },
		{ AI_NUMERICHOST, 0, 0, 0, 0, "numerichost" }, { 0, PF_INET, SOCK_STREAM, IPPROTO_TCP, 0, "inet/stream/tcp" },
		{ 0, 0, SOCK_DGRAM, 0, 0, "dgram" }, { 0, 0, SOCK_RAW, 0, 0, "raw" }, { 0, 23, 0, 0, 0, "family 23" },
		{ 0x100, 0, 0, 0, 0, "flags 0x100" }, { 0, 0, 0, 0, 16, "addrlen 16" },
		{ AI_CANONNAME | AI_PASSIVE, 0, SOCK_DGRAM, 17, 0, "canon+passive dgram udp" } };
	char log[MAX_PATH], host[256], *p;
	WSADATA wd;
	int i, j, k;
	GetModuleFileNameA(NULL, log, sizeof(log));
	p = strrchr(log, '\\');
	strcpy(p + 1, "kaddr.log");
	g = fopen(log, "w");
	if (WSAStartup(MAKEWORD(2, 0), &wd))
	{
		P("WSAStartup failed\n");
		return 1;
	}
	gethostname(host, sizeof(host));
	nodes[7] = host;
	for (i = 0 ; i < (int) (sizeof(nodes) / sizeof(nodes[0])) ; i++)
		for (j = 0 ; j < (int) (sizeof(servs) / sizeof(servs[0])) ; j++)
		{
			t_gai(nodes[i], servs[j], NULL, "no hints");
			for (k = 0 ; k < (int) (sizeof(h) / sizeof(h[0])) ; k++)
			{
				struct addrinfo hi;
				if ((i >= 6 && j > 1 && k > 2) || (j > 8 && k > 6))
					break;                        /* (name lookups take time) */
				memset(&hi, 0, sizeof(hi));
				hi.ai_flags = h[k].flags;
				hi.ai_family = h[k].family;
				hi.ai_socktype = h[k].socktype;
				hi.ai_protocol = h[k].protocol;
				hi.ai_addrlen = h[k].addrlen;
				t_gai(nodes[i], servs[j], &hi, h[k].what);
			}
		}
	{
		static const char* ips[] = { "127.0.0.1", "10.0.2.15", "1.2.3.4" };
		static const int ports[] = { 80, 53, 9999 };
		static const int fl[] = { 0, NI_NUMERICHOST, NI_NUMERICSERV, NI_NOFQDN, NI_NAMEREQD, NI_DGRAM,
				NI_NUMERICHOST | NI_NUMERICSERV, NI_NOFQDN | NI_NUMERICHOST };
		for (i = 0 ; i < 3 ; i++)
			for (k = 0 ; k < (int) (sizeof(fl) / sizeof(fl[0])) ; k++)
			{
				t_gni(ips[i], ports[i], 16, AF_INET, fl[k], 256, 256, "");
				t_gni(ips[i], ports[i], 16, AF_INET, fl[k], 3, 3, "small");
				t_gni(ips[i], ports[i], 16, AF_INET, fl[k], -1, 256, "no host");
				t_gni(ips[i], ports[i], 16, AF_INET, fl[k], 256, -1, "no serv");
			}
		t_gni("127.0.0.1", 80, 8, AF_INET, 0, 256, 256, "short salen");
		t_gni("127.0.0.1", 80, 20, AF_INET, 0, 256, 256, "long salen");
		t_gni("127.0.0.1", 80, 16, 23, 0, 256, 256, "family 23");
		t_gni("127.0.0.1", 80, 16, AF_INET, 0, -1, -1, "nothing asked");
	}
	P("RESULT %d same, %d different\n", same, diff);
	fclose(g);
	return 0;
}
