/*
 *  KernelEx
 *  Copyright (C) 2010, Xeno86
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

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/*
 * getaddrinfo/getnameinfo for Windows 9x, whose WinSock has neither: IPv4 only, on top of gethostbyname,
 * gethostbyaddr, getservbyname and getservbyport. Written here instead of linking the import library's wspiapi
 * copy (built for i686: CMOV, which 486/Pentium/K6 CPUs lack), and made to answer exactly as KernelEx 4.5.2's
 * release does on Windows 98 (verify/kaddr.c compares the two): socket types and flags are not checked; a
 * service is a number (spaces, sign, wrapping as strtoul) or a getservbyname name, and a name that is neither but
 * starts with digits gives that number as the port, unswapped, as UDP unless a type was asked for.
 */

/* strtoul's base-10 number (leading white space, a sign, wrapping); *end after it */
static unsigned long parse_ul(const char* s, const char** end)
{
	unsigned long v = 0;
	int neg = 0;
	const char* p = s;
	while (*p == ' ' || (*p >= '\t' && *p <= '\r'))
		p++;
	if (*p == '+' || *p == '-')
		neg = *p++ == '-';
	if (*p < '0' || *p > '9')
	{
		*end = s;
		return 0;
	}
	while (*p >= '0' && *p <= '9')
		v = v * 10 + (*p++ - '0');
	*end = p;
	return neg ? (unsigned long) -(long) v : v;
}

static struct addrinfo* new_ai(int socktype, int protocol, u_short port, u_long addr)
{
	struct addrinfo* ai = (struct addrinfo*) calloc(1, sizeof(struct addrinfo));
	struct sockaddr_in* sin = (struct sockaddr_in*) calloc(1, sizeof(struct sockaddr_in));
	if (!ai || !sin)
	{
		free(ai);
		free(sin);
		return NULL;
	}
	ai->ai_family = PF_INET;
	ai->ai_socktype = socktype;
	ai->ai_protocol = protocol;
	ai->ai_addrlen = sizeof(struct sockaddr_in);
	ai->ai_addr = (struct sockaddr*) sin;
	sin->sin_family = AF_INET;
	sin->sin_port = port;
	sin->sin_addr.s_addr = addr;
	return ai;
}

static char* dup_str(const char* s)
{
	char* d = (char*) malloc(strlen(s) + 1);
	if (d)
		strcpy(d, s);
	return d;
}

static void legacy_freeaddrinfo(struct addrinfo* ai)
{
	while (ai)
	{
		struct addrinfo* next = ai->ai_next;
		free(ai->ai_canonname);
		free(ai->ai_addr);
		free(ai);
		ai = next;
	}
}

/* a dotted quad with all four parts (inet_addr alone also takes "1.2" and the like) */
static int parse_v4(const char* s, u_long* addr)
{
	int dots = 0;
	const char* p;
	u_long a;
	for (p = s ; *p ; p++)
		if (*p == '.')
			dots++;
	if (dots != 3)
		return 0;
	a = inet_addr(s);
	if (a == INADDR_NONE)
		return 0;
	*addr = a;
	return 1;
}

static int wsa_to_eai(int e)
{
	switch (e)
	{
	case WSAHOST_NOT_FOUND: return EAI_NONAME;
	case WSATRY_AGAIN: return EAI_AGAIN;
	case WSANO_RECOVERY: return EAI_FAIL;
	case WSANO_DATA: return EAI_NODATA;
	}
	return EAI_NONAME;
}

/* a host name: every address gethostbyname gives, in its order (an alias chain is followed up to 16 names) */
static int lookup(const char* name, int socktype, int protocol, u_short port, int canon, struct addrinfo** res)
{
	char cur[NI_MAXHOST], alias[NI_MAXHOST];
	int tries;
	*res = NULL;
	strncpy(cur, name, sizeof(cur) - 1);
	cur[sizeof(cur) - 1] = 0;
	for (tries = 0 ; tries < 16 ; tries++)
	{
		struct hostent* h = gethostbyname(cur);
		struct addrinfo** tail = res;
		char** a;
		if (!h)
			return wsa_to_eai(WSAGetLastError());
		alias[0] = 0;
		if (h->h_name)
		{
			strncpy(alias, h->h_name, sizeof(alias) - 1);
			alias[sizeof(alias) - 1] = 0;
		}
		if (h->h_addrtype == AF_INET && h->h_length == 4)
			for (a = h->h_addr_list ; *a ; a++)
			{
				*tail = new_ai(socktype, protocol, port, *(u_long*) *a);
				if (!*tail)
					return EAI_MEMORY;
				tail = &(*tail)->ai_next;
			}
		if (*res)
		{
			if (canon)
			{
				(*res)->ai_canonname = dup_str(alias);
				if (!(*res)->ai_canonname)
					return EAI_MEMORY;
			}
			return 0;
		}
		/* no addresses: try the name it is an alias of */
		if (!alias[0] || !strcmp(alias, cur))
			return EAI_NONAME;
		strcpy(cur, alias);
	}
	return EAI_FAIL;
}

static int legacy_getaddrinfo(const char* node, const char* service, const struct addrinfo* hints,
		struct addrinfo** res)
{
	int flags = 0, socktype = 0, protocol = 0, clone = 0, err = 0;
	u_short port = 0, tcp_port = 0, udp_port = 0;
	u_long addr;
	if (res)
		*res = NULL;
	if (!node && !service)
		return EAI_NONAME;
	if (hints)
	{
		if (hints->ai_addrlen || hints->ai_canonname || hints->ai_addr || hints->ai_next)
			return EAI_FAIL;
		flags = hints->ai_flags;
		if ((flags & AI_CANONNAME) && !node)
			return EAI_BADFLAGS;
		if (hints->ai_family != PF_UNSPEC && hints->ai_family != PF_INET)
			return EAI_FAMILY;
		socktype = hints->ai_socktype;
		protocol = hints->ai_protocol;
	}
	if (service)
	{
		const char* end;
		unsigned long n = parse_ul(service, &end);
		if (!*end)
		{
			port = tcp_port = udp_port = htons((u_short) n);
			if (!socktype)
			{
				clone = 1;
				socktype = SOCK_STREAM;
			}
		}
		else
		{
			struct servent* se;
			if (!socktype || socktype == SOCK_DGRAM)
			{
				se = getservbyname(service, "udp");
				if (se)
					port = udp_port = se->s_port;
			}
			if (!socktype || socktype == SOCK_STREAM)
			{
				se = getservbyname(service, "tcp");
				if (se)
					port = tcp_port = se->s_port;
			}
			if (!port && (u_short) n)
				port = udp_port = (u_short) n;   /* (the 4.5.2 release's answer for "21x": port 21 unswapped) */
			if (!port)
				return socktype ? EAI_SERVICE : EAI_NONAME;
			if (!socktype)
			{
				socktype = tcp_port ? SOCK_STREAM : SOCK_DGRAM;
				clone = tcp_port && udp_port;
			}
		}
	}
	if (!res)
		return EAI_FAIL;
	if (!node || parse_v4(node, &addr))
	{
		if (!node)
			addr = htonl((flags & AI_PASSIVE) ? INADDR_ANY : INADDR_LOOPBACK);
		*res = new_ai(socktype, protocol, port, addr);
		if (!*res)
			err = EAI_MEMORY;
		else if (node)
		{
			(*res)->ai_flags |= AI_NUMERICHOST;
			if (flags & AI_CANONNAME)
			{
				struct in_addr in;
				in.s_addr = addr;
				(*res)->ai_canonname = dup_str(inet_ntoa(in));
				if (!(*res)->ai_canonname)
					err = EAI_MEMORY;
			}
		}
	}
	else if (flags & AI_NUMERICHOST)
		err = EAI_NONAME;
	else
		err = lookup(node, socktype, protocol, port, flags & AI_CANONNAME, res);
	if (!err && clone)
	{
		/* both TCP and UDP: a datagram twin after each stream entry */
		struct addrinfo* ai;
		for (ai = *res ; ai ; ai = ai->ai_next)
		{
			struct addrinfo* twin = new_ai(SOCK_DGRAM, ai->ai_protocol, udp_port,
					((struct sockaddr_in*) ai->ai_addr)->sin_addr.s_addr);
			if (!twin)
			{
				err = EAI_MEMORY;
				break;
			}
			twin->ai_next = ai->ai_next;
			ai->ai_next = twin;
			ai = twin;
		}
	}
	if (err)
	{
		legacy_freeaddrinfo(*res);
		*res = NULL;
	}
	return err;
}

static int legacy_getnameinfo(const struct sockaddr* sa, socklen_t salen, char* host, size_t hostlen, char* serv,
		size_t servlen, int flags)
{
	const struct sockaddr_in* sin = (const struct sockaddr_in*) sa;
	char num[16];
	if (!sa || salen < (socklen_t) sizeof(struct sockaddr))
		return EAI_FAIL;
	if (sa->sa_family != AF_INET)
		return EAI_FAMILY;
	if ((!host || !hostlen) && (!serv || !servlen))
		return EAI_NONAME;
	if (serv && servlen)
	{
		const char* p = NULL;
		if (!(flags & NI_NUMERICSERV))
		{
			struct servent* se = getservbyport(sin->sin_port, (flags & NI_DGRAM) ? "udp" : NULL);
			if (se && se->s_name)
				p = se->s_name;
		}
		if (!p)
		{
			sprintf(num, "%u", (unsigned) ntohs(sin->sin_port));
			p = num;
		}
		if (strlen(p) >= servlen)
			return EAI_FAIL;
		strcpy(serv, p);
	}
	if (host && hostlen)
	{
		const char* p = NULL;
		size_t n;
		if (!(flags & NI_NUMERICHOST))
		{
			struct hostent* h = gethostbyaddr((const char*) &sin->sin_addr, sizeof(struct in_addr), AF_INET);
			if (h && h->h_name)
				p = h->h_name;
			else if (flags & NI_NAMEREQD)
			{
				int e = wsa_to_eai(WSAGetLastError());
				return e == EAI_NODATA ? EAI_NONAME : e;
			}
		}
		n = p ? strlen(p) : 0;
		if (p && (flags & NI_NOFQDN) && strchr(p, '.'))
			n = strchr(p, '.') - p;           /* the host part of a looked-up name */
		if (!p)
		{
			p = inet_ntoa(sin->sin_addr);
			n = strlen(p);
		}
		if (n >= hostlen)
			return EAI_FAIL;
		memcpy(host, p, n);
		host[n] = 0;
	}
	return 0;
}

/* MAKE_EXPORT getaddrinfo_new=getaddrinfo */
int WINAPI getaddrinfo_new(
		const char* hostname,
		const char* servname,
		const struct addrinfo* hints,
		struct addrinfo** res
)
{
	return legacy_getaddrinfo(hostname, servname, hints, res);
}

/* MAKE_EXPORT freeaddrinfo_new=freeaddrinfo */
void WINAPI freeaddrinfo_new(
		struct addrinfo* ai
)
{
	legacy_freeaddrinfo(ai);
}

/* MAKE_EXPORT getnameinfo_new=getnameinfo */
int WINAPI getnameinfo_new(
		const struct sockaddr* sa,
		socklen_t salen,
		char* host,
		size_t hostlen,
		char* serv,
		size_t servlen,
		int flags
)
{
	return legacy_getnameinfo(sa, salen, host, hostlen, serv, servlen, flags);
}
