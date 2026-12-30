/* tlsprobe.c - HTTPS GET through SSPI (the SChannel interface), the way curl's schannel backend and .NET use it.
 * Build as a modern program (subsystem 6.0) so kexnt routes SECUR32 to KEXSCHAN:
 *   i686-w64-mingw32-gcc -O2 -o TLSPROBE.EXE tlsprobe.c -lws2_32 -lcrypt32 -Wl,--subsystem,console:6.0
 * Usage: TLSPROBE [-d dll] [-a] [-m] [-r] [-n] [-p prot] host[:port][/path] ...
 *   -d dll   take InitSecurityInterfaceW from this DLL (default secur32.dll)
 *   -A       use the ANSI interface (InitSecurityInterfaceA)
 *   -a       offer ALPN h2,http/1.1        -m  SCH_CRED_MANUAL_CRED_VALIDATION
 *   -r       SCH_CRED_REVOCATION_CHECK_CHAIN   -i  + SCH_CRED_IGNORE_NO_REVOCATION_CHECK
 *   -n       no target name (no SNI/name check)  -p hex  grbitEnabledProtocols
 *   -x       target name = "wrong.example" (expect SEC_E_WRONG_PRINCIPAL)
 *   -s n     feed the handshake n bytes at a time (tests SEC_E_INCOMPLETE_MESSAGE handling) */
#define SECURITY_WIN32
#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>
#include <sspi.h>
#include <schannel.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static PSecurityFunctionTableW T;
static PSecurityFunctionTableA TA;
static int o_alpn, o_manual, o_rev, o_ign, o_noname, o_wrong, o_ansi; static DWORD o_prot; static int o_step;

static SECURITY_STATUS ach(PCredHandle c, SCHANNEL_CRED *sc)
{
    TimeStamp ts;
    if (o_ansi) return TA->AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, sc, NULL, NULL, c, &ts);
    return T->AcquireCredentialsHandleW(NULL, (SEC_WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, sc, NULL, NULL, c, &ts);
}
static SECURITY_STATUS isc(PCredHandle c, PCtxtHandle ctx, const char *host, ULONG req, PSecBufferDesc in, PCtxtHandle nc, PSecBufferDesc out, ULONG *attr)
{
    TimeStamp ts; WCHAR wh[256]; int i;
    if (o_ansi) return TA->InitializeSecurityContextA(c, ctx, (SEC_CHAR *)host, req, 0, 0, in, 0, nc, out, attr, &ts);
    if (host) { for (i = 0; host[i] && i < 255; i++) wh[i] = host[i]; wh[i] = 0; }
    return T->InitializeSecurityContextW(c, ctx, host ? wh : NULL, req, 0, 0, in, 0, nc, out, attr, &ts);
}
static SECURITY_STATUS qca(PCtxtHandle h, ULONG a, void *b) { return o_ansi ? TA->QueryContextAttributesA(h, a, b) : T->QueryContextAttributesW(h, a, b); }

static int sendall(SOCKET s, const char *b, int n) { while (n > 0) { int k = send(s, b, n, 0); if (k <= 0) return -1; b += k; n -= k; } return 0; }

static int one(const char *arg)
{
    char host[256], path[512] = "/", *p; int port = 443; SOCKET s; struct hostent *he; struct sockaddr_in sa;
    CredHandle cred; CtxtHandle ctx; SCHANNEL_CRED sc; SECURITY_STATUS st; ULONG req, attr;
    SecBuffer ib[2], ob[1], ab[1]; SecBufferDesc id, od, ad; char *buf; int have = 0, cap = 65536, k, first = 1;
    DWORD t0 = GetTickCount(); unsigned char alpn[64];
    lstrcpynA(host, arg, sizeof(host));
    if ((p = strchr(host, '/'))) { lstrcpynA(path, p, sizeof(path)); *p = 0; }
    if ((p = strchr(host, ':'))) { port = atoi(p + 1); *p = 0; }
    printf("== %s:%d%s\n", host, port, path);
    if (!(he = gethostbyname(host))) { printf("  resolve failed %d\n", WSAGetLastError()); return 1; }
    s = socket(AF_INET, SOCK_STREAM, 0);
    memset(&sa, 0, sizeof(sa)); sa.sin_family = AF_INET; sa.sin_port = htons((u_short)port);
    memcpy(&sa.sin_addr, he->h_addr_list[0], 4);
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa))) { printf("  connect failed %d\n", WSAGetLastError()); closesocket(s); return 1; }
    memset(&sc, 0, sizeof(sc)); sc.dwVersion = SCHANNEL_CRED_VERSION; sc.grbitEnabledProtocols = o_prot;
    sc.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | (o_manual ? SCH_CRED_MANUAL_CRED_VALIDATION : SCH_CRED_AUTO_CRED_VALIDATION) |
                 (o_rev ? SCH_CRED_REVOCATION_CHECK_CHAIN : 0) | (o_ign ? SCH_CRED_IGNORE_NO_REVOCATION_CHECK : 0);
    st = ach(&cred, &sc);
    printf("  AcquireCredentialsHandle %08lx\n", st);
    if (st) { closesocket(s); return 1; }
    req = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY | ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM;
    buf = malloc(cap);
    {   /* first call: ALPN */
        const char *hn = o_noname ? NULL : o_wrong ? "wrong.example" : host;
        SecBufferDesc *pin = NULL;
        if (o_alpn) {
            unsigned char *q = alpn; SEC_APPLICATION_PROTOCOL_LIST *l;
            *(ULONG *)q = 0; q += 4; l = (SEC_APPLICATION_PROTOCOL_LIST *)q;
            l->ProtoNegoExt = SecApplicationProtocolNegotiationExt_ALPN;
            memcpy(l->ProtocolList, "\x02h2\x08http/1.1", 12); l->ProtocolListSize = 12;
            *(ULONG *)alpn = 6 + 12;
            ab[0].BufferType = SECBUFFER_APPLICATION_PROTOCOLS; ab[0].pvBuffer = alpn; ab[0].cbBuffer = 4 + 6 + 12;
            ad.ulVersion = SECBUFFER_VERSION; ad.cBuffers = 1; ad.pBuffers = ab; pin = &ad;
        }
        ob[0].BufferType = SECBUFFER_TOKEN; ob[0].pvBuffer = NULL; ob[0].cbBuffer = 0;
        od.ulVersion = SECBUFFER_VERSION; od.cBuffers = 1; od.pBuffers = ob;
        st = isc(&cred, NULL, hn, req, pin, &ctx, &od, &attr);
        printf("  ISC#1 %08lx out %lu attr %08lx\n", st, ob[0].cbBuffer, attr);
        if (st != SEC_I_CONTINUE_NEEDED) goto fail;
        if (sendall(s, ob[0].pvBuffer, ob[0].cbBuffer)) goto fail;
        T->FreeContextBuffer(ob[0].pvBuffer);
    }
    for (;;) {
        int feed;
        if (have == 0 || st == SEC_E_INCOMPLETE_MESSAGE) {
            k = recv(s, buf + have, cap - have, 0);
            if (k <= 0) { printf("  recv %d during handshake (%d)\n", k, WSAGetLastError()); goto fail; }
            have += k;
        }
        feed = (o_step && have > o_step && first) ? o_step : have;
        ib[0].BufferType = SECBUFFER_TOKEN; ib[0].pvBuffer = buf; ib[0].cbBuffer = feed;
        ib[1].BufferType = SECBUFFER_EMPTY; ib[1].pvBuffer = NULL; ib[1].cbBuffer = 0;
        id.ulVersion = SECBUFFER_VERSION; id.cBuffers = 2; id.pBuffers = ib;
        ob[0].BufferType = SECBUFFER_TOKEN; ob[0].pvBuffer = NULL; ob[0].cbBuffer = 0;
        st = isc(&cred, &ctx, NULL, req, &id, NULL, &od, &attr);
        if (st == SEC_E_INCOMPLETE_MESSAGE) {
            if (feed < have) { printf("  ISC %d-byte feed -> INCOMPLETE (missing %lu) ok\n", feed, ib[1].BufferType == SECBUFFER_MISSING ? ib[1].cbBuffer : 0); first = 0; st = 0; continue; }
            continue;
        }
        if (ob[0].cbBuffer && ob[0].pvBuffer) { sendall(s, ob[0].pvBuffer, ob[0].cbBuffer); T->FreeContextBuffer(ob[0].pvBuffer); }
        if (st != SEC_E_OK && st != SEC_I_CONTINUE_NEEDED) { printf("  ISC %08lx\n", st); goto fail; }
        if (ib[1].BufferType == SECBUFFER_EXTRA) { memmove(buf, buf + have - ib[1].cbBuffer, ib[1].cbBuffer); have = ib[1].cbBuffer; }
        else have = 0;
        if (st == SEC_E_OK) break;
        st = 0;
    }
    printf("  handshake OK in %lu ms, %d extra bytes\n", GetTickCount() - t0, have);
    {   SecPkgContext_ConnectionInfo ci; SecPkgContext_StreamSizes ss; SecPkgContext_ApplicationProtocol ap; PCCERT_CONTEXT cc = NULL;
        SecPkgContext_CipherInfo cin;
        if (!qca(&ctx, SECPKG_ATTR_CONNECTION_INFO, &ci))
            printf("  protocol %lx cipher %x/%lu hash %x/%lu exch %x/%lu\n", ci.dwProtocol, ci.aiCipher, ci.dwCipherStrength, ci.aiHash, ci.dwHashStrength, ci.aiExch, ci.dwExchStrength);
        if (!qca(&ctx, SECPKG_ATTR_CIPHER_INFO, &cin)) printf("  suite %04lx %ls\n", cin.dwCipherSuite, cin.szCipherSuite);
        if (!qca(&ctx, SECPKG_ATTR_STREAM_SIZES, &ss)) printf("  stream sizes header %lu trailer %lu max %lu\n", ss.cbHeader, ss.cbTrailer, ss.cbMaximumMessage);
        if (o_alpn && !qca(&ctx, SECPKG_ATTR_APPLICATION_PROTOCOL, &ap)) printf("  ALPN status %d '%.*s'\n", ap.ProtoNegoStatus, ap.ProtocolIdSize, ap.ProtocolId);
        if (!(st = qca(&ctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &cc)) && cc) {
            char nm[256]; CertNameToStrA(X509_ASN_ENCODING, &cc->pCertInfo->Subject, CERT_SIMPLE_NAME_STR, nm, sizeof(nm));
            printf("  server certificate: %s\n", nm);
            {   PCCERT_CONTEXT x = NULL; int n = 0; while ((x = CertEnumCertificatesInStore(cc->hCertStore, x))) n++; printf("  certificates in its store: %d\n", n); }
            CertFreeCertificateContext(cc);
        } else printf("  remote cert %08lx\n", st);
        if (o_alpn && ap.ProtocolIdSize == 2 && !memcmp(ap.ProtocolId, "h2", 2)) printf("  (h2 negotiated - sending HTTP/1.1 anyway would be wrong; skipping GET)\n");
        else {
            char req[1024], *msg; int rl; SecBuffer mb[4]; SecBufferDesc md; long total = 0; int lines = 0;
            rl = sprintf(req, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: kexng-tlsprobe/1\r\nConnection: close\r\n\r\n", path, host);
            msg = malloc(ss.cbHeader + rl + ss.cbTrailer);
            memcpy(msg + ss.cbHeader, req, rl);
            mb[0].BufferType = SECBUFFER_STREAM_HEADER; mb[0].pvBuffer = msg; mb[0].cbBuffer = ss.cbHeader;
            mb[1].BufferType = SECBUFFER_DATA; mb[1].pvBuffer = msg + ss.cbHeader; mb[1].cbBuffer = rl;
            mb[2].BufferType = SECBUFFER_STREAM_TRAILER; mb[2].pvBuffer = msg + ss.cbHeader + rl; mb[2].cbBuffer = ss.cbTrailer;
            mb[3].BufferType = SECBUFFER_EMPTY; mb[3].pvBuffer = NULL; mb[3].cbBuffer = 0;
            md.ulVersion = SECBUFFER_VERSION; md.cBuffers = 4; md.pBuffers = mb;
            st = T->EncryptMessage(&ctx, 0, &md, 0);
            printf("  EncryptMessage %08lx -> %lu bytes\n", st, mb[0].cbBuffer + mb[1].cbBuffer + mb[2].cbBuffer);
            sendall(s, msg, mb[0].cbBuffer + mb[1].cbBuffer + mb[2].cbBuffer);
            for (;;) {
                if (have == 0 || st == SEC_E_INCOMPLETE_MESSAGE) {
                    if (have >= cap) break;
                    k = recv(s, buf + have, cap - have, 0);
                    if (k <= 0) { printf("  connection closed by server (recv %d)\n", k); break; }
                    have += k;
                }
                mb[0].BufferType = SECBUFFER_DATA; mb[0].pvBuffer = buf; mb[0].cbBuffer = have;
                mb[1].BufferType = mb[2].BufferType = mb[3].BufferType = SECBUFFER_EMPTY;
                st = T->DecryptMessage(&ctx, &md, 0, NULL);
                if (st == SEC_E_INCOMPLETE_MESSAGE) continue;
                if (st != SEC_E_OK && st != SEC_I_CONTEXT_EXPIRED) { printf("  DecryptMessage %08lx\n", st); break; }
                {   int i; SecBuffer *x = NULL;
                    for (i = 0; i < 4; i++) if (mb[i].BufferType == SECBUFFER_DATA && mb[i].cbBuffer) {
                        char *d = mb[i].pvBuffer; int j, st2 = 0;
                        if (total == 0) { for (j = 0; j < (int)mb[i].cbBuffer && j < 400; j++) { if (d[j] == '\n') { if (++lines > 6) break; } } printf("  response: %.*s\n", j, d); (void)st2; }
                        total += mb[i].cbBuffer; }
                    for (i = 0; i < 4; i++) if (mb[i].BufferType == SECBUFFER_EXTRA) x = &mb[i];
                    if (x) { memmove(buf, x->pvBuffer, x->cbBuffer); have = x->cbBuffer; } else have = 0;
                }
                if (st == SEC_I_CONTEXT_EXPIRED) { printf("  close_notify from server\n"); break; }
            }
            printf("  received %ld bytes of plaintext\n", total);
            free(msg);
        }
    }
    {   DWORD tok = SCHANNEL_SHUTDOWN; SecBuffer tb[1]; SecBufferDesc td;
        tb[0].BufferType = SECBUFFER_TOKEN; tb[0].pvBuffer = &tok; tb[0].cbBuffer = 4; td.ulVersion = SECBUFFER_VERSION; td.cBuffers = 1; td.pBuffers = tb;
        st = T->ApplyControlToken(&ctx, &td);
        ob[0].BufferType = SECBUFFER_TOKEN; ob[0].pvBuffer = NULL; ob[0].cbBuffer = 0;
        st = isc(&cred, &ctx, NULL, req, NULL, NULL, &od, &attr);
        printf("  shutdown ISC %08lx, close_notify %lu bytes\n", st, ob[0].cbBuffer);
        if (ob[0].cbBuffer) { sendall(s, ob[0].pvBuffer, ob[0].cbBuffer); T->FreeContextBuffer(ob[0].pvBuffer); }
    }
    T->DeleteSecurityContext(&ctx); T->FreeCredentialsHandle(&cred); closesocket(s); free(buf);
    printf("  OK %lu ms\n", GetTickCount() - t0);
    return 0;
fail:
    printf("  FAILED %08lx after %lu ms\n", st, GetTickCount() - t0);
    T->FreeCredentialsHandle(&cred); closesocket(s); free(buf);
    return 1;
}

int main(int argc, char **argv)
{
    const char *dll = "secur32.dll"; HMODULE h; WSADATA wd; int i, fails = 0, n = 0;
    INIT_SECURITY_INTERFACE_W isw; INIT_SECURITY_INTERFACE_A isa;
    for (i = 1; i < argc && argv[i][0] == '-'; i++) {
        switch (argv[i][1]) {
        case 'd': dll = argv[++i]; break; case 'a': o_alpn = 1; break; case 'm': o_manual = 1; break;
        case 'r': o_rev = 1; break; case 'i': o_ign = 1; break; case 'n': o_noname = 1; break; case 'x': o_wrong = 1; break;
        case 'A': o_ansi = 1; break;
        case 'p': o_prot = strtoul(argv[++i], NULL, 16); break; case 's': o_step = atoi(argv[++i]); break;
        }
    }
    WSAStartup(0x202, &wd);
    if (!(h = LoadLibraryA(dll))) { printf("LoadLibrary(%s) %lu\n", dll, GetLastError()); return 3; }
    isw = (INIT_SECURITY_INTERFACE_W)GetProcAddress(h, "InitSecurityInterfaceW");
    isa = (INIT_SECURITY_INTERFACE_A)GetProcAddress(h, "InitSecurityInterfaceA");
    T = isw ? isw() : NULL; TA = isa ? isa() : NULL;
    printf("%s: InitSecurityInterfaceW %p -> %p, A %p -> %p\n", dll, (void *)isw, (void *)T, (void *)isa, (void *)TA);
    if (!T || (o_ansi && !TA)) return 3;
    {   ULONG np = 0; PSecPkgInfoW pi = NULL; SECURITY_STATUS e = T->EnumerateSecurityPackagesW(&np, &pi); ULONG j;
        printf("EnumerateSecurityPackagesW %08lx: %lu packages\n", e, np);
        for (j = 0; !e && j < np; j++) printf("  %ls (max token %lu)\n", pi[j].Name, pi[j].cbMaxToken);
        if (pi) T->FreeContextBuffer(pi); }
    for (; i < argc; i++) { n++; fails += one(argv[i]); }
    printf("done: %d of %d OK\n", n - fails, n);
    return fails;
}
