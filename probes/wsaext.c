/* wsaext.c - probe: Windows 98 SE's answer to WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER) for the Winsock extension
 * functions .NET 4's System.dll asks for (DynamicWinsockMethods: AcceptEx, GetAcceptExSockaddrs, ConnectEx,
 * DisconnectEx, TransmitPackets, WSARecvMsg). WSAEXT.EXE > out.txt */
#include <winsock2.h>
#include <mswsock.h>
#include <stdio.h>
static const struct { const char *n; GUID g; } ids[] = {
    { "AcceptEx", WSAID_ACCEPTEX }, { "GetAcceptExSockaddrs", WSAID_GETACCEPTEXSOCKADDRS },
    { "ConnectEx", WSAID_CONNECTEX }, { "DisconnectEx", WSAID_DISCONNECTEX },
    { "TransmitPackets", WSAID_TRANSMITPACKETS }, { "WSARecvMsg", WSAID_WSARECVMSG }, { "TransmitFile", WSAID_TRANSMITFILE } };
int main(void) {
    WSADATA wd; SOCKET s; int i;
    WSAStartup(0x202, &wd);
    s = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    printf("socket %lu\n", (unsigned long)s);
    for (i = 0; i < (int)(sizeof ids / sizeof ids[0]); i++) {
        void *p = NULL; DWORD n = 0; GUID g = ids[i].g;
        int r = WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof g, &p, sizeof p, &n, NULL, NULL);
        printf("%-22s r %d err %d ptr %p\n", ids[i].n, r, r ? WSAGetLastError() : 0, p);
    }
    return 0;
}
