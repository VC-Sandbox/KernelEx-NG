/* vdh: what does Windows 98's VDHCP answer to IPCFGDLL.DLL's question (DeviceIoControl code 1: size, then data), and how long does it take? Then
 * GetAdaptersInfo / GetNetworkParams. Built for Windows 98 (subsystem 4.0) it shows Windows itself, built with subsystem 6.0 what kexnt gives
 * (net_ext.c kex_dhcp_info): both must be the same.   vdh <output file> */
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <stdio.h>
static void hex(FILE*f,const BYTE*p,DWORD n){DWORD i;for(i=0;i<n;i++)fprintf(f,"%s%02x%s",i%16?"":"  ",p[i],i%16==15||i==n-1?"\n":" ");}
int main(int c,char**v){FILE*f=fopen(v[1],"w");HANDLE h;DWORD t,n,got,r,k;static BYTE b[65536];const char*nm[2]={"\\\\.\\VDHCP","\\\\.\\VNBT"};
 for(k=0;k<1;k++){t=GetTickCount();h=CreateFileA(nm[k],0,0,0,0,FILE_FLAG_DELETE_ON_CLOSE,0);fprintf(f,"%s handle %p error %lu %lu ms\n",nm[k],h,h==INVALID_HANDLE_VALUE?GetLastError():0,GetTickCount()-t);if(h==INVALID_HANDLE_VALUE)continue;
  n=0;got=0;SetLastError(0);t=GetTickCount();r=DeviceIoControl(h,1,&n,4,&n,4,&got,0);fprintf(f,"code 1 size query: ok %lu error %lu returned %lu value %lu, %lu ms\n",r,GetLastError(),got,n,GetTickCount()-t);
  if(n>4&&n<=sizeof b){memset(b,0xEE,sizeof b);SetLastError(0);got=0;r=DeviceIoControl(h,1,b,n,b,n,&got,0);fprintf(f,"code 1 data: ok %lu error %lu returned %lu of %lu\n",r,GetLastError(),got,n);hex(f,b,n+16);}
  CloseHandle(h);}
 fflush(f);{HMODULE m=LoadLibraryA("IPHLPAPI.DLL");DWORD(WINAPI*g)(void*,ULONG*)=(void*)GetProcAddress(m,"GetAdaptersInfo");DWORD(WINAPI*p)(void*,ULONG*)=(void*)GetProcAddress(m,"GetNetworkParams");ULONG z=0;IP_ADAPTER_INFO*a;
  g(0,&z);if(z&&z<sizeof b){r=g(b,&z);fprintf(f,"GetAdaptersInfo %lu\n",r);if(!r)for(a=(void*)b;a;a=a->Next)fprintf(f," idx %lu name \"%s\" desc \"%s\" type %u dhcp %u ip %s/%s gw %s dhcpsrv %s lease %lx-%lx wins %d %s\n",a->Index,a->AdapterName,a->Description,a->Type,a->DhcpEnabled,a->IpAddressList.IpAddress.String,a->IpAddressList.IpMask.String,a->GatewayList.IpAddress.String,a->DhcpServer.IpAddress.String,(DWORD)a->LeaseObtained,(DWORD)a->LeaseExpires,a->HaveWins,a->PrimaryWinsServer.IpAddress.String);}
  z=0;p(0,&z);if(z&&z<sizeof b&&!(r=p(b,&z))){FIXED_INFO*x=(void*)b;IP_ADDR_STRING*s;fprintf(f,"GetNetworkParams host \"%s\" domain \"%s\" node %u scope \"%s\" dns",x->HostName,x->DomainName,x->NodeType,x->ScopeId);for(s=&x->DnsServerList;s;s=s->Next)fprintf(f," %s",s->IpAddress.String);fprintf(f,"\n");}}
 fprintf(f,"END\n");fclose(f);return 0;}
