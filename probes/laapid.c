/* laapid.c - LAAPID.EXE: memory above 2 GB (laa_ext.c) of ended programs. A program ("KEXTEST laachild wait", 60 s) keeps the table, a second
 * one takes 4 x 2 MB there and ends; every other round a Windows 9x program that got the id of the ended one runs on. C:\\PIDRE.TXT: free
 * KB of the shared arena over 16 s. Up to build 215: 8 MB stay as long as that program runs, and for ever when the first program is
 * ended with it. Plain Windows 95 program. */
#include <windows.h>
#include <stdio.h>
static DWORD fr(void){ DWORD a=0x80000000UL,f=0; MEMORY_BASIC_INFORMATION m; while(a<0xC0000000UL&&VirtualQuery((LPCVOID)a,&m,sizeof m)&&m.RegionSize){ if(m.State==MEM_FREE)f+=m.RegionSize; a=(DWORD)m.BaseAddress+m.RegionSize;} return f>>10; }
static HANDLE go(char*c,DWORD*pid){ char b[300]; STARTUPINFOA si={sizeof si}; PROCESS_INFORMATION pi; lstrcpyA(b,c); if(!CreateProcessA(0,b,0,0,0,0,0,0,&si,&pi))return 0; CloseHandle(pi.hThread); *pid=pi.dwProcessId; return pi.hProcess; }
int main(int c,char**v){ FILE*o=fopen("C:\\PIDRE.TXT","w"); DWORD p,q,h; HANDLE H,A,N[6]; int i,r; const char*K="C:\\KEXTEST\\TESTS\\KEXTEST.EXE laachild ";
 char w[200],e[200]; sprintf(w,"%swait C:\\PIDW.TXT",K); sprintf(e,"%sexit C:\\PIDE.TXT",K);
 fprintf(o,"free %lu KB\n",fr()); H=go(w,&h); Sleep(4000); fprintf(o,"holder %08lx running: free %lu KB\n",h,fr());
 for(r=0;r<4;r++){ int same=0,n=0; DWORD f0=fr(); A=go(e,&p); WaitForSingleObject(A,20000); CloseHandle(A);
  if(r&1) for(;n<6&&!same;n++){ N[n]=go("C:\\WINDOWS\\NOTEPAD.EXE",&q); same=q==p; }
  fprintf(o,"round %d child %08lx, native program %s: before %lu KB",r,p,!(r&1)?"none":same?"with the same id":"with another id",f0);
  for(i=0;i<4;i++){ Sleep(4000); fprintf(o,", %lu",fr()); }
  for(i=0;i<n;i++){ TerminateProcess(N[i],0); CloseHandle(N[i]); }
  if(n){ Sleep(5000); fprintf(o,", native ended: %lu",fr()); } fprintf(o,"\n"); fflush(o); }
 TerminateProcess(H,0); Sleep(4000); fprintf(o,"holder killed: free %lu KB\n",fr()); fclose(o); return 0; }
