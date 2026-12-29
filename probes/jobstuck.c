/* jobstuck: how long does ending a job take when a member cannot disappear, because one of its threads is inside Windows 98's DHCP driver?
 * (VDHCP blocks its callers for a minute and more while it looks for a server, e.g. with an unconnected network card.)
 * On NT TerminateJobObject waits for nobody. Chromium allows its sandbox 5 s in all and then ends itself hard (exit code 7014).
 * Build with subsystem 6.0.   jobstuck <output file> [seconds to try] : every round one child whose thread asks the driver ends itself while
 * asking, one child just sleeps, both in one job; the line tells whether the driver was blocking. */
#include <windows.h>
#include <stdio.h>
static volatile LONG in, out;
static DWORD WINAPI ask(LPVOID p){DWORD n=0,got=0;HANDLE h=CreateFileA("\\\\.\\VDHCP",0,0,0,0,FILE_FLAG_DELETE_ON_CLOSE,0);(void)p;in=1;DeviceIoControl(h,1,&n,4,&n,4,&got,0);out=1;return 0;}
static HANDLE go(const char*a){char s[400],me[260];STARTUPINFOA si={sizeof si};PROCESS_INFORMATION pi;GetModuleFileNameA(0,me,260);sprintf(s,"\"%s\" %s",me,a);if(!CreateProcessA(0,s,0,0,0,0,0,0,&si,&pi))return 0;CloseHandle(pi.hThread);return pi.hProcess;}
int main(int c,char**v){DWORD id,t0=GetTickCount(),lim=(c>2?atoi(v[2]):400)*1000,worst=0;int k,blocked=0;FILE*f;
 if(c>1&&!strcmp(v[1],"-a")){CloseHandle(CreateThread(0,0,ask,0,0,&id));while(!in)Sleep(1);Sleep(400);TerminateProcess(GetCurrentProcess(),0);}
 if(c>1&&!strcmp(v[1],"-s")){Sleep(120000);return 0;}
 f=fopen(v[1],"w");
 for(k=1;GetTickCount()-t0<lim&&blocked<3;k++){HANDLE j=CreateJobObjectA(0,0),a=go("-a"),s=go("-s");DWORD t,d;int still;BOOL r1=AssignProcessToJobObject(j,a),r2=AssignProcessToJobObject(j,s),r;
  Sleep(1200);still=WaitForSingleObject(a,0)!=WAIT_OBJECT_0;t=GetTickCount();r=TerminateJobObject(j,1);d=GetTickCount()-t;
  if(still||k==1){blocked+=still;if(d>worst)worst=d;fprintf(f,"round %d: joined %d %d, %s; TerminateJobObject %d in %lu ms; the sleeping one ended: %s\n",k,r1,r2,still?"asking child CANNOT disappear (driver blocks)":"asking child gone (driver answers)",r,d,WaitForSingleObject(s,3000)==WAIT_OBJECT_0?"yes":"NO");fflush(f);}
  CloseHandle(j);CloseHandle(a);CloseHandle(s);if(still)Sleep(3000);}
 fprintf(f,"%d rounds, driver blocked in %d, longest %lu ms: %s\n",k-1,blocked,worst,!blocked?"NOTHING SHOWN":worst<3000?"PASS":"FAIL");fclose(f);return 0;}
