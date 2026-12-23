/* gdibmask.c - what GetDIBits answers in the header for BI_RGB and BI_BITFIELDS, from DIB sections with several masks (-> C:\GM.TXT). */
#include <windows.h>
#include <stdio.h>
static BYTE buf[200*50*4];
int main(void){ FILE*o=fopen("C:\\GM.TXT","w"); int k,c; HDC d=CreateCompatibleDC(0);
 for(k=0;k<4;k++){ DWORD bi[20]={40,200,50,1|(k==3?16:32)<<16,k?3:0}; void*p; HBITMAP b; if(k==1||k==0){bi[10]=0xff0000;bi[11]=0xff00;bi[12]=0xff;} if(k==2){bi[10]=0xff;bi[11]=0xff00;bi[12]=0xff0000;} if(k==3){bi[10]=0xf800;bi[11]=0x7e0;bi[12]=0x1f;}
  b=CreateDIBSection(d,(void*)bi,0,&p,0,0); if(b){ *(DWORD*)p=0x00112233; }
  for(c=0;c<4;c+=3){ DWORD q[20]={40,200,(DWORD)-50,1|(k==3?16:32)<<16,c}; int r,r0; DWORD z[20]={40}; q[10]=q[11]=q[12]=0x55555555; z[10]=z[11]=z[12]=0x55555555; r0=GetDIBits(d,b,0,0,0,(void*)z,0); memset(buf,0,sizeof buf); r=GetDIBits(d,b,0,50,buf,(void*)q,0); fprintf(o,"src %d %p ask comp %d: %d comp %lu size %lu masks %lx %lx %lx first %08lx | query %d comp %lu size %lu masks %lx %lx %lx\n",k,b,c,r,q[4],q[5],q[10],q[11],q[12],*(DWORD*)(buf+(49*200*(k==3?2:4))),r0,z[4],z[5],z[10],z[11],z[12]); }
  if(b)DeleteObject(b);} fclose(o); return 0; }
