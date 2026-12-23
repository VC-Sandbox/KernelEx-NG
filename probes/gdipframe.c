/* gdipframe.c - KernelEx-NG probe: frame, bounds and size of recorded metafiles, two GDI+ DLLs.
 *   GDIPFRAM.EXE microsoft.dll ours.dll
 * The log is C:\GFIX.TXT. build: i686-w64-mingw32-gcc -O1 -w -s -o GDIPFRAM.EXE gdipframe.c -lgdi32 -lole32 */
#include <windows.h>
#include <stdio.h>
typedef struct { UINT32 ver; void *cb; BOOL a, b; } GSI;
#define P(g,n) ((int (WINAPI *)())GetProcAddress(g,#n))
int main(int c,char**v){ GSI si={1}; ULONG_PTR t; HMODULE g[2]; FILE*o=fopen("C:\\GFIX.TXT","wb"); int i,k,q; static const float fr[]={0,0,240,180, 10,20,100,50, 0,0,0.5f,0.5f, 0,0,72,36, 0,0,25.4f,50.8f, 0,0,2540,1270, 0,0,300,150, 5.5f,3.25f,100.25f,99.5f}; static const int un[]={2,2,4,3,6,7,5,2}; /* MetafileFrameUnitPixel 2,Point 3,Inch 4,Document 5,Millimeter 6,Gdi 7 */
 for(i=0;i<2;i++){g[i]=LoadLibraryA(v[1+i]);P(g[i],GdiplusStartup)(&t,&si,0);}
 for(k=0;k<14;k++) for(i=0;i<2;i++){ void*m=0,*gr=0,*br=0,*m2=0; HENHMETAFILE h=0; ENHMETAHEADER e; UINT w=0,hh=0,w2=0,h2=0; int r; float b[4]={0}; int u; HDC dc=GetDC(0); memset(&e,0,sizeof e);
  r=P(g[i],GdipRecordMetafile)(dc,k&1&&k>9?5:4,k<8?fr+4*k:0,k<8?un[k]:2,0,&m); P(g[i],GdipGetImageWidth)(m,&w);P(g[i],GdipGetImageHeight)(m,&hh); P(g[i],GdipGetImageGraphicsContext)(m,&gr); P(g[i],GdipCreateSolidFill)(-1,&br);
  if(k<8||k==8||k==9)P(g[i],GdipFillRectangleI)(gr,br,10,10,100,80); if(k==10)P(g[i],GdipFillEllipse)(gr,br,(union{float f;DWORD d;}){-5.5f}.d,(union{float f;DWORD d;}){7.25f}.d,(union{float f;DWORD d;}){33}.d,(union{float f;DWORD d;}){44}.d); if(k==11||k==12){ void*pn=0; P(g[i],GdipCreatePen1)(-1,(union{float f;DWORD d;}){k==11?1.0f:10.0f}.d,2,&pn); P(g[i],GdipDrawLineI)(gr,pn,20,30,120,90);} 
  P(g[i],GdipDeleteGraphics)(gr); P(g[i],GdipGetImageWidth)(m,&w2);P(g[i],GdipGetImageHeight)(m,&h2); P(g[i],GdipGetImageBounds)(m,b,&u); P(g[i],GdipGetHemfFromMetafile)(m,&h); GetEnhMetaFileHeader(h,sizeof e,&e);
  fprintf(o,"%d %s r%d size %ux%u then %ux%u bounds %.3f %.3f %.3f %.3f frame %ld %ld %ld %ld rcl %ld %ld %ld %ld\n",k,i?"our":"ms ",r,w,hh,w2,h2,b[0],b[1],b[2],b[3],e.rclFrame.left,e.rclFrame.top,e.rclFrame.right,e.rclFrame.bottom,e.rclBounds.left,e.rclBounds.top,e.rclBounds.right,e.rclBounds.bottom); }
 fclose(o); ExitProcess(0); }
