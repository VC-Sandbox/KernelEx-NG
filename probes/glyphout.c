/* glyphout.c - KernelEx-NG probe: GetGlyphOutlineW of nine fonts as checksums; with the path of a USP10.DLL: with that one loaded first. Build it for
 * subsystem 5.1 (-Wl,--subsystem,windows:5.1), else KernelEx-NG leaves the program alone.
 *   GLYPHOUT.EXE [usp10.dll]
 * The log is C:\GFIX.TXT. build: i686-w64-mingw32-gcc -O1 -w -s -o GLYPHOUT.EXE glyphout.c -lgdi32 -lole32 */
#include <windows.h>
#include <stdio.h>
/* go.exe [path of a USP10.DLL]: GetGlyphOutlineW results as checksums; with an USP10 loaded first */
int main(int argc,char**argv){ FILE*o=fopen("C:\\GFIX.TXT","wb"); const WCHAR*fn[]={L"Calibri",L"Arial",L"Cambria",L"Times New Roman",L"Symbol",L"Wingdings",L"Marlett",L"MS Sans Serif",L"Courier New"}; UINT f[]={0,1,2,4,5,6}; int k,i,j,b,bad=0,ok=0; char p[300]="";
 for(i=1;i<argc;i++){ if(i>1)strcat(p," "); strcat(p,argv[i]); } if(p[0]) fprintf(o,"load %d\n",LoadLibraryA(p)!=0);
 for(k=0;k<9;k++)for(j=0;j<6;j++)for(b=0;b<2;b++){ HDC h=CreateCompatibleDC(0); LOGFONTW l={0}; HFONT F; DWORD crc=0; int fails=0,n=0; l.lfHeight=-40; l.lfWeight=b?700:400; l.lfCharSet=(k>=4&&k<=6)?2:0; lstrcpyW(l.lfFaceName,fn[k]); F=CreateFontIndirectW(&l); SelectObject(h,F);
  for(i=32;i<0x2200;i=i==0x17f?0x391:i==0x44f?0x2010:i==0x2030?0x20ac:i==0x20ac?0x2122:i==0x2122?0x2200:i+1){ GLYPHMETRICS m; MAT2 t={{0,1},{0,0},{0,0},{0,1}}; static BYTE d[60000]; DWORD r; int q; memset(&m,0,sizeof m); r=GetGlyphOutlineW(h,i,f[j],&m,sizeof d,d,&t); n++; if(r==GDI_ERROR){fails++;continue;} crc=crc*31+r; for(q=0;q<sizeof m;q++)crc=crc*31+((BYTE*)&m)[q]; if(r<=sizeof d&&f[j])for(q=0;q<(int)r;q++)crc=crc*31+d[q]; }
  fprintf(o,"font%d fmt%u b%d n%d fails %d crc %08lx\n",k,f[j],b,n,fails,crc); fflush(o); DeleteDC(h); DeleteObject(F); } fclose(o); return 0; }
