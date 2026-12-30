/* gdipload.c - KernelEx-NG probe: reads every picture of a folder with two GDI+ DLLs; with a number: damaged copies, only ours.
 *   GDIPLOAD.EXE microsoft.dll ours.dll folder [copies]
 * The log is C:\GFIX.TXT. build: i686-w64-mingw32-gcc -O1 -w -s -o GDIPLOAD.EXE gdipload.c -lgdi32 -lole32 */
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
typedef struct { UINT32 ver; void *cb; BOOL a, b; } GSI; typedef struct { UINT w,h; INT stride; INT fmt; void*scan; UINT_PTR res; } BD;
#define G(n) ((int (WINAPI *)())GetProcAddress(g,#n))
static const GUID PAGE={0x7462dc86,0x6180,0x4c7e,{0x8e,0x3f,0xee,0x73,0x33,0xa7,0xa4,0x83}};
static FILE*o; static char cur[200]; static unsigned s; static unsigned rn(){ s=s*1664525u+1013904223u; return s>>8; }
static LONG WINAPI crash(EXCEPTION_POINTERS*e){ fprintf(o,"CRASH %08lx at %p in %s\n",e->ExceptionRecord->ExceptionCode,e->ExceptionRecord->ExceptionAddress,cur); fclose(o); TerminateProcess(GetCurrentProcess(),77); return 1; }
static DWORD*get(HMODULE g,void*im,UINT*w,UINT*h,int*r){ BD d; int q[4]={0},y; DWORD*p; G(GdipGetImageWidth)(im,w);G(GdipGetImageHeight)(im,h); q[2]=*w;q[3]=*h; if((*r=G(GdipBitmapLockBits)(im,q,1,0x26200a,&d)))return 0; p=malloc(*w**h*4+4); for(y=0;y<(int)*h;y++)memcpy(p+y**w,(char*)d.scan+y*d.stride,*w*4); G(GdipBitmapUnlockBits)(im,&d); return p; }
int main(int c,char**v){ GSI si={1}; ULONG_PTR t; HMODULE gg[2]; WIN32_FIND_DATAA f; HANDLE h; char m[200]; int i,k; o=fopen("C:\\GFIX.TXT","wb"); SetErrorMode(0x8003); SetUnhandledExceptionFilter(crash); CoInitialize(0);
 for(i=0;i<2;i++){gg[i]=LoadLibraryA(v[1+i]); ((int(WINAPI*)())GetProcAddress(gg[i],"GdiplusStartup"))(&t,&si,0);} sprintf(m,"%s\\*.*",v[3]); h=FindFirstFileA(m,&f);
 do { WCHAR w[200]; void*im[2]={0}; int r[2]; UINT n[2]={0},p; if(f.dwFileAttributes&16)continue; sprintf(cur,"%s\\%s",v[3],f.cFileName);
  if(c>4){ FILE*q=fopen(cur,"rb"); static BYTE b[200000],d[200000]; int z=fread(b,1,200000,q),ok=0,bad=0,to=0; DWORD t0=GetTickCount(),slow=0; fclose(q); for(k=0;k<atoi(v[4]);k++){ HMODULE g=gg[1]; IStream*st; ULONG l; LARGE_INTEGER zz={{0}}; void*x=0; int e,nn=z; UINT a,bb,pg=1; DWORD t1=GetTickCount(); char nm[200]; s=k*7919+z; rn(); memcpy(d,b,z); sprintf(nm,"%s #%d",f.cFileName,k); strcpy(cur,nm);
     switch(k%4){ case 0: nn=rn()%z; break; case 1: for(e=rn()%4+1;e--;)d[rn()%z]=rn(); break; case 2: { int at=*(DWORD*)(d+4); if(d[0]=='M')at=__builtin_bswap32(at); if(at>0&&at<z-14){ int cnt=(z-at)/4; *(DWORD*)(d+at+2+4*(rn()%(cnt-1)))=(k&4)?0xffffffff:(k&8)?0x7fffffff:rn()%70000; } break; } case 3: for(e=8;e--;)d[z-1-rn()%(z<300?z:300)]=1<<(rn()%8); }
     CreateStreamOnHGlobal(0,TRUE,&st); st->lpVtbl->Write(st,d,nn,&l); st->lpVtbl->Seek(st,zz,0,0); e=G(GdipLoadImageFromStream)(st,&x); if(!e){ ok++; G(GdipImageGetFrameCount)(x,&PAGE,&pg); if(pg>1)G(GdipImageSelectActiveFrame)(x,&PAGE,pg-1); free(get(g,x,&a,&bb,&e)); G(GdipDisposeImage)(x);} else bad++; st->lpVtbl->Release(st); t1=GetTickCount()-t1; if(t1>slow)slow=t1; }
     fprintf(o,"%s ok %d refused %d slowest %lu ms\n",f.cFileName,ok,bad,slow); fflush(o); continue; }
  MultiByteToWideChar(0,0,cur,-1,w,200); for(i=0;i<2;i++){ HMODULE g=gg[i]; r[i]=G(GdipLoadImageFromFile)(w,&im[i]); if(im[i])G(GdipImageGetFrameCount)(im[i],&PAGE,&n[i]); }
  fprintf(o,"%s load %d/%d pages %u/%u",f.cFileName,r[0],r[1],n[0],n[1]);
  for(p=0;p<(n[0]>n[1]?n[0]:n[1])&&im[0]&&im[1];p++){ DWORD*a[2]; UINT ww[2],hh[2]; int fm[2],e[2],d=0,mx=0; float rx[2]; for(i=0;i<2;i++){ HMODULE g=gg[i]; if(p)G(GdipImageSelectActiveFrame)(im[i],&PAGE,p); a[i]=get(g,im[i],&ww[i],&hh[i],&e[i]); G(GdipGetImagePixelFormat)(im[i],&fm[i]); G(GdipGetImageHorizontalResolution)(im[i],&rx[i]); }
   if(a[0]&&a[1]&&ww[0]==ww[1]&&hh[0]==hh[1]) for(k=0;k<(int)(ww[0]*hh[0]*4);k++){ int x=abs(((BYTE*)a[0])[k]-((BYTE*)a[1])[k]); if(x){d++; if(x>mx)mx=x;} } else d=-1;
   fprintf(o," [%ux%u/%ux%u fmt %x/%x dpi %.0f/%.0f diff %d max %d]",ww[0],hh[0],ww[1],hh[1],fm[0],fm[1],rx[0],rx[1],d,mx); free(a[0]);free(a[1]); }
  fprintf(o,"\n"); fflush(o); for(i=0;i<2;i++)if(im[i]){HMODULE g=gg[i]; G(GdipDisposeImage)(im[i]);}
 } while(FindNextFileA(h,&f)); fprintf(o,"DONE\n"); fclose(o); ExitProcess(0); }
