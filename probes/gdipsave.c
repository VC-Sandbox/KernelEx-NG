/* gdipsave.c - KernelEx-NG probe: saves GIF, TIFF (compressions, several frames) and metafiles, loads them again, statuses.
 *   GDIPSAVE.EXE gdiplus.dll folder tag
 * The log is C:\GFIX.TXT. build: i686-w64-mingw32-gcc -O1 -w -s -o GDIPSAVE.EXE gdipsave.c -lgdi32 -lole32 */
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
typedef struct { UINT32 ver; void *cb; BOOL a, b; } GSI;
typedef struct { GUID g; ULONG n, type; void *v; } EP; typedef struct { UINT c; EP p[3]; } EPS;
typedef struct { UINT w,h; INT stride; INT fmt; void*scan; UINT_PTR res; } BD;
#define G(n) ((int (WINAPI *)())GetProcAddress(g,#n))
#define E(k) {0x557cf400+k,0x1a04,0x11d3,{0x9a,0x73,0,0,0xf8,0x1e,0xf3,0x2e}}
static HMODULE g; static FILE*o; static const GUID enc[]={E(0),E(1),E(2),E(3),E(4),E(5),E(6)}; static const char*en[]={"BMP","JPG","GIF","EMF","WMF","TIF","PNG"};
static const GUID SF={0x292266fc,0xac40,0x47bf,{0x8c,0xfc,0xa8,0x5b,0x89,0xa6,0x55,0xde}},CO={0xe09d739d,0xccd4,0x44ee,{0x8e,0xba,0x3f,0xbf,0x8b,0xe4,0xfc,0x58}},PAGE={0x7462dc86,0x6180,0x4c7e,{0x8e,0x3f,0xee,0x73,0x33,0xa7,0xa4,0x83}};
static char od[99];
#define L(...) do{fprintf(o,__VA_ARGS__);fflush(o);}while(0)
static LONG WINAPI crash(EXCEPTION_POINTERS*e){ L("CRASH %08lx at %p\n",e->ExceptionRecord->ExceptionCode,e->ExceptionRecord->ExceptionAddress); TerminateProcess(GetCurrentProcess(),77); return 1; }
static WCHAR*wn(const char*n){ static WCHAR w[200]; char b[200]; sprintf(b,"%s\\%s",od,n); MultiByteToWideChar(0,0,b,-1,w,200); return w; }
static void*mk(int fmt,int w,int h,int k){ void*b=0; BD d; int r[4]={0,0,w,h},x,y,bpp=(fmt>>8)&255; G(GdipCreateBitmapFromScan0)(w,h,0,fmt,0,&b);
 if(bpp<=8){ struct{UINT f,n;DWORD c[256];}p; int i,n=1<<bpp; p.f=0;p.n=n; for(i=0;i<n;i++)p.c[i]=0xff000000|(i*255/(n-1))<<16|((n-1-i)*255/(n-1))<<8|(i*37&255); G(GdipSetImagePalette)(b,&p); }
 G(GdipBitmapLockBits)(b,r,2,fmt,&d); for(y=0;y<h;y++){ BYTE*s=(BYTE*)d.scan+y*d.stride; for(x=0;x<w;x++) switch(bpp){ case 1: if((x/3+y/2+k)&1)s[x/8]|=0x80>>(x&7); else s[x/8]&=~(0x80>>(x&7)); break; case 4: { int v=(x+y+k)&15; s[x/2]=x&1?(s[x/2]&0xf0)|v:(s[x/2]&15)|v<<4; break; } case 8: s[x]=x*3+y+k; break; case 24: s[x*3]=x*4;s[x*3+1]=y*5;s[x*3+2]=k*80+((x/8+y/8)&1)*60; break; default: s[x*4]=x*4;s[x*4+1]=y*5;s[x*4+2]=k*80;s[x*4+3]=fmt==0x26200a?((x+y)*5&255):255; } } G(GdipBitmapUnlockBits)(b,&d); return b; }
static void back(const char*n){ void*im=0,*gr=0; UINT w=0,h=0,c=0,i; int t=-1,f=0,r; float xr=0; HANDLE x; DWORD z=0; char b[200]; GUID fm={0}; DWORD px[4]={0}; sprintf(b,"%s\\%s",od,n); x=CreateFileA(b,GENERIC_READ,3,0,3,0,0); if(x!=(HANDLE)-1){z=GetFileSize(x,0);CloseHandle(x);} 
 r=G(GdipLoadImageFromFile)(wn(n),&im); if(im){ G(GdipGetImageWidth)(im,&w);G(GdipGetImageHeight)(im,&h);G(GdipGetImagePixelFormat)(im,&f);G(GdipGetImageHorizontalResolution)(im,&xr);G(GdipGetImageRawFormat)(im,&fm);G(GdipImageGetFrameCount)(im,&PAGE,&c); }
 L("   %s bytes %lu load %d %ux%u fmt %x dpi %.1f raw %08lx pages %u:",n,z,r,w,h,f,xr,fm.Data1,c); if(im)for(i=0;i<c;i++){ int q=G(GdipImageSelectActiveFrame)(im,&PAGE,i); DWORD p1=0,p2=0; G(GdipGetImageWidth)(im,&w); G(GdipBitmapGetPixel)(im,0,0,&p1); G(GdipBitmapGetPixel)(im,9,3,&p2); L(" [%u %d w%u %08lx %08lx]",i,q,w,p1,p2);} L("\n"); if(im)G(GdipDisposeImage)(im); }
int main(int c,char**v){ GSI si={1}; ULONG_PTR t; int i,j,r; char n[60]; static const int fm[]={0x30101,0x30402,0x30803,0x21808,0x22009,0x26200a}; const char*tag=v[3]; SetErrorMode(0x8003); SetUnhandledExceptionFilter(crash); o=fopen("C:\\GFIX.TXT","wb"); CoInitialize(0); g=LoadLibraryA(v[1]); strcpy(od,v[2]); CreateDirectoryA(od,0); G(GdiplusStartup)(&t,&si,0);
 for(i=0;i<6;i++){ void*b=mk(fm[i],61,47,1); ULONG q; EPS p={1}; 
  p.p[0].g=CO;p.p[0].n=1;p.p[0].type=4;p.p[0].v=&q;
  for(q=1;q<8;q++){ sprintf(n,"%sC%d%lu.TIF",tag,i,q); r=G(GdipSaveImageToFile)(b,wn(n),&enc[5],q==1?0:&p); L("tif fmt %x compression %lu -> %d\n",fm[i],q,r); if(!r)back(n); }
  sprintf(n,"%sG%d.GIF",tag,i); r=G(GdipSaveImageToFile)(b,wn(n),&enc[2],0); L("gif fmt %x -> %d\n",fm[i],r); if(!r)back(n);
  G(GdipDisposeImage)(b); }
 { static const int k[]={5,2,1,0,6}; for(j=0;j<5;j++){ void*b1=mk(0x21808,61,47,0),*b2=mk(0x26200a,40,30,1),*b3=mk(0x30101,33,21,1); ULONG q=18; EPS p={1}; p.p[0].g=SF;p.p[0].n=1;p.p[0].type=4;p.p[0].v=&q;
   sprintf(n,"%sM.%s",tag,en[k[j]]); r=G(GdipSaveImageToFile)(b1,wn(n),&enc[k[j]],&p); L("multi %s first %d",en[k[j]],r); q=23; r=G(GdipSaveAddImage)(b1,b2,&p); L(" add %d",r); r=G(GdipSaveAddImage)(b1,b3,&p); L(" add %d",r); r=G(GdipSaveAdd)(b1,&p); L(" addself %d",r); q=20; r=G(GdipSaveAdd)(b1,&p); L(" flush %d",r); r=G(GdipSaveAdd)(b1,&p); L(" again %d",r); q=23; r=G(GdipSaveAddImage)(b1,b2,&p); L(" add after flush %d\n",r); G(GdipDisposeImage)(b1);G(GdipDisposeImage)(b2);G(GdipDisposeImage)(b3); back(n);
   b1=mk(0x21808,61,47,0); q=18; sprintf(n,"%sN.%s",tag,en[k[j]]); r=G(GdipSaveImageToFile)(b1,wn(n),&enc[k[j]],&p); L("multi without flush %d dispose %d\n",r,G(GdipDisposeImage)(b1)); back(n); } }
 { int m; for(m=0;m<4;m++){ void*mf=0,*gr=0,*br=0; UINT w=0,h=0; float xr=0,yr=0; float fr[4]={0,0,300,200}; HDC dc=GetDC(0); 
   if(m<2){ sprintf(n,"%s%d.EMF",tag,m); r=G(GdipRecordMetafileFileName)(wn(n),dc,m?4:5,fr,2,0,&mf); G(GdipGetImageGraphicsContext)(mf,&gr); G(GdipCreateSolidFill)(0xffff0000,&br); G(GdipFillRectangleI)(gr,br,10,10,100,80); G(GdipDeleteBrush)(br); G(GdipCreateSolidFill)(0x800000ff,&br); G(GdipFillEllipseI)(gr,br,50,40,200,150); G(GdipDeleteBrush)(br); G(GdipDeleteGraphics)(gr); if(m)G(GdipDisposeImage)(mf),mf=0; if(m)G(GdipLoadImageFromFile)(wn(n),&mf); }
   if(m==2){ HDC d=CreateMetaFileA(0); HMETAFILE hm; 
#pragma pack(push,2)
struct{DWORD k;WORD hm;short l,t,r,b;WORD in;DWORD rs;WORD cs;}ph={0x9ac6cdd7,0,0,0,1000,500,1000,0,0}; WORD*q=(WORD*)&ph; { int z; for(z=0;z<10;z++)ph.cs^=q[z]; } SetMapMode(d,8); SetWindowOrgEx(d,0,0,0); SetWindowExtEx(d,1000,500,0); SelectObject(d,GetStockObject(BLACK_BRUSH)); Rectangle(d,100,100,600,400); 
#pragma pack(pop)
hm=CloseMetaFile(d); r=G(GdipCreateMetafileFromWmf)(hm,1,&ph,&mf); }
   if(m==3){ HDC d=CreateEnhMetaFileA(dc,0,0,0); Rectangle(d,10,10,200,100); Ellipse(d,50,30,150,90); r=G(GdipCreateMetafileFromEmf)(CloseEnhMetaFile(d),1,&mf); }
   G(GdipGetImageWidth)(mf,&w);G(GdipGetImageHeight)(mf,&h);G(GdipGetImageHorizontalResolution)(mf,&xr);G(GdipGetImageVerticalResolution)(mf,&yr); L("metafile %d made %d %ux%u dpi %.2f %.2f\n",m,r,w,h,xr,yr);
   for(j=0;j<7;j++){ sprintf(n,"%sZ%d.%s",tag,m,en[j]); r=G(GdipSaveImageToFile)(mf,wn(n),&enc[j],0); L(" save %s -> %d\n",en[j],r); if(!r)back(n); else { char b[200]; sprintf(b,"%s\\%s",od,n); L("   file %s\n",GetFileAttributesA(b)==-1?"no":"left"); } }
   { UINT c=0,z=0; } G(GdipDisposeImage)(mf); } }
 { void*im=0; ULONG q=18; EPS p={1}; int r2; UINT c=0; L("missing file: %d\n",G(GdipLoadImageFromFile)(L"C:\\NOFILE.PNG",&im)); L("missing folder save: "); { void*b=mk(0x21808,5,5,0); L("%d\n",G(GdipSaveImageToFile)(b,L"C:\\NOFOLD\\X.PNG",&enc[6],0)); }
  p.p[0].g=SF;p.p[0].n=1;p.p[0].type=4;p.p[0].v=&q; sprintf(n,"%sM.TIF",tag); r=G(GdipLoadImageFromFile)(wn(n),&im); if(im){ G(GdipImageGetFrameCount)(im,&PAGE,&c); L("copy: load %d pages %u select 99: %d",r,c,G(GdipImageSelectActiveFrame)(im,&PAGE,99)); sprintf(n,"%sCOPY.TIF",tag); L(" save %d",G(GdipSaveImageToFile)(im,wn(n),&enc[5],&p)); q=23; for(i=1;i<c;i++){ r=G(GdipImageSelectActiveFrame)(im,&PAGE,i); r2=G(GdipSaveAdd)(im,&p); L(" [%d %d]",r,r2); } q=20; L(" flush %d\n",G(GdipSaveAdd)(im,&p)); G(GdipDisposeImage)(im); back(n); } }
 { UINT c=0,z=0; char*e; G(GdipGetImageEncodersSize)(&c,&z); L("encoders %u",c); G(GdipGetImageDecodersSize)(&c,&z); L(" decoders %u\n",c); }
 { void*im=0; IStream*s=0; HMODULE sh=LoadLibraryA("SHLWAPI.DLL"); static const WCHAR*fl[]={L"C:\\SMP\\I.PNG",L"C:\\SMP\\I.BMP",L"C:\\SMP\\I.JPG",L"C:\\SMP\\I.GIF",L"C:\\SMP\\I.TIF",L"C:\\SMP\\L.TIF"}; for(i=0;i<6;i++){ ((HRESULT(WINAPI*)(LPCWSTR,DWORD,IStream**))GetProcAddress(sh,"SHCreateStreamOnFileW"))(fl[i],0x20,&s); r=G(GdipLoadImageFromStream)(s,&im); L("shlwapi stream %d: %d\n",i,r); } }
 L("DONE\n"); fclose(o); ExitProcess(0); }
