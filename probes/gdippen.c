/* gdippen.c - GDIPPEN <gdiplus.dll path> <out>: which pixels GDI+ sets for pens of 1 to 7 pixels: joins, curves, fractional
 * positions, caps, dashes, scaled / mirrored / rotated transforms, alpha, clipping, antialiasing, degenerate figures and custom
 * caps, without and with PixelOffsetModeHalf, in a 32-bit bitmap and in 24- and 32-bit DCs. Run it on Microsoft's GDI+ and on
 * KernelEx-NG's and compare the two files (each case: "@surface offset width name", then 48 rows, one hex digit = 4 pixels). */
#include <windows.h>
#include <stdio.h>
typedef struct { UINT32 ver; void *cb; BOOL a, b; } GSI;
static HMODULE g; static FILE *o;
#define G(n) ((int (WINAPI *)())GetProcAddress(g,#n))
#define SZ 48
static void *bmp,*gr; static HDC mdc; static BYTE*dib; static int bpp; static BYTE mem[SZ*SZ*4]; static DWORD px[SZ][SZ]; static char T[120];
#define F(x) (*(DWORD*)&(float){x})
static void clr(void){ if(mdc) PatBlt(mdc,0,0,SZ,SZ,WHITENESS); else G(GdipGraphicsClear)(gr,0xFFFFFFFF); }
static void out(const char*n,int i){ int x,y; if(mdc)GdiFlush(); else G(GdipFlush)(gr,1);
 for(y=0;y<SZ;y++)for(x=0;x<SZ;x++){ BYTE*p=mdc?dib+(SZ-1-y)*(SZ*bpp/8)+x*bpp/8:mem+y*SZ*4+x*4; px[y][x]=p[0]|p[1]<<8|p[2]<<16; }
 fprintf(o,"@%s %s%d\n",T,n,i); for(y=0;y<SZ;y++){ fputc('=',o); for(x=0;x<SZ;x+=4){ int k,v=0; for(k=0;k<4;k++) v=v*2+((px[y][x+k]&0xffffff)!=0xffffff); fputc("0123456789abcdef"[v],o);} fputc('\n',o);} }
static void cases(const char*t){ int m,wi,i,c,j; void*pen,*path,*mx;
 static const float W[]={1,1.2f,2,2.5f,3,4,5,7};
 static const float poly[]={6.3f,8.2f,38.4f,10.7f,12.1f,24.9f,35,40}, sq[]={6,6,40,6,40,38,10,38}, tri[]={8.5f,36.5f,24,7,41.2f,33.3f}, bz[]={4,40,10,-10,34,60,43,8};
 for(m=3;m<5;m++)for(wi=0;wi<8;wi++){ G(GdipSetPixelOffsetMode)(gr,m); G(GdipCreatePen1)(0xFF000000,F(W[wi]),2,&pen); sprintf(T,"%s off%d w%g",t,m,W[wi]);
  for(j=0;j<4;j++){ G(GdipSetPenLineJoin)(pen,j); clr(); G(GdipDrawLines)(gr,pen,poly,4); out("polyline_join",j); clr(); G(GdipDrawLines)(gr,pen,sq,4); out("sqline_join",j);
   clr(); G(GdipDrawPolygon)(gr,pen,tri,3); out("polygon_join",j); clr(); G(GdipDrawRectangle)(gr,pen,F(6),F(6),F(30),F(30)); out("rect_join",j);} G(GdipSetPenLineJoin)(pen,0);
  clr(); G(GdipDrawBeziers)(gr,pen,bz,4); out("bezier",0); clr(); G(GdipDrawArc)(gr,pen,F(6),F(6),F(34),F(30),F(20),F(200)); out("arc",0); clr(); G(GdipDrawPie)(gr,pen,F(6),F(6),F(34),F(30),F(20),F(200)); out("pie",0);
  for(i=0;i<8;i++){ float a=5+i/8.f; clr(); G(GdipDrawRectangle)(gr,pen,F(a),F(a),F(25),F(25)); out("frect",i); clr(); G(GdipDrawLine)(gr,pen,F(a),F(a+2),F(40-i/16.f),F(a+2)); out("hline",i); clr(); G(GdipDrawLine)(gr,pen,F(a+2),F(40),F(a+2),F(a)); out("vline",i); clr(); G(GdipDrawLine)(gr,pen,F(24),F(24),F((i<4?40:8)+i),F(i%4*11.f+4)); out("slant",i);}
  { static const int cp[]={1,2,3,0x11,0x12,0x13,0x14}; for(c=0;c<7;c++){ G(GdipSetPenStartCap)(pen,cp[c]); G(GdipSetPenEndCap)(pen,cp[c]);
    clr(); G(GdipDrawLine)(gr,pen,F(12),F(24),F(35),F(24)); out("hcap",cp[c]); clr(); G(GdipDrawLine)(gr,pen,F(24.5f),F(35.5f),F(24.5f),F(12.5f)); out("vcap",cp[c]); clr(); G(GdipDrawLine)(gr,pen,F(12),F(14),F(33),F(30)); out("scap",cp[c]); } G(GdipSetPenStartCap)(pen,0); G(GdipSetPenEndCap)(pen,0);}
  for(j=1;j<5;j++){ G(GdipSetPenDashStyle)(pen,j); clr(); G(GdipDrawLine)(gr,pen,F(3),F(24),F(44),F(24)); out("hdash",j); clr(); G(GdipDrawLine)(gr,pen,F(24),F(3),F(24),F(44)); out("vdash",j); clr(); G(GdipDrawRectangle)(gr,pen,F(6),F(6),F(31),F(27)); out("rdash",j); clr(); G(GdipDrawLine)(gr,pen,F(3),F(3),F(44),F(30)); out("sdash",j);} G(GdipSetPenDashStyle)(pen,0);
  G(GdipDeletePen)(pen);
  { G(GdipCreatePen1)(0xFF000000,F(W[wi]),0,&pen); for(c=0;c<4;c++){ static const float M[4][6]={{1.3f,0,0,1.3f,1,2},{-1.3f,0,0,1.3f,44,2},{.6f,0,0,1.4f,3,2},{.9f,.4f,-.4f,.9f,12,0}}; G(GdipCreateMatrix2)(F(M[c][0]),F(M[c][1]),F(M[c][2]),F(M[c][3]),F(M[c][4]),F(M[c][5]),&mx); G(GdipSetWorldTransform)(gr,mx);
     clr(); G(GdipDrawRectangle)(gr,pen,F(4),F(4),F(20),F(20)); out("xfrect",c); clr(); G(GdipDrawLine)(gr,pen,F(4),F(4),F(22),F(4)); out("xfline",c); clr(); G(GdipDrawEllipse)(gr,pen,F(4),F(4),F(22),F(18)); out("xfell",c); G(GdipResetWorldTransform)(gr); G(GdipDeleteMatrix)(mx);} G(GdipDeletePen)(pen);}
  { G(GdipCreatePen1)(0x80000000,F(W[wi]),2,&pen); clr(); G(GdipDrawRectangle)(gr,pen,F(6),F(6),F(30),F(30)); out("alpha",0); G(GdipDeletePen)(pen);
    G(GdipCreatePen1)(0xFF000000,F(W[wi]),2,&pen); G(GdipSetClipRect)(gr,F(10),F(4),F(20),F(20),0); clr(); if(!mdc){G(GdipResetClip)(gr);clr();G(GdipSetClipRect)(gr,F(10),F(4),F(20),F(20),0);} G(GdipDrawRectangle)(gr,pen,F(6),F(6),F(30),F(30)); G(GdipResetClip)(gr); out("clip",0);
    G(GdipSetCompositingMode)(gr,1); clr(); G(GdipDrawPolygon)(gr,pen,tri,3); out("srccopy",0); G(GdipSetCompositingMode)(gr,0);
    G(GdipSetSmoothingMode)(gr,4); clr(); G(GdipDrawRectangle)(gr,pen,F(6),F(6),F(30),F(30)); out("AArect",0); clr(); G(GdipDrawLine)(gr,pen,F(6),F(6),F(30),F(6)); out("AAline",0); clr(); G(GdipDrawEllipse)(gr,pen,F(6),F(6),F(30),F(30)); out("AAell",0); G(GdipSetSmoothingMode)(gr,3); G(GdipDeletePen)(pen);}
 }
 /* degenerate figures and custom caps */
 static const float dup[]={6,6,6,6,30,10,30,10,20,40}, clo[]={8,8,40,8,24,38,8,8}, cp0[]={-1.5f,-2,0,1,1.5f,-2};
 for(m=3;m<5;m++)for(wi=0;wi<8;wi++){ G(GdipSetPixelOffsetMode)(gr,m); G(GdipCreatePen1)(0xFF000000,F(W[wi]),2,&pen); sprintf(T,"%s off%d w%g",t,m,W[wi]);
  clr(); G(GdipDrawRectangle)(gr,pen,F(8),F(8),F(0),F(20)); out("degrect",0); clr(); G(GdipDrawRectangle)(gr,pen,F(8),F(8),F(20),F(0)); out("degrect",1); clr(); G(GdipDrawRectangle)(gr,pen,F(8),F(8),F(1),F(1)); out("tinyrect",1);clr(); G(GdipDrawRectangle)(gr,pen,F(8),F(8),F(2),F(3)); out("tinyrect",2);
  clr(); G(GdipDrawLines)(gr,pen,dup,5); out("duplines",0); clr(); G(GdipDrawPolygon)(gr,pen,clo,4); out("closedpoly",0); clr(); G(GdipDrawLines)(gr,pen,clo,4); out("closedlines",0); clr(); G(GdipDrawPolygon)(gr,pen,dup,5); out("duppoly",0);
  for(i=0;i<4;i++){ void*cap=0; if(i<2) G(GdipCreateAdjustableArrowCap)(F(i?5:4),F(i?5:3),i==0,&cap); else { G(GdipCreatePath)(0,&path); G(GdipAddPathLine2)(path,cp0,3); if(i==2)G(GdipClosePathFigure)(path); G(GdipCreateCustomLineCap)(i==2?path:0,i==2?0:path,0,F(0),&cap); G(GdipDeletePath)(path);} G(GdipSetPenCustomEndCap)(pen,cap);
   clr(); G(GdipDrawLine)(gr,pen,F(6),F(24),F(32),F(24)); out("hcust",i); clr(); G(GdipDrawLine)(gr,pen,F(8),F(8),F(30),F(28)); out("scust",i); G(GdipDeleteCustomLineCap)(cap); }
  G(GdipDeletePen)(pen);} }
int main(int c,char**v){ GSI si={1}; ULONG_PTR tok; int d; o=fopen(v[2],"wb"); setvbuf(o,0,_IOFBF,65536); g=LoadLibraryA(v[1]); if(!g)return 1; G(GdiplusStartup)(&tok,&si,0);
 G(GdipCreateBitmapFromScan0)(SZ,SZ,SZ*4,0x26200A,mem,&bmp); G(GdipGetImageGraphicsContext)(bmp,&gr); G(GdipSetPageUnit)(gr,2); G(GdipSetSmoothingMode)(gr,3); cases("bmp");
 for(d=24;d<=32;d+=8){ BITMAPINFO bi={0}; void*bits; bi.bmiHeader.biSize=40; bi.bmiHeader.biWidth=bi.bmiHeader.biHeight=SZ; bi.bmiHeader.biPlanes=1; bi.bmiHeader.biBitCount=d; mdc=CreateCompatibleDC(0); SelectObject(mdc,CreateDIBSection(mdc,&bi,0,&bits,0,0)); dib=bits; bpp=d; G(GdipCreateFromHDC)(mdc,&gr); G(GdipSetPageUnit)(gr,2); G(GdipSetSmoothingMode)(gr,3); cases(d==24?"dc24":"dc32"); }
 fprintf(o,"END\n"); fclose(o); return 0; }
