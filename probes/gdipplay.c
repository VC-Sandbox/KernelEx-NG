/* gdipplay.c - KernelEx-NG probe: plays EMF files at several sizes, cropped and clipped, with two GDI+ DLLs and compares the pictures.
 *   GDIPPLAY.EXE microsoft.dll ours.dll
 * The log is C:\GFIX.TXT. build: i686-w64-mingw32-gcc -O1 -w -s -o GDIPPLAY.EXE gdipplay.c -lgdi32 -lole32 */
#include <windows.h>
#include <stdio.h>
typedef struct { UINT32 ver; void *cb; BOOL a, b; } GSI; typedef struct { UINT w,h; INT stride; INT fmt; void*scan; UINT_PTR res; } BD;
#define P(g,n) ((int (WINAPI *)())GetProcAddress(g,#n))
#define G(n) P(g,n)
#define W 300
#define H 220
static BYTE px[2][W*H*4];
static HENHMETAFILE mk(int k){ static const RECT f={0,0,5000,3500},f2={300,200,5000,3500}; HDC d=CreateEnhMetaFileA(0,0,k==1?&f:k==2?&f2:0,0); if(k<3){ HPEN p=CreatePen(0,5,255),q; Rectangle(d,10,10,200,100); Ellipse(d,50,30,150,90); SelectObject(d,p); MoveToEx(d,20,90,0); LineTo(d,180,20); SelectObject(d,CreateSolidBrush(0xff8000)); Rectangle(d,100,60,140,130); TextOutA(d,30,100,"Hello EMF",9); }
 else { int i; SetMapMode(d,8); SetWindowExtEx(d,2000,1000,0); SetViewportExtEx(d,200,100,0); for(i=0;i<20;i++){MoveToEx(d,i*100,0,0);LineTo(d,i*100,1000);} Rectangle(d,300,200,1700,900); if(k==4){ LOGBRUSH b={0,0xff}; DWORD st[]={30,10}; HPEN p=ExtCreatePen(PS_GEOMETRIC|PS_DASH,40,&b,0,0); SelectObject(d,p); SelectObject(d,GetStockObject(5)); Rectangle(d,100,100,1900,950); p=CreatePen(PS_DOT,1,0xff0000); SelectObject(d,p); Ellipse(d,200,200,1500,800);} }
 return CloseEnhMetaFile(d); }
int main(int c,char**v){ GSI si={1}; ULONG_PTR t; HMODULE gg[2]; FILE*o=fopen("C:\\GFIX.TXT","wb"); int i,k,m,f; for(i=0;i<2;i++){gg[i]=LoadLibraryA(v[1+i]);P(gg[i],GdiplusStartup)(&t,&si,0);}
 for(k=0;k<5;k++){ HENHMETAFILE h=mk(k); for(m=0;m<10;m++) for(f=0;f<2;f++){ int a[2]={0},w=0,st[2]; int bx[2][4]={{W,H,-1,-1},{W,H,-1,-1}}; UINT iw,ih; for(i=0;i<2;i++){ HMODULE g=gg[i]; void*mf=0,*bm=0,*gr=0; BD d; int r[4]={0,0,W,H},y,x; int F=f?0x26200a:0x21808; G(GdipCreateBitmapFromScan0)(W,H,0,F,0,&bm); G(GdipGetImageGraphicsContext)(bm,&gr); if(!f)G(GdipGraphicsClear)(gr,-1); G(GdipCreateMetafileFromEmf)(CopyEnhMetaFileA(h,0),1,&mf); G(GdipGetImageWidth)(mf,&iw);G(GdipGetImageHeight)(mf,&ih);
  switch(m){ case 0: st[i]=G(GdipDrawImageI)(gr,mf,0,0); break; case 1: st[i]=G(GdipDrawImageRectI)(gr,mf,0,0,iw,ih); break; case 2: st[i]=G(GdipDrawImageRectI)(gr,mf,20,10,iw/2,ih/2); break; case 3: st[i]=G(GdipDrawImageRectI)(gr,mf,0,0,W,H); break; case 4: st[i]=G(GdipDrawImageRectRectI)(gr,mf,10,20,150,120,30,20,75,60,2,0,0,0); break; case 7: { int q[6]={10,10,160,10,10,100}; st[i]=G(GdipDrawImagePointsI)(gr,mf,q,3); break; } case 8: G(GdipDrawImageRectRectI)(gr,mf,0,0,280,200,-20,-20,240,170,2,0,0,0); break; case 9: G(GdipSetClipRectI)(gr,30,30,60,50,0); st[i]=G(GdipDrawImageI)(gr,mf,5,5); break; case 5: st[i]=G(GdipDrawImageRectRectI)(gr,mf,0,0,100,80,0,0,100,80,2,0,0,0); break; case 6: G(GdipScaleWorldTransform)(gr,(union{float f;DWORD d;}){1.5f}.d,(union{float f;DWORD d;}){0.75f}.d,0); st[i]=G(GdipDrawImageRectI)(gr,mf,5,5,iw,ih); }
  G(GdipDeleteGraphics)(gr); G(GdipBitmapLockBits)(bm,r,1,0x26200a,&d); for(y=0;y<H;y++)for(x=0;x<W;x++){ DWORD p=((DWORD*)((char*)d.scan+y*d.stride))[x]; ((DWORD*)px[i])[y*W+x]=p; if(f?(p>>24)!=0:p!=0xffffffff){ a[i]++; if(x<bx[i][0])bx[i][0]=x; if(y<bx[i][1])bx[i][1]=y; if(x>bx[i][2])bx[i][2]=x; if(y>bx[i][3])bx[i][3]=y; } } G(GdipBitmapUnlockBits)(bm,&d); G(GdipDisposeImage)(mf); G(GdipDisposeImage)(bm); }
  for(i=0;i<W*H;i++)w+=((DWORD*)px[0])[i]!=((DWORD*)px[1])[i]; fprintf(o,"emf%d %ux%u way%d %s: st %d/%d px %d/%d differ %d box %d,%d,%d,%d / %d,%d,%d,%d\n",k,iw,ih,m,f?"32":"24",st[0],st[1],a[0],a[1],w,bx[0][0],bx[0][1],bx[0][2],bx[0][3],bx[1][0],bx[1][1],bx[1][2],bx[1][3]); 
  if(c>3&&atoi(v[3])==k*100+m*10+f){ FILE*q=fopen("C:\\RP0.RAW","wb"); fwrite(px[0],1,W*H*4,q); fclose(q); q=fopen("C:\\RP1.RAW","wb"); fwrite(px[1],1,W*H*4,q); fclose(q);} } }
 fclose(o); ExitProcess(0); }
