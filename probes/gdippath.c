/* gdippath.c - KernelEx-NG probe: path gradients and GDI drawing after GetDC: recorded by each DLL, played by each.
 *   GDIPPATH.EXE microsoft.dll ours.dll      "diff" is against Microsoft's recording played by Microsoft's DLL
 * The log is C:\GFIX.TXT. build: i686-w64-mingw32-gcc -O1 -w -s -o GDIPPATH.EXE gdippath.c -lgdi32 -lole32 */
#include <windows.h>
#include <stdio.h>
/* pg.exe MS OURS: files recorded by each DLL (path gradients; GDI drawing after GetDC), played by each */
typedef int(WINAPI*F)(); static HMODULE g[2]; 
#define G(m,n) ((F)GetProcAddress(g[m],#n))
static int I(float f){ union{float f;int i;}u; u.f=f; return u.i; }
#define W 400
#define H 300
static DWORD px[2][W*H], ref[W*H];
static HENHMETAFILE rec(int m,int k){ HDC r=GetDC(0); void*mf=0,*gr=0,*p=0,*b=0; HENHMETAFILE h=0; float fr[4]={0,0,200,150}; DWORD col[5]={0xffff0000,0xff00ff00,0xff0000ff,0xffffff00,0xff00ffff}; int n; float bf[3]={0,1,0.3f},bp[3]={0,0.4f,1}; DWORD pc[3]={0xffff0000,0xffffffff,0xff0000ff}; HDC dc;
 G(m,GdipRecordMetafile)(r,k==7?5:4,fr,2,0,&mf); ReleaseDC(0,r); G(m,GdipGetImageGraphicsContext)(mf,&gr);
 if(k<6){ G(m,GdipCreatePath)(0,&p); if(k&1)G(m,GdipAddPathEllipse)(p,I(20),I(20),I(150),I(100)); else G(m,GdipAddPathRectangle)(p,I(20),I(20),I(150),I(100)); G(m,GdipCreatePathGradientFromPath)(p,&b); G(m,GdipSetPathGradientCenterColor)(b,0xff000080); n=k&1?1:4; G(m,GdipSetPathGradientSurroundColorsWithCount)(b,col,&n);
  if(k==2||k==3)G(m,GdipSetPathGradientBlend)(b,bf,bp,3); if(k==4)G(m,GdipSetPathGradientPresetBlend)(b,pc,bp,3); if(k==5)G(m,GdipSetPathGradientFocusScales)(b,I(0.5f),I(0.3f)); if(k==0){ float c[2]={60,50}; G(m,GdipSetPathGradientCenterPoint)(b,c);} G(m,GdipFillPath)(gr,b,p); }
 else { G(m,GdipCreateSolidFill)(0xffc0ffc0,&b); G(m,GdipFillRectangleI)(gr,b,10,10,100,60); if(!G(m,GdipGetDC)(gr,&dc)){ HBRUSH q=CreateSolidBrush(255); RECT rc={120,80,180,130}; HFONT f=CreateFontA(-24,0,0,0,700,0,0,0,0,0,0,0,0,"Arial"); FillRect(dc,&rc,q); SelectObject(dc,f); SetBkMode(dc,1); TextOutA(dc,20,90,"Text",4); G(m,GdipReleaseDC)(gr,dc);} G(m,GdipFillRectangleI)(gr,b,150,10,40,40); }
 G(m,GdipDeleteGraphics)(gr); G(m,GdipGetHemfFromMetafile)(mf,&h); return h; }
static int play(int m,HENHMETAFILE h,int f,DWORD*o){ void*bm=0,*gr=0,*im=0; int s,i; static BYTE b[W*H*4]; memset(b,255,sizeof b); G(m,GdipCreateBitmapFromScan0)(W,H,f?W*4:W*3,f?0x26200a:0x21808,b,&bm); G(m,GdipGetImageGraphicsContext)(bm,&gr); G(m,GdipCreateMetafileFromEmf)(h,0,&im); s=G(m,GdipDrawImageRectI)(gr,im,0,0,W,H); G(m,GdipDeleteGraphics)(gr); G(m,GdipDisposeImage)(bm);G(m,GdipDisposeImage)(im); for(i=0;i<W*H;i++)o[i]=f?((DWORD*)b)[i]&0xffffff:b[i*3]|b[i*3+1]<<8|b[i*3+2]<<16; return s; }
int main(int c,char**v){ struct{int a;void*b;int d,e;}si={1}; DWORD t; int k,f,r,m,i; FILE*o=fopen("C:\\GFIX.TXT","wb"); for(m=0;m<2;m++){g[m]=LoadLibraryA(v[1+m]);G(m,GdiplusStartup)(&t,&si,0);}
 for(k=0;k<8;k++)for(f=0;f<2;f++){ fprintf(o,"case%d %s:",k,f?"32":"24"); for(r=0;r<2;r++){ HENHMETAFILE h=rec(r,k); int s0=play(0,h,f,px[0]),s1; int d=0,big=0,n=0; s1=play(1,h,f,px[1]); if(!r)memcpy(ref,px[0],sizeof ref); for(m=0;m<2;m++){ d=big=n=0; for(i=0;i<W*H;i++){ int q,z=0; for(q=0;q<24;q+=8){int e=abs((int)(px[m][i]>>q&255)-(int)(ref[i]>>q&255)); if(e>z)z=e;} d+=z>0; big+=z>48; n+=px[m][i]!=0xffffff; } fprintf(o,"  [rec %s play %s st%d drawn %d diff %d big %d]",r?"our":"MS",m?"our":"MS",m?s1:s0,n,d,big);} if(k==6&&r&&f){ FILE*q=fopen("C:\\RP1.RAW","wb"); fwrite(px[1],1,sizeof ref,q); fclose(q);} DeleteEnhMetaFile(h);} fprintf(o,"\n"); fflush(o);} fclose(o); return 0; }
