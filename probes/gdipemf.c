/* gdipemf.c - KernelEx-NG probe: plays EMF+ files, one record or object each, with two GDI+ DLLs and compares the pictures.
 *   GDIPEMF.EXE microsoft.dll ours.dll       files made by the first DLL, 52 cases
 * The log is C:\GFIX.TXT. build: i686-w64-mingw32-gcc -O1 -w -s -o GDIPEMF.EXE gdipemf.c -lgdi32 -lole32 */
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
typedef struct { UINT32 ver; void *cb; BOOL a, b; } GSI;
typedef struct { UINT w,h; INT stride; INT fmt; void*scan; UINT_PTR res; } BD;
#define P(g,n) ((int (WINAPI *)())GetProcAddress(g,#n))
#define G(n) P(g,n)
#define F(x) (*(DWORD*)&(float){x})
#define L(...) do{fprintf(o,__VA_ARGS__);fflush(o);}while(0)
static FILE*o; static int cur,who; 
static LONG WINAPI crash(EXCEPTION_POINTERS*e){ L("CRASH case %d dll %d %08lx at %p\n",cur,who,e->ExceptionRecord->ExceptionCode,e->ExceptionRecord->ExceptionAddress); TerminateProcess(GetCurrentProcess(),77); return 1; }
#define N 52
static const char*nm[N]={"lines","lineI","polygon","fillpoly","beziers","curve2","closedcurve","fillclosed","string","resetclip","offsetclip","rects","pie arc ell","pen transform","dashcap round","compound","inset","dasharray","customcap","arrowcap","dash style 1","curve3 part","linesF frac","winding poly","image small","image big","lingrad pen","hatch","pathgrad","texture","save restore","clear","fillpolyF","stringF format","beziersI","region","dashcap flat tri","compound+dash","transform wide","linesI many","closedcurveF","neg rects","imageattr points","driverstring","clip path","container","dash offset","miter","fill path+draw","string outside","halftone small lines","linebrush fill"};
static void draw(HMODULE g,void*gr,int k){ void*pen=0,*pen2=0,*br=0,*br2=0,*x=0,*y=0,*m=0; int i; float pt[]={20,20,120,40,90,130,200,60,220,150,60,170,30,90}; int pi[14]; for(i=0;i<14;i++)pi[i]=(int)pt[i];
 G(GdipCreatePen1)(0xff0000c0,F(1.0f),2,&pen); G(GdipCreatePen1)(0xffc00000,F(9.0f),2,&pen2); G(GdipCreateSolidFill)(0xff008000,&br);
 switch(k){
 case 0: G(GdipDrawLines)(gr,pen,pt,7); G(GdipDrawLinesI)(gr,pen2,pi,3); break;
 case 1: G(GdipDrawLineI)(gr,pen2,10,10,200,100); G(GdipDrawLine)(gr,pen,F(5),F(150),F(150),F(20)); break;
 case 2: G(GdipDrawPolygon)(gr,pen2,pt,7); G(GdipDrawPolygonI)(gr,pen,pi,4); break;
 case 3: G(GdipFillPolygonI)(gr,br,pi,7,0); break;
 case 4: G(GdipDrawBeziers)(gr,pen2,pt,7); G(GdipDrawBezierI)(gr,pen,10,10,50,150,150,0,200,100); break;
 case 5: G(GdipDrawCurve2)(gr,pen2,pt,7,F(0.7f)); G(GdipDrawCurveI)(gr,pen,pi,5); break;
 case 6: G(GdipDrawClosedCurveI)(gr,pen2,pi,7); break;
 case 7: G(GdipFillClosedCurve2)(gr,br,pt,7,F(0.4f),1); break;
 case 8: case 33: case 49: { float r[4]={10,20,200,100}; G(GdipCreateFontFamilyFromName)(L"Arial",0,&x); G(GdipCreateFont)(x,F(20),1,2,&y); if(k==33){ G(GdipCreateStringFormat)(0,0,&m); G(GdipSetStringFormatAlign)(m,2); G(GdipSetStringFormatLineAlign)(m,1); } if(k==49){r[0]=r[1]=60;r[2]=r[3]=0;} L(" [text %d]",G(GdipDrawString)(gr,L"Hello metafile world",20,y,r,m,br)); break; }
 case 9: G(GdipSetClipRectI)(gr,50,50,60,60,0); G(GdipFillRectangleI)(gr,br,0,0,200,200); G(GdipResetClip)(gr); G(GdipDrawLineI)(gr,pen2,10,10,200,100); break;
 case 10: G(GdipSetClipRectI)(gr,50,50,60,60,0); G(GdipTranslateClipI)(gr,40,20); G(GdipFillRectangleI)(gr,br,0,0,200,200); break;
 case 11: G(GdipDrawRectangles)(gr,pen2,(float[]){10,10,50,40,80,30,100,90},2); G(GdipFillRectanglesI)(gr,br,(int[]){20,120,50,40,150,20,30,30},2); break;
 case 12: G(GdipDrawPieI)(gr,pen2,10,10,100,80,F(20),F(200)); G(GdipDrawArcI)(gr,pen2,100,60,100,100,F(20),F(200)); G(GdipFillPieI)(gr,br,120,10,60,60,F(0),F(120)); G(GdipFillEllipseI)(gr,br,20,110,60,50); G(GdipDrawEllipseI)(gr,pen,20,110,60,50); break;
 case 13: case 38: G(GdipCreateMatrix2)(F(1),F(0),F(0),F(k==13?0.2f:3),F(0),F(0),&m); L(" [pt %d]",G(GdipSetPenTransform)(pen2,m)); G(GdipDrawLines)(gr,pen2,pt,5); break;
 case 14: case 36: G(GdipSetPenDashStyle)(pen2,1); G(GdipSetPenDashCap197819)(pen2,k==14?2:3); G(GdipDrawLinesI)(gr,pen2,pi,5); break;
 case 15: case 37: { float c[]={0,0.3f,0.7f,1}; L(" [comp %d]",G(GdipSetPenCompoundArray)(pen2,c,4)); if(k==37)G(GdipSetPenDashStyle)(pen2,1); G(GdipDrawLinesI)(gr,pen2,pi,5); break; }
 case 16: L(" [inset %d]",G(GdipSetPenMode)(pen2,1)); G(GdipDrawRectangleI)(gr,pen2,30,30,120,90); G(GdipDrawPolygonI)(gr,pen2,pi,3); break;
 case 17: { float d[]={3,1,1,2}; G(GdipSetPenDashArray)(pen2,d,4); G(GdipDrawLinesI)(gr,pen2,pi,5); break; }
 case 18: G(GdipCreatePath)(0,&x); G(GdipAddPathLine2)(x,(float[]){-2,-3,0,0,2,-3},3); G(GdipCreateCustomLineCap)(0,x,0,F(0),&y); G(GdipSetPenCustomEndCap)(pen2,y); G(GdipDrawLinesI)(gr,pen2,pi,4); break;
 case 19: G(GdipCreateAdjustableArrowCap)(F(3),F(4),1,&y); G(GdipSetPenCustomStartCap)(pen2,y); G(GdipSetPenEndCap)(pen2,2); G(GdipDrawLinesI)(gr,pen2,pi,4); break;
 case 20: G(GdipSetPenDashStyle)(pen2,3); G(GdipSetPenDashStyle)(pen,1); G(GdipDrawLinesI)(gr,pen2,pi,4); G(GdipDrawRectangleI)(gr,pen,5,5,200,150); break;
 case 21: G(GdipDrawCurve3)(gr,pen2,pt,7,2,3,F(0.5f)); break;
 case 22: for(i=0;i<14;i++)pt[i]+=0.37f; G(GdipDrawLines)(gr,pen2,pt,7); break;
 case 23: G(GdipFillPolygon2I)(gr,br,(int[]){100,10,140,140,20,50,180,50,60,140},5); break;
 case 32: for(i=0;i<14;i++)pt[i]+=0.37f; G(GdipFillPolygon)(gr,br,pt,7,1); break;
 case 24: case 25: case 42: { int s=k==25?240:20; BD d; int r[4]={0,0,s,s},a,b; G(GdipCreateBitmapFromScan0)(s,s,0,0x26200a,0,&x); G(GdipBitmapLockBits)(x,r,2,0x26200a,&d); for(b=0;b<s;b++)for(a=0;a<s;a++)((DWORD*)((char*)d.scan+b*d.stride))[a]=0xff000000|(a*255/s)<<16|((b*a)&255)<<8|(b*255/s); G(GdipBitmapUnlockBits)(x,&d); if(k==42)G(GdipDrawImagePointsRectI)(gr,x,(int[]){20,20,150,40,30,120},3,0,0,s,s,2,0,0,0); else G(GdipDrawImageRectI)(gr,x,10,10,k==25?200:100,k==25?150:100); break; }
 case 26: G(GdipCreateLineBrushI)((int[]){0,0},(int[]){200,150},0xffff0000,0xff0000ff,0,&x); G(GdipCreatePen2)(x,F(12),2,&y); G(GdipDrawLinesI)(gr,y,pi,5); break;
 case 51: G(GdipCreateLineBrushI)((int[]){0,0},(int[]){60,50},0xffff0000,0xff0000ff,0,&x); G(GdipFillRectangleI)(gr,x,10,10,200,150); break;
 case 27: G(GdipCreateHatchBrush)(5,0xffff0000,0xff00ffff,&x); G(GdipFillRectangleI)(gr,x,10,10,150,100); G(GdipFillPolygonI)(gr,x,pi,5,0); break;
 case 28: G(GdipCreatePath)(0,&x); G(GdipAddPathEllipseI)(x,20,20,160,120); G(GdipCreatePathGradientFromPath)(x,&y); G(GdipSetPathGradientCenterColor)(y,0xffffff00); G(GdipFillPath)(gr,y,x); break;
 case 29: { G(GdipCreateBitmapFromScan0)(8,8,0,0x26200a,0,&x); for(i=0;i<64;i++)G(GdipBitmapSetPixel)(x,i&7,i>>3,(i&7)>(i>>3)?0xffff0000:0xff00ff00); G(GdipCreateTexture)(x,0,&y); G(GdipFillPolygonI)(gr,y,pi,7,0); break; }
 case 30: G(GdipSaveGraphics)(gr,&i); G(GdipTranslateWorldTransform)(gr,F(30),F(20),0); G(GdipRotateWorldTransform)(gr,F(20),0); G(GdipDrawLinesI)(gr,pen2,pi,4); G(GdipRestoreGraphics)(gr,i); G(GdipDrawLinesI)(gr,pen,pi,4); break;
 case 31: G(GdipGraphicsClear)(gr,0xffffff80); G(GdipDrawLinesI)(gr,pen,pi,4); break;
 case 34: G(GdipDrawBeziersI)(gr,pen2,pi,4); break;
 case 35: G(GdipCreateRegionRectI)((int[]){20,20,100,80},&x); G(GdipCombineRegionRectI)(x,(int[]){60,50,100,80},3); G(GdipFillRegion)(gr,br,x); break;
 case 39: { int q[200]; for(i=0;i<100;i++){q[2*i]=10+2*i;q[2*i+1]=80+(i*37%61);} G(GdipDrawLinesI)(gr,pen,q,100); break; }
 case 40: for(i=0;i<14;i++)pt[i]+=0.37f; G(GdipDrawClosedCurve2)(gr,pen2,pt,7,F(0.3f)); break;
 case 41: G(GdipDrawRectangleI)(gr,pen2,150,120,-100,-80); G(GdipFillRectangleI)(gr,br,60,60,40,30); break;
 case 43: G(GdipCreateFontFamilyFromName)(L"Arial",0,&x); G(GdipCreateFont)(x,F(24),0,2,&y); G(GdipDrawDriverString)(gr,L"Driver",6,y,br,(float[]){20,60,45,60,55,60,65,62,80,64,95,70},1,0); break;
 case 44: G(GdipCreatePath)(0,&x); G(GdipAddPathEllipseI)(x,20,20,160,120); G(GdipSetClipPath)(gr,x,0); G(GdipFillRectangleI)(gr,br,0,0,200,200); G(GdipDrawLinesI)(gr,pen2,pi,4); break;
 case 45: G(GdipBeginContainer)(gr,(float[]){20,20,150,100},(float[]){0,0,240,180},2,&i); G(GdipDrawLinesI)(gr,pen2,pi,4); G(GdipEndContainer)(gr,i); G(GdipDrawLinesI)(gr,pen,pi,4); break;
 case 46: G(GdipSetPenDashStyle)(pen2,1); G(GdipSetPenDashOffset)(pen2,F(1.5f)); G(GdipDrawLinesI)(gr,pen2,pi,4); break;
 case 47: G(GdipSetPenMiterLimit)(pen2,F(2)); G(GdipDrawLinesI)(gr,pen2,pi,6); break;
 case 48: G(GdipCreatePath)(0,&x); G(GdipAddPathRectangleI)(x,20,20,100,80); G(GdipAddPathEllipseI)(x,60,50,100,80); G(GdipFillPath)(gr,br,x); G(GdipDrawPath)(gr,pen,x); break;
 case 50: for(i=0;i<20;i++)G(GdipDrawLineI)(gr,pen,10,10+i*7,10+i*10,10+i*7); break;
 } /* always: a mark at the end, to see whether the playback stopped */
 G(GdipDeletePen)(pen); G(GdipCreatePen1)(0xffff00ff,F(3),2,&pen); G(GdipDrawEllipseI)(gr,pen,225,165,10,10); }
static void types(HENHMETAFILE h){ UINT n=GetEnhMetaFileBits(h,0,0),p=0; BYTE*b=malloc(n); GetEnhMetaFileBits(h,n,b); while(p+8<=n){ DWORD t=*(DWORD*)(b+p),z=*(DWORD*)(b+p+4); if(z<8)break; if(t==70&&*(DWORD*)(b+p+12)==0x2B464D45){ int q=p+16,e=p+12+*(int*)(b+p+8); while(q+12<=e){ int sz=*(int*)(b+q+4); WORD ty=*(WORD*)(b+q); if(ty!=0x4001&&ty!=0x4002&&!(ty>=0x401e&&ty<=0x4024)&&ty!=0x4030)L(" %x/%x",ty&0xff,*(WORD*)(b+q+2)); if(sz<12)break; q+=sz; } } p+=z; } free(b); }
static BYTE px[4][240*3*180]; static int st[4];
static void play(HMODULE g,HENHMETAFILE h,BYTE*out,int*st){ void*mf=0,*bm=0,*gr=0; BD d; int r[4]={0,0,240,180},y; float rc[4]; int u; G(GdipCreateBitmapFromScan0)(240,180,0,0x21808,0,&bm); G(GdipGetImageGraphicsContext)(bm,&gr); G(GdipGraphicsClear)(gr,-1); G(GdipCreateMetafileFromEmf)(CopyEnhMetaFileA(h,0),1,&mf); *st=G(GdipDrawImageRectI)(gr,mf,0,0,240,180); G(GdipDeleteGraphics)(gr); G(GdipBitmapLockBits)(bm,r,1,0x21808,&d); for(y=0;y<180;y++)memcpy(out+y*720,(char*)d.scan+y*d.stride,720); G(GdipBitmapUnlockBits)(bm,&d); G(GdipDisposeImage)(mf); G(GdipDisposeImage)(bm); }
static void direct(HMODULE g,int k,BYTE*out){ void*bm=0,*gr=0; BD d; int r[4]={0,0,240,180},y; FILE*q=o; G(GdipCreateBitmapFromScan0)(240,180,0,0x21808,0,&bm); G(GdipGetImageGraphicsContext)(bm,&gr); G(GdipGraphicsClear)(gr,-1); o=fopen("NUL","wb"); draw(g,gr,k); fclose(o); o=q; G(GdipDeleteGraphics)(gr); G(GdipBitmapLockBits)(bm,r,1,0x21808,&d); for(y=0;y<180;y++)memcpy(out+y*720,(char*)d.scan+y*d.stride,720); G(GdipBitmapUnlockBits)(bm,&d); G(GdipDisposeImage)(bm); }
static int dif(BYTE*a,BYTE*b){ int i,n=0; for(i=0;i<240*180;i++)n+=memcmp(a+3*i,b+3*i,3)!=0; return n; }
int main(int c,char**v){ GSI si={1}; ULONG_PTR t; HMODULE A,B; int k,only=c>3?atoi(v[3]):-1; SetErrorMode(0x8003); SetUnhandledExceptionFilter(crash); o=fopen("C:\\GFIX.TXT","wb"); CoInitialize(0); A=LoadLibraryA(v[1]); B=LoadLibraryA(v[2]); L("ms %p other %p\n",A,B); P(A,GdiplusStartup)(&t,&si,0); P(B,GdiplusStartup)(&t,&si,0);
 for(k=0;k<N;k++){ HMODULE g=A; void*mf=0,*gr=0; HENHMETAFILE h=0; float fr[4]={0,0,240,180}; HDC dc=GetDC(0); int i,a=0,b=0,w=0,mk=0; if(only>=0&&k!=only)continue; cur=k; who=0; L("%d %s:",k,nm[k]); G(GdipRecordMetafile)(dc,4,fr,2,0,&mf); G(GdipGetImageGraphicsContext)(mf,&gr); draw(g,gr,k); G(GdipDeleteGraphics)(gr); L(" get %d",G(GdipGetHemfFromMetafile)(mf,&h)); types(h);
  play(A,h,px[0],&st[0]); who=1; play(B,h,px[1],&st[1]);
  for(i=0;i<240*180;i++){ BYTE*p=px[0]+3*i,*q=px[1]+3*i; int e=p[0]!=255||p[1]!=255||p[2]!=255,f=q[0]!=255||q[1]!=255||q[2]!=255; a+=e;b+=f; w+=memcmp(p,q,3)!=0; if(q[0]==255&&!q[1]&&q[2]==255)mk++; } L(" | ms %d px, ours %d px, differ %d, status %d/%d mark %d",a,b,w,st[0],st[1],mk); direct(A,k,px[2]); direct(B,k,px[3]); L(" || direct ms-ours %d, ms play-direct %d, ours play-direct %d\n",dif(px[2],px[3]),dif(px[0],px[2]),dif(px[1],px[3]));
  if(only>=0){ int m; for(m=0;m<2;m++){ char n[60]; FILE*f; sprintf(n,"C:\\RP%d.RAW",m); f=fopen(n,"wb"); fwrite(px[m],1,sizeof px[m],f); fclose(f);} { UINT n=GetEnhMetaFileBits(h,0,0); BYTE*z=malloc(n); FILE*f=fopen("C:\\RP.EMF","wb"); GetEnhMetaFileBits(h,n,z); fwrite(z,1,n,f); fclose(f);} }
  DeleteEnhMetaFile(h); }
 L("DONE\n"); fclose(o); ExitProcess(0); }
