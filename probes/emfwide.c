/* emfwide.c - EnumEnhMetaFile with rectangles past 16 bits: divided rectangle with the viewport scaled up against the plain call; where the black
 * square lands and what LPtoDP answers inside (-> C:\ENK.TXT). */
#include <windows.h>
#include <stdio.h>
static FILE *f; static int nn; static POINT q[2];
static SIZE ve,we; static POINT vo,wo,q3; static int CALLBACK cb(HDC d,HANDLETABLE*t,const ENHMETARECORD*r,int n,LPARAM l){ POINT z[2]={{0,0},{100,100}}; nn++; PlayEnhMetaFileRecord(d,t,r,n); if(r->iType!=EMR_EOF){ LPtoDP(d,z,2); q[0]=z[0]; q[1]=z[1]; q3.x=q3.y=250; LPtoDP(d,&q3,1); GetViewportExtEx(d,&ve); GetWindowExtEx(d,&we); GetViewportOrgEx(d,&vo); GetWindowOrgEx(d,&wo); } return 1; }
int main(void){ HDC s=GetDC(0),d,m=CreateCompatibleDC(s); HENHMETAFILE e; RECT fr={0,0,16000,16000}; static int sz[]={20000,30000,40000,60000,100000,30000}; int a,v,o; f=fopen("C:\\ENK.TXT","w");
 d=CreateEnhMetaFileA(s,0,&fr,0); SelectObject(d,GetStockObject(BLACK_BRUSH)); Rectangle(d,1,1,3,3); e=CloseEnhMetaFile(d); SelectObject(m,CreateCompatibleBitmap(s,400,400));
 for(o=0;o<2;o++) for(v=0;v<2;v++) for(a=0;a<6;a++){ int R=sz[a],k=1,x,y,x0=999,y0=999,x1=-1,y1=-1,r; RECT rc; SetMapMode(m,MM_TEXT); SetViewportOrgEx(m,0,0,0); SetWindowOrgEx(m,0,0,0); PatBlt(m,0,0,400,400,WHITENESS);
  if(v) while(R/k>32767) k*=2; if(a==5&&v) k=4;
  if(o) SetViewportOrgEx(m,100,50,0);
  if(v==1){SetMapMode(m,MM_ANISOTROPIC); SetWindowExtEx(m,1,1,0); SetViewportExtEx(m,k,k,0);}
  if(v==2){SetMapMode(m,MM_ANISOTROPIC); SetWindowExtEx(m,100,100,0); SetViewportExtEx(m,k*100,k*100,0);}
  SetRect(&rc,0,0,R/k,R/k); nn=0; SetLastError(0); r=EnumEnhMetaFile(m,e,cb,0,&rc); { DWORD le=GetLastError(); SetViewportOrgEx(m,0,0,0); SetMapMode(m,MM_TEXT); for(y=0;y<400;y+=2)for(x=0;x<400;x+=2) if(!GetPixel(m,x,y)){if(x<x0)x0=x;if(x>x1)x1=x;if(y<y0)y0=y;if(y>y1)y1=y;}
  { int px=160*GetDeviceCaps(s,HORZRES)/GetDeviceCaps(s,HORZSIZE); fprintf(f,"org %d var %d rect %d k %d: r %d le %lu n %d black %d,%d-%d,%d right %d-%d LP0 %ld,%ld LP100 %ld,%ld LP250 %ld,%ld ve %ld,%ld we %ld,%ld vo %ld,%ld wo %ld,%ld\n",o,v,R,k,r,le,nn,x0,y0,x1,y1,R/px,R*3/px,q[0].x,q[0].y,q[1].x,q[1].y,q3.x,q3.y,ve.cx,ve.cy,we.cx,we.cy,vo.x,vo.y,wo.x,wo.y);} } }
 fclose(f); return 0;}
