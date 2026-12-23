/* gdib.c - GetDIBits in parts against the whole, bottom-up and top-down, from DIB sections and a compatible bitmap (-> C:\GDIB.TXT). */
#include <windows.h>
#include <stdio.h>
#define W 700
#define H 50
static BYTE full[W*H*4+4096], part[W*H*4+4096];
int main(void){ FILE*o=fopen("C:\\GDIB.TXT","w"); int src,neg,bpp,i,x; HDC d=CreateCompatibleDC(0),sd=GetDC(0);
 for(src=0;src<3;src++){ HBITMAP b; if(src==2)b=CreateCompatibleBitmap(sd,W,H); else { BITMAPINFO q={{40,W,src?-H:H,1,32,0}}; void*p; b=CreateDIBSection(0,&q,0,&p,0,0);} { HGDIOBJ q=SelectObject(d,b); for(i=0;i<H;i++)for(x=0;x<W;x+=7) SetPixel(d,x,i,RGB(i*5,x&255,(i*x)&255)); SelectObject(d,q);} GdiFlush();
  for(neg=0;neg<2;neg++) for(bpp=16;bpp<=32;bpp+=8){ BITMAPINFO q; int st,r,rr=0,n=7; memset(&q,0,sizeof q); q.bmiHeader.biSize=40;q.bmiHeader.biWidth=W;q.bmiHeader.biHeight=neg?-H:H;q.bmiHeader.biPlanes=1;q.bmiHeader.biBitCount=bpp; st=((W*bpp+31)/32)*4; memset(full,1,sizeof full);memset(part,1,sizeof part);
   r=GetDIBits(d,b,0,H,full,&q,0); for(i=0;i<H;i+=n){ int m=H-i<n?H-i:n; BITMAPINFO q2=q; q2.bmiHeader.biSizeImage=0; rr+=GetDIBits(d,b,i,m,part+i*st,&q2,0);} 
   { int same=!memcmp(full,part,st*H); int rev=1,k; for(k=0;k<H;k+=n){int m=H-k<n?H-k:n; if(memcmp(full+(H-k-m)*st,part+k*st,m*st))rev=0;} fprintf(o,"src %d neg %d bpp %d: full %d parts %d same %d, parts from the other end %d\n",src,neg,bpp,r,rr,same,rev);} } DeleteObject(b);} fclose(o); return 0;}
