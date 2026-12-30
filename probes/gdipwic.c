/* gdipwic.c - KernelEx-NG probe: logs what a picture decoder asks of the stream that it reads.
 * The log is C:\GFIX.TXT. build: i686-w64-mingw32-gcc -O1 -w -s -o GDIPWIC.EXE gdipwic.c -lgdi32 -lole32 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <initguid.h>
#include <wincodec.h>
#include <shlwapi.h>
#include <stdio.h>
static FILE*o; static IStream*in; static int quiet;
#define L(...) do{ if(!quiet){ fprintf(o,__VA_ARGS__); fflush(o);} }while(0)
static HRESULT WINAPI qi(IStream*t,REFIID r,void**p){ if(IsEqualGUID(r,&IID_IUnknown)||IsEqualGUID(r,&IID_IStream)||IsEqualGUID(r,&IID_ISequentialStream)){*p=t;return 0;} L("  QI {%08lx-%04x}\n",r->Data1,r->Data2); *p=0; return E_NOINTERFACE; }
static ULONG WINAPI ar(IStream*t){return 2;} static ULONG WINAPI rl(IStream*t){return 1;}
static HRESULT WINAPI rd(IStream*t,void*b,ULONG n,ULONG*g){ ULONG k=0; HRESULT h=IStream_Read(in,b,n,&k); if(g)*g=k; L("  Read %lu -> %08lx got %lu%s\n",n,h,k,g?"":" (no count)"); return h; }
static HRESULT WINAPI wr(IStream*t,const void*b,ULONG n,ULONG*g){ HRESULT h=IStream_Write(in,b,n,g); L("  Write -> %08lx\n",h); return h; }
static HRESULT WINAPI sk(IStream*t,LARGE_INTEGER m,DWORD w,ULARGE_INTEGER*g){ HRESULT h=IStream_Seek(in,m,w,g); L("  Seek %ld from %lu -> %08lx pos %ld:%ld\n",(long)m.QuadPart,w,h,g?(long)g->HighPart:-1,g?(long)g->LowPart:-1); return h; }
static HRESULT WINAPI ss(IStream*t,ULARGE_INTEGER s){ L("  SetSize\n"); return IStream_SetSize(in,s); }
static HRESULT WINAPI cp(IStream*t,IStream*d,ULARGE_INTEGER n,ULARGE_INTEGER*a,ULARGE_INTEGER*b){ L("  CopyTo\n"); return IStream_CopyTo(in,d,n,a,b); }
static HRESULT WINAPI cm(IStream*t,DWORD f){ L("  Commit\n"); return IStream_Commit(in,f);} static HRESULT WINAPI rv(IStream*t){ L("  Revert\n"); return IStream_Revert(in);}
static HRESULT WINAPI lk(IStream*t,ULARGE_INTEGER a,ULARGE_INTEGER b,DWORD c){ HRESULT h=IStream_LockRegion(in,a,b,c); L("  Lock %08lx\n",h); return h;} static HRESULT WINAPI ul(IStream*t,ULARGE_INTEGER a,ULARGE_INTEGER b,DWORD c){ HRESULT h=IStream_UnlockRegion(in,a,b,c); L("  Unlock %08lx\n",h); return h; }
static HRESULT WINAPI st(IStream*t,STATSTG*s,DWORD f){ HRESULT h=IStream_Stat(in,s,f); L("  Stat flag %lu -> %08lx type %lu size %lu mode %lx locks %lx\n",f,h,s->type,s->cbSize.LowPart,s->grfMode,s->grfLocksSupported); return h; }
static HRESULT WINAPI cl(IStream*t,IStream**p){ HRESULT h=IStream_Clone(in,p); L("  Clone -> %08lx\n",h); return h; }
static IStreamVtbl v={qi,ar,rl,rd,wr,sk,ss,cp,cm,rv,lk,ul,st,cl}; static IStream w={&v};
int main(int c,char**a){ int i,m; HMODULE d,s; IWICImagingFactory*f=0; o=fopen("C:\\GFIX.TXT","wb"); CoInitialize(0); d=LoadLibraryA("windowscodecs.dll"); s=LoadLibraryA("shlwapi.dll");
 { char b[300]=""; HRESULT h=((HRESULT(WINAPI*)(UINT,IWICImagingFactory**))GetProcAddress(d,"WICCreateImagingFactory_Proxy"))(WINCODEC_SDK_VERSION,&f); GetModuleFileNameA(d,b,300); L("factory %08lx %s\n",h,b); }
 for(i=1;i<c;i++) for(m=0;m<4;m++){ WCHAR n[260]; HRESULT h; IWICBitmapDecoder*k=0; HGLOBAL g; static const char*N[]={"file stream wrapped","file stream direct","memory stream","file stream own QI"}; char sg[4]; ULONG r; const GUID*F;
  static const DWORD md[]={STGM_SHARE_DENY_WRITE|STGM_READ|STGM_FAILIFTHERE,STGM_SHARE_DENY_WRITE|STGM_READ|STGM_FAILIFTHERE,0,STGM_READ};
  MultiByteToWideChar(0,0,a[i],-1,n,260); in=0; 
  if(m==2){ HANDLE x=CreateFileA(a[i],GENERIC_READ,1,0,3,0,0); DWORD z=GetFileSize(x,0); g=GlobalAlloc(2,z); ReadFile(x,GlobalLock(g),z,&r,0); GlobalUnlock(g); CloseHandle(x); h=CreateStreamOnHGlobal(g,1,&in); }
  else h=((HRESULT(WINAPI*)(LPCWSTR,DWORD,IStream**))GetProcAddress(s,"SHCreateStreamOnFileW"))(n,md[m],&in);
  L("%s: %s open %08lx\n",a[i],N[m],h); if(FAILED(h)||!in)continue;
  { LARGE_INTEGER z={{0}}; IStream_Read(in,sg,4,&r); IStream_Seek(in,z,0,0); }
  F=sg[0]=='B'?&GUID_ContainerFormatBmp:sg[0]=='G'?&GUID_ContainerFormatGif:sg[0]=='I'?&GUID_ContainerFormatTiff:(BYTE)sg[0]==0xff?&GUID_ContainerFormatJpeg:&GUID_ContainerFormatPng;
  h=IWICImagingFactory_CreateDecoder(f,F,NULL,&k); L(" CreateDecoder %08lx\n",h); if(!k)continue;
  h=IWICBitmapDecoder_Initialize(k,m==1?in:&w,WICDecodeMetadataCacheOnLoad); L(" Initialize %08lx\n",h);
  { IWICBitmapFrameDecode*fr=0; UINT x=0,y=0; HRESULT q; quiet=1; q=IWICBitmapDecoder_GetFrame(k,0,&fr); if(fr)IWICBitmapFrameDecode_GetSize(fr,&x,&y); quiet=0; L(" GetFrame %08lx %ux%u\n",q,x,y); }
 } fclose(o); ExitProcess(0); }
