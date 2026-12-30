/* peiat <pe file> <iat rva hex> [count]: names of the imports whose IAT slots are at rva .. rva+4*count (subsystem 4.0) */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static FILE *f; static IMAGE_SECTION_HEADER sec[96]; static int ns;
static long off(DWORD rva){ int i; for(i=0;i<ns;i++) if(rva>=sec[i].VirtualAddress && rva<sec[i].VirtualAddress+sec[i].SizeOfRawData) return rva-sec[i].VirtualAddress+sec[i].PointerToRawData; return -1; }
static void rd(DWORD rva, void *b, int n){ fseek(f, off(rva), SEEK_SET); fread(b,1,n,f); }
int main(int c, char **v){ IMAGE_DOS_HEADER d; IMAGE_NT_HEADERS32 nt; IMAGE_IMPORT_DESCRIPTOR id; DWORD lo, hi, a; int k;
 f=fopen(v[1],"rb"); lo=strtoul(v[2],0,16); hi=lo+4*(c>3?atoi(v[3]):1);
 fread(&d,sizeof d,1,f); fseek(f,d.e_lfanew,SEEK_SET); fread(&nt,sizeof nt,1,f);
 ns=nt.FileHeader.NumberOfSections; fseek(f,d.e_lfanew+4+sizeof(IMAGE_FILE_HEADER)+nt.FileHeader.SizeOfOptionalHeader,SEEK_SET); fread(sec,sizeof(sec[0]),ns,f);
 for(a=nt.OptionalHeader.DataDirectory[1].VirtualAddress;;a+=sizeof id){ char dll[64]; rd(a,&id,sizeof id); if(!id.Name) break; rd(id.Name,dll,63); dll[63]=0;
  for(k=0;;k++){ DWORD t, slot=id.FirstThunk+4*k; rd((id.OriginalFirstThunk?id.OriginalFirstThunk:id.FirstThunk)+4*k,&t,4); if(!t) break;
   if(slot>=lo && slot<hi){ char nm[80]; if(t&0x80000000) sprintf(nm,"#%lu",t&0xffff); else { rd(t+2,nm,79); nm[79]=0; } printf("%08lx %s!%s\n",slot,dll,nm);} } }
 return 0; }
