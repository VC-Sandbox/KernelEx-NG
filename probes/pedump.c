/* pedump <pe file> <rva hex> <bytes hex> <out>: raw bytes of a PE image at an RVA, read from the file (to disassemble a big DLL on the host without copying it out of the VM). Subsystem 4.0. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
int main(int c, char **v){ FILE *f=fopen(v[1],"rb"), *o=fopen(v[4],"wb"); IMAGE_DOS_HEADER d; IMAGE_NT_HEADERS32 nt; IMAGE_SECTION_HEADER s; DWORD rva=strtoul(v[2],0,16), n=strtoul(v[3],0,16); int i; static char b[1<<20];
 fread(&d,sizeof d,1,f); fseek(f,d.e_lfanew,SEEK_SET); fread(&nt,sizeof nt,1,f);
 for(i=0;i<nt.FileHeader.NumberOfSections;i++){ fseek(f,d.e_lfanew+4+sizeof(IMAGE_FILE_HEADER)+nt.FileHeader.SizeOfOptionalHeader+i*sizeof s,SEEK_SET); fread(&s,sizeof s,1,f);
  if(rva>=s.VirtualAddress && rva<s.VirtualAddress+s.SizeOfRawData){ fseek(f,rva-s.VirtualAddress+s.PointerToRawData,SEEK_SET); fread(b,1,n,f); fwrite(b,1,n,o); fclose(o); return 0; } }
 return 1; }
