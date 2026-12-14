/* dfreq.c - build 198: what EnumDisplaySettings(A/W) reports for the current mode and the first modes (refresh rate).
 * Windows 98: frequency 0 everywhere, ENUM_CURRENT_SETTINGS returns TRUE with an all-zero DEVMODE. Writes C:\DFREQ.TXT. */
#include <windows.h>
#include <stdio.h>
int main(void){
  DEVMODEA a; DEVMODEW w; DISPLAY_DEVICEW dd; int i; FILE *o=fopen("C:\\DFREQ.TXT","w");
  memset(&a,0,sizeof a); a.dmSize=sizeof a;
  fprintf(o,"A cur: %d freq %lu %lux%lu bpp %lu fields %08lx\n",EnumDisplaySettingsA(NULL,ENUM_CURRENT_SETTINGS,&a),a.dmDisplayFrequency,a.dmPelsWidth,a.dmPelsHeight,a.dmBitsPerPel,a.dmFields);
  memset(&w,0,sizeof w); w.dmSize=sizeof w;
  fprintf(o,"W cur: %d freq %lu %lux%lu\n",EnumDisplaySettingsW(NULL,ENUM_CURRENT_SETTINGS,&w),w.dmDisplayFrequency,w.dmPelsWidth,w.dmPelsHeight);
  memset(&dd,0,sizeof dd); dd.cb=sizeof dd;
  if(EnumDisplayDevicesW(NULL,0,&dd,0)){ memset(&w,0,sizeof w); w.dmSize=sizeof w;
    fprintf(o,"W dev %ls: %d freq %lu\n",dd.DeviceName,EnumDisplaySettingsW(dd.DeviceName,ENUM_CURRENT_SETTINGS,&w),w.dmDisplayFrequency);
    for(i=0;i<6;i++){ memset(&w,0,sizeof w); w.dmSize=sizeof w; if(!EnumDisplaySettingsW(dd.DeviceName,i,&w))break; fprintf(o," mode %d: %lux%lu %lu bpp freq %lu\n",i,w.dmPelsWidth,w.dmPelsHeight,w.dmBitsPerPel,w.dmDisplayFrequency);} }
  else fprintf(o,"EnumDisplayDevicesW failed %lu\n",GetLastError());
  fclose(o); return 0; }
