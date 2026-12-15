/* lnkprobe.c: the steps of Chromium's base::win::CreateOrUpdateShortcutLink (base/win/shortcut.cc) on Windows 98 with
 * kexnt, each HRESULT logged - Google Chrome's setup reported "Failed: Creating all-users Desktop/Start menu shortcut".
 * Also the folders it asks for (SHGetFolderPathW CSIDL_COMMON_DESKTOPDIRECTORY / COMMON_PROGRAMS / APPDATA).
 * Output C:\LNKPROBE.TXT. Run with a Windows 10 KernelEx profile (as Chrome's setup). */
#define COBJMACROS
#define UNICODE
#include <windows.h>
#include <shlobj.h>
#include <stdio.h>
static const GUID IID_IPropertyStore_ = {0x886D8EEB,0x8CF2,0x4446,{0x8D,0x02,0xCD,0xBA,0x1D,0xBD,0xCF,0x99}};
int main(void)
{
    FILE *f = fopen("C:\\LNKPROBE.TXT", "w"); IShellLinkW *sl = NULL; IPersistFile *pf = NULL; IUnknown *ps = NULL, *ps2 = NULL;
    HRESULT hr; WCHAR path[MAX_PATH]; int csidl[] = { CSIDL_COMMON_DESKTOPDIRECTORY, CSIDL_COMMON_PROGRAMS, CSIDL_APPDATA, CSIDL_DESKTOPDIRECTORY, CSIDL_PROGRAMS }, i;
    if (!f) return 1;
    fprintf(f, "CoInitialize %08lx\n", CoInitialize(NULL));
    for (i = 0; i < 5; i++) { path[0] = 0; hr = SHGetFolderPathW(NULL, csidl[i], NULL, 0, path); fprintf(f, "SHGetFolderPathW(%d) %08lx %ls\n", csidl[i], hr, path); }
    hr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl); fprintf(f, "CoCreateInstance(IShellLinkW) %08lx\n", hr);
    if (!sl) return 2;
    fprintf(f, "QI IPersistFile %08lx\n", IShellLinkW_QueryInterface(sl, &IID_IPersistFile, (void **)&pf));
    fprintf(f, "SetPath %08lx\n", IShellLinkW_SetPath(sl, L"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"));
    fprintf(f, "SetWorkingDirectory %08lx\n", IShellLinkW_SetWorkingDirectory(sl, L"C:\\Program Files\\Google\\Chrome\\Application"));
    fprintf(f, "SetArguments %08lx\n", IShellLinkW_SetArguments(sl, L"--source-shortcut-location=desktop"));
    fprintf(f, "SetDescription %08lx\n", IShellLinkW_SetDescription(sl, L"Access the Internet"));
    fprintf(f, "SetIconLocation %08lx\n", IShellLinkW_SetIconLocation(sl, L"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", 0));
    fprintf(f, "QI IPropertyStore from IShellLinkW %08lx\n", IShellLinkW_QueryInterface(sl, &IID_IPropertyStore_, (void **)&ps));
    if (pf) fprintf(f, "QI IPropertyStore from IPersistFile %08lx\n", IPersistFile_QueryInterface(pf, &IID_IPropertyStore_, (void **)&ps2));
    if (pf) fprintf(f, "Save %08lx\n", IPersistFile_Save(pf, L"C:\\WINDOWS\\All Users\\Desktop\\LnkProbe.lnk", TRUE));
    fclose(f); return 0;
}
