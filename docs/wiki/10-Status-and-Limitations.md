# 10. Status and limitations

State at build 131–132. For the per-build details, see `new_stubs/ARCHITECTURE.md`.

## Programs

| Program | State |
|---|---|
| Chromium/Chrome 159 (ia32) | starts, browses, downloads, file dialogs, translucent menus; Discord web works and voice connects (AVX must be hidden); child processes and IPC work; Crashpad starts and writes crash dumps (build 169); first tab no longer stays blank (build 175); a 10-minute 12-tab session runs without a crash; a browser that crashes while closing now ends instead of blocking the Windows shutdown (build 185); browser and tab processes that hung while closing (abandoned SRW lock, thread created during exit) end, and the rare browser death at platform_channel.cc:71 (error 8) is fixed (build 187); the component updater no longer stops the browser after ~80 s: Chromium reads an NT-only part of the thread block to check COM, and kexnt answers that check (build 188, debug-register breakpoint, no code changed); with SoftGPU's OpenGL (`--use-gl=angle`), SoftGPU's Mesa 23.1 build can abort the browser when it opens a New Tab page - use `--disable-gpu` or SoftGPU's Mesa 25.1 build; runs WITHOUT `--no-sandbox`: sandbox support is on by default (`HKLM\Software\KernelEx\KexNG` `SandboxEnforce`=0 or `TOOLS\SANDBOX\SBXOFF.REG` turns it off); with it off Chromium needs `--no-sandbox`; Google Chrome from Google's own online and offline installers (build 206): installs with shortcuts, its system updater runs (services started for COM), starts (private side-by-side DLLs), plays non-DRM YouTube video, uninstalls from Add/Remove Programs (Installer\\setup.exe is deleted at the next restart since build 216); Widevine DRM does not work (its CDM expects an exception when it writes its read-only section); a Windows 98 VMM double free (several processes mapping one open file - Chrome's fonts) that froze the VM after a few sessions is avoided with private copies; the sandbox support it cannot do without is on for it by default since build 216 (`SandboxEnforce` not set; before, it closed a few seconds after its shortcut was opened unless `SBXON.REG` had been used); updates itself since build 216 (its 443 MB package is read into the program's own memory when the shared arena has no room; the new version is used after the next restart of Windows, because Windows 98 does not let a running program's file be replaced) |
| Microsoft Edge 159 (ia32) | the enterprise MSI installs by double-clicking since build 216, the small web installer `MicrosoftEdgeSetup.exe` since build 219 (it cannot open Edge itself afterwards: Windows 98's Explorer does not offer the interface it uses; the desktop icon works); starts and browses; sandbox support is on for it by default (Edge stops when Windows refuses a mitigation policy); uninstalls from Add/Remove Programs (its installed `setup.exe` is shown Windows 10 1607: from 1709 on it takes Edge for a part of Windows and refuses); its network service runs in its sandbox and may write only the folders the browser grants it (also Chrome and Chromium; before, the first page stayed blank with the sandbox on) |
| Microsoft Office 2007 Enterprise (build 195) | installs (setup.exe with a Windows XP SP3 rule); Word, Excel, PowerPoint, Access, Publisher start and close; KEXSETUP adds the program rules; needs IE 6 SP1 with Outlook Express; Outlook sets up a mail account, fetches, sends and deletes mail (up to build 226 it crashed in about half of all closings, without harm to its mail file); OneNote makes and keeps pages (since the build after 222 also without IE 6, but sections with a password need IE 6; before, it crashed at its start there, and its page was not painted completely); the Setup product-key page and Activation Wizard open; InfoPath works; Groove starts, creates an account, logs in and exits normally (new workspaces need activation) (KernelEx MSFTEDIT.DLL stand-in; low-level keyboard hook accepted but never called, so no keystroke-based idle detection) (pictures shown since build 204). Without an accepted key Office enters reduced functionality mode once its trial starts are used up. Rechecked on the Office 2010 work (2026-12-20): all nine programs start; Repair (`setup.exe /repair ENTERPRISE`) completes, with the Office Source Engine now run as a real service and stopped at shutdown. A disc whose autorun is an AutoHotkey launcher that checks for an administrator works when the launcher is set to Windows XP (LockServiceDatabase; before: "You must be an Administrator to install Office 2007"). Exit Groove (it starts with Windows) before a Repair or an update: files in use are replaced at the restart through WININIT.INI, which Windows Installer 2.0 for Windows 9x writes with short names, and Windows 98 then keeps only the short name (GrooveUtil.dll becomes GROOVE~N.DLL and Groove no longer starts) |
| Microsoft Office 2010 Professional Plus | installs with Office's own setup (setup.exe with a Windows XP SP3 rule). Pieces: LocalAlloc 8-byte alignment (OSPPC.DLL's RPC reply reader), GetThreadIOPendingFlag / UserHandleGrantAccess (MSO.DLL), KEXSETUP OFFICE14 rules (MSO.DLL needs Windows XP or later; Office's own USP10.DLL), the MOFCOMP.EXE stand-in (setup's commit action for the licensing WMI provider; without WMI it failed and Windows Installer 2.0 rolled back part of the registry), SERVICE_CONTROL_SHUTDOWN for services at Windows shutdown (OSPPSVC's token store was lost - 'Token Store found to be corrupt'), DeleteTimerQueueEx use-after-free in KernelEx 4.5.2, CredMarshal/UnmarshalCredentialW (Outlook). Word types text, Excel calculates, PowerPoint edits slides (MSO draws text runs with ModifyWorldTransform(MWT_LEFTMULTIPLY), which KernelEx 4.5.2 refused; kexnt now applies the exact matrix to the text), Outlook sets up a POP3/SMTP account (Test Account Settings passes), receives and sends mail (2026-12-20: COM's CLSID_ManualResetEvent, a second view of a file at an offset, RPC interface security callbacks run before each call as on NT - OSPPSVC loads its license store there - and the hang watcher no longer asks Windows 98 for GW_ENABLEDPOPUP of a child window, which froze the desktop; GlobalSize reports the size asked for, as on NT - Windows 98's rounded size put 1-3 junk characters after plain-text mail in Word's reading pane; COMCTL32's SetWindowSubclass/GetWindowSubclass/RemoveWindowSubclass/DefSubclassProc by name - Windows 98's COMCTL32 exports them by ordinal only, so MSO could not subclass the main windows and Office kept the Windows caption instead of its own title bar, red on an unactivated copy). With a valid trial license (a fresh installation) builds 210-213 said 'cannot verify the license for this product' in every program: Office authenticates its licensing service with an AES-256 key, which Windows 98's CryptoAPI lacks; kexnt now provides AES keys on PROV_RSA_AES handles. Service Pack 2 is applied by setup (patches made for Windows Installer 3 were refused by 2.0 and are now adapted). OneNote 2010 opens, takes text, pen strokes, highlighter and shapes (build 214): Office's setup now installs its own ink component (InkObj, WISPTIS) on Windows 98, whose missing pieces kexnt supplies; audio notes record once Microsoft's Windows Media Format 9 runtime (for Windows 98 SE) is installed (checked with a test sound input that delivers a known tone: recordings up to 2:45, playback, pause, closing and reopening; not with a real microphone). In OneNote's audio options choose "Windows Media Audio 9 Voice" or "Professional": with "Windows Media Audio 9" OneNote shows no formats and records at 4 kbps. If recordings sound poor, open these options and press OK once with "Windows Media Audio 9 Voice" shown: the page can show it although 4 kbps is still in use. "OneNote cannot record audio" also appears when the sound card's Windows 98 driver has no recording line in its mixer. OneNote and Outlook no longer keep the processor busy when idle. InfoPath 2010 (Filler and Designer) and Picture Manager start from build 215 on. With .NET Framework 3.5 installed, setup ended with error 1304/2350/1334 and Excel, PowerPoint, OneNote and Publisher did not start up to build 214 (fixed). PowerPoint no longer leaves parts of a text box's frame on the slide (build 217). Outlook's junk filter (High level, Block Sender, Not Junk), Auto Account Setup, the people pane and the Mail control panel applet work from build 217 on; the people pane's message and appointment lists stay empty because they need Windows Search 4. Exchange: the wizard, Autodiscover and the first RPC contact with the endpoint mapper work against test listeners, a real server was not available; Outlook Anywhere (RPC over HTTP), and with it Exchange 2013 and later, is impossible with Windows 98's RPC. OneNote: selecting ink with the lasso and closing after drawing no longer crash; "Ink to Text" does nothing, because Office includes no handwriting recognizer. Contextual spelling works in Word and Outlook; OneNote 2010 has no such option. Clip Organizer (collections, search in local clips, adding pictures, clips into Word and PowerPoint) and Outlook's search box work from build 217 on; Outlook reads the messages itself, without an index. From the same build on, Outlook's 'A program is trying to access...' question shows its text, and contact cards are drawn correctly when the folder is opened again. Known limits: after scrolling or a partial repaint, Excel charts show their labels some pixels off (hundreds of pixels in build 215) until the whole chart is drawn again; on a 640x480 screen the Clip Art pane is too low for one row of clips and draws over its frame (Ctrl+F1 hides the ribbon and makes room); Office's upload program MSOSYNC.EXE can stop answering, and Windows then reports 'This program is not responding' in a box without a title when it shuts down - once MSOSYNC is ended, Windows shuts down. SharePoint Workspace 2010 (Groove) starts, creates an account and opens its Launchbar from build 215 on; creating the account waits several minutes for Microsoft's server, which no longer exists. A volume-license copy asks for KMS activation (0x8007251D: no KMS server in DNS), as on XP. Microsoft's WMI Core 1.5 for 9x must NOT be installed first: its mofcomp replaces the stand-in and rejects Office's MOF ('HostingModel', Windows XP's WMI); WMI 1.5 also fails ('Out of memory') with 2 GB of RAM (Windows 98 caps RAM plus page file at 2 GB). Under setup, mofcomp and WINMGMT inherited setup's XP SP3 configuration and WINMGMT crashed in kexnt's NdrDllGetClassObject (fixed) |
| Mypal 29 | works (address bar, history, web fonts); window drags no longer smear (build 165) |
| Mypal 78.1.2 | starts, browses (HTTPS), plays H.264 and VP9 video in software (360p smooth, 480p with dropped frames on a 1.6 GHz Pentium M; AV1 not offered); saves its settings files and closes normally (build 208; before, closing froze for a minute and ended in Mypal's shutdown-watchdog crash box); closes within a few seconds (build 211; before, its tab processes were killed after about 20 s or stayed behind); GPU acceleration: not available on Windows 98 (DirectX 6.1-era / OpenGL 1.x drivers), see OpenGL below |
| Firefox 52.9 ESR | installs; browser start was crashing (older notes) |
| Firefox 115 ESR | installs, starts, address bar and popups work, loads HTTPS pages |
| Firefox 162.0.2 (ia32) | from build 222 on: installs with Mozilla's offline setup (`Firefox Setup 162.0.2.exe`, keep that name: the setup's rule goes by it), also over an older Firefox; starts with its sandboxed child processes, loads HTTPS pages, web fonts and images, plays YouTube video after a click (Firefox blocks autoplay), closes with no process left. Tested in the VM with software drawing; the first start after the installation takes up to half a minute. Firefox writes into a part of the thread block that only Windows NT has; kexnt leaves that store out with a processor breakpoint (before, it damaged Windows' own memory and could stop the whole system) |
| Pale Moon 35 | installs, starts, loads pages; Places (bookmarks/history) and address bar work |
| Basilisk | starts and loads pages; window drags no longer smear (build 165), scrolling no longer loses page content (build 166) and rotated text is drawn rotated (build 167); Basilisk starts and loads pages on a real Windows 98 SE PC, also where Windows 2000's DNSAPI.DLL is installed, and a function an api-ms-win DLL cannot find no longer breaks USER.EXE (build 207); Basilisk identifies the graphics card (vendor, device, driver version) instead of blocking every GPU feature as "unknown device vendor" (build 208) |
| Supermium 150-r4 (ia32) | from build 222 on: installs with its own setup (`supermium_150_32_setup.exe`, with shortcuts), starts from its shortcut with its sandbox and without extra options, loads HTTPS pages, plays YouTube video, closes with no process left. KEXSETUP sets its Windows version for the folder the setup offers (`Program Files\Supermium`); in another folder or as the portable zip, set `chrome.exe` to Windows 10 21H2 on its KernelEx page. The crash handler ends at the very first start, because the profile folder does not exist yet; it runs from the second start on |
| Visual C++ 2010 / 2013 / 2015–2022 redistributables | install; programs using them start |
| K-Lite Codec Pack 20.2 + Windows Media Player | installs (Icaros thumbnail add-on cannot register - choose "Ignore"); WMP plays H.264/HEVC MP4, VP9 WebM/MKV, AV1 MKV; with the subtitle filter (VSFilter) installed since build 200 |
| VLC 3 | plays |
| DirectX 9.0c (December 2006 redistributable) | installs completely, Managed DirectX included (build 209; build 208 crashed in that step) |
| Geometry Dash 2.1 (build 198) | menu with background and animations, music and sound, levels open and play (needs the Visual C++ 2008, 2010 and 2013 runtimes); speed depends on the OpenGL driver |
| .NET Framework 3.5 SP1 | the offline setup (`dotnetfx35.exe /q /norestart`) installs on a clean Windows 98 SE, including Microsoft's Windows Imaging Component, which the setup installs itself with Windows XP's hotfix installer. Console programs, LINQ, WinForms, WCF (HTTP and net.tcp), WPF (windows, XAML, data binding, RenderTargetBitmap/PNG), XPS documents, `LocalPrintServer` print queues and Workflow Foundation 3.0 run. The XPS Essentials Pack (an update of Windows XP's print spooler) is skipped on purpose. RSA keys of 1024 bits and more need Microsoft's 128-bit ("High Encryption") cryptographic providers, which Internet Explorer 6 installs: Windows 98 SE's own export-restricted Base provider refuses larger exchange keys (NTE_BAD_FLAGS) |
| .NET Framework 4.0 | installs (`dotNetFx40_Full_x86_x64.exe /q /norestart`). Like on Windows XP it needs two Microsoft components first: MSXML 3 (Internet Explorer 6 SP1 includes it, or MSXML 3.0 SP7; without it the setup closes right after its splash screen, and its log C:\WINDOWS\TEMP\Setup_*.html says "DOMDocument30 ... Class not registered"; the MSXML 6 that the .NET 3.5 SP1 setup installs cannot stand in for it) and the Windows Imaging Component (installed by the .NET 3.5 SP1 setup, or Microsoft's `WIC_x86_enu.exe`, which now installs on Windows 98; without it the setup says "You must install the 32-bit Windows Imaging Component"). console programs (LINQ, tasks, PLINQ, regular expressions, HTTP), runtime hosting, WinForms, WCF, WPF, XPS and Workflow Foundation 3 and 4 run. WinForms needs Microsoft's GDI+: with .NET 3.5 SP1 installed (its .NET 2.0 part brings one), .NET 4.x programs get it automatically; KernelEx-NG's own small gdiplus.dll is not enough. .NET 4.5 - 4.7 are untested. Windows Forms: `TextRenderer.DrawText` at a point drew nothing up to build 215 (Windows 98 cuts its unlimited rectangle to 16 bits); fixed in the next build |
| Java 7, 8u181, 8u513 | install from Oracle's offline setups (also on a plain 98 SE with Internet Explorer 5, build 168); files, NIO, threads, sockets, processes, Swing and deep recursion (StackOverflowError) run; Java 7/8 see Windows 98. Open: Java 8's update scheduler `jusched.exe` crashes at start |
| Java 11 (Temurin JDK 11.0.29, tested with build 182), Java 17 (Temurin JDK), Java 21 (Liberica JRE), 32-bit | run (build 170): `java`, `javac` and the same test set; Java 9+ sees Windows 8.1 (it refuses the 9x platform). Their MSI packages install by double-click (build 176: KEXMSI installs packages Windows Installer 2.0 cannot handle; all others still go to Windows 98's msiexec unchanged). Programs that run Java 9+ inside their own EXE (jpackage-style launchers with a bundled runtime) work since build 184 (tested with Temurin 17: JTest 12/12, Swing, HTTPS). There is no 32-bit Java 24 or later: OpenJDK removed the 32-bit Windows port in JDK 24 (JEP 479), so Java 21 is the last 32-bit LTS |
| Minecraft launchers (build 183): Prism Launcher 7.2 Legacy (last 32-bit, Qt 5), ATLauncher 3.4 | start, list the installed Java versions, download over HTTPS (news, version lists, modpacks). Playing needs a Microsoft account (not tested). Prism Launcher 8 and later are 64-bit only |
| Mojang's Minecraft.exe (bootstrap, build 186) | downloads its 32-bit Java runtime (jre-x86, 197 files) and launcher.jar over TLS 1.2 and starts Minecraft Launcher 1.6.93, the Java launcher Mojang still serves for 32-bit Windows. That launcher only knows Mojang accounts, which Microsoft has retired, so playing needs another launcher with Microsoft-account login (Prism Launcher). Before build 186 it waited forever (Windows 98's select() after WSAEventSelect, not WinHTTP: it uses its own libcurl) |
| HTTPS through Windows' TLS interface (SSPI/SChannel, build 186) | modern programs get KEXSCHAN.DLL (TLS 1.2 and 1.3, Mbed TLS): .NET 4.8 HttpWebRequest/WebClient/SslStream, curl 8.24 built with Schannel (also its default revocation check: OCSP/CRL), WinHTTP (sync and async, proxies, redirects). Windows 98 programs (Internet Explorer 6, Outlook Express) keep Windows 98's SChannel (SSL 3/TLS 1.0). Not done: the server side (AcceptSecurityContext), client certificates, renegotiation; WinHTTP has no NTLM/Negotiate, no proxy scripts (WPAD/PAC), no HTTP/2. Programs that pin TLS 1.0/1.1 only get TLS 1.2 |
| .NET Framework 4.8 | needs .NET 4.0 installed first (4.0 brings the mscoree.dll that Windows 7 has built in; KEXSETUP keeps it through the upgrade). Then it installs with Microsoft's offline installer (`NDP48-x86-x64-AllOS-ENU.exe`; KernelEx-NG verifies its SHA-256 signatures itself) and runs the whole .NET test suite (WPF in software rendering, which KEXSETUP selects unless you set `DisableHWAcceleration` yourself). ASP.NET registration reports the parts Windows 98 cannot have (IIS, NT accounts, services, performance counters) in its log; this does not stop the install. Native images (`ngen`) are generated and used. Removing it and installing it again work too |

## What cannot be fixed in a user-mode layer

- **AVX** and anything else that needs OS support for CPU state.
- **More than one CPU.**
- **Real security:** users, ACLs and integrity levels are answered consistently (one user with full rights), not
  enforced. Programs that sandbox themselves (Chromium-based ones; `KexNG\SandboxEnforce`=0 turns it off) get
  real restricted tokens, NT's access check, job limits, UI limits, window stations/desktops and the mitigations it
  asks for, applied by kexnt and - for files, registry writes, DOS disk access and DPMI - also in ring 0 by
  KXSBX.VXD. That is enforcement, NOT an isolation boundary: Windows 98 maps KERNEL32's objects and the 0-4 MB area
  into every process, lets 32-bit code run 16-bit code and reach I/O ports, and has no NX bit, so an exploit written
  for Windows 9x can still leave the sandbox (measured with probes/sbxprobe.c; details in ARCHITECTURE.md, M5).
- **Direct3D 9 shader model 2.0 on DirectX 8-class cards.** A Radeon 9000's Windows 98 driver offers vertex/pixel shader 1.1/1.4;
  programs that require 2.0 (Mypal 78's Direct3D 9 compositor) fall back to the CPU. A Direct3D 9 layer DLL (the separate
  GfxEx project) can be plugged in with `HKLM\Software\KernelEx\KexNG` `D3D9Layer` = its full path
  (build 211); Windows 98 programs are not affected.
- **Rare freezes under heavy browser use.** Build 216 fixed the ones whose cause was found (locks lost with an ended process, clock calls
  at shutdown, a disk storm at browser start); 45 minutes of opening and closing three browsers ran clean. Not explained: Windows 98
  restarted by itself once, and froze once in FIOLOG.VXD, the driver of its Task Monitor, which used a file record that had already been
  freed. Switching that off may help: `MSCONFIG`, Startup, untick TaskMonitor, restart.
- **DirectX 10+ / Direct3D 11 hardware rendering.** The stub DLLs report "no device", so programs fall back to
  software.
- **OpenGL 2.0 and later on old cards.** Windows 98's OpenGL drivers stop at GL 1.x (a Radeon 9000: GL 1.3, no shaders
  in GLSL, no framebuffer objects), so a browser's OpenGL compositor cannot start. KernelEx-NG ships no OpenGL of its
  own; an OpenGL layer DLL (the separate [GfxEx](https://github.com/VC-Sandbox/GfxEx) project) can be plugged in with `HKLM\Software\KernelEx\KexNG`
  `OpenGLLayer` = its full path (build 208). Modern programs that load opengl32.dll by name then get that layer;
  Windows 98 programs and programs with their own opengl32.dll are not affected.
  For one program only, whoever starts it can set the environment variable `KEXNG_OPENGLLAYER` (or `KEXNG_D3D9LAYER`) to the
  same path instead (since build 221). Such a layer can export `GfxExEnding`: KernelEx-NG calls it before a program ends
  itself hard, and since build 222 also before another modern program ends it (a browser's crash handler), because ATI's
  Windows 98 driver otherwise keeps the program's video memory until Windows is restarted. A program ended with
  Ctrl+Alt+Del still loses it. Since build 224 a layer can also show the program's windows itself (`GfxExShowing`,
  `GfxExShow`; the variable `KEXNG_GLSHOW=1` tells it so before it starts). GfxEx draws Chromium 159 on a Radeon 9000 that way.
- **Unconnected network cards.** Windows 98's DHCP driver blocks its callers for a minute and more while it looks for a server on
  a card without a cable. Modern programs no longer wait for it when they start or when a browser closes (since build 221);
  name lookups can still meet it, and Windows 98 programs are not changed.
- **Sound latency of modern programs.** Their Core Audio output (kexaudio.dll) goes through waveOut. Some Windows 98
  sound drivers play at full speed only with a lot of audio queued (a real PC's SoundMAX AC'97 driver: about
  200 ms), so kexaudio measures the device and deepens its queue by itself (80 ms at first, at most 500 ms). The
  depth found is kept as `HKLM\Software\KernelEx\KexNG` `AudioQueueMs`; delete that value after changing the sound
  card. Windows 98 programs are not affected.
- **64-bit programs.**

## Known limitation: places where program code is rewritten

KernelEx-NG's rule is to change Windows' answers, not the programs. Two older mechanisms break that rule. They
are kept because no Windows-side alternative was found that keeps Windows 98 itself, 9x programs and DOS
programs working. New code rewriting is added only when no Windows-side fix exists.

- **NT PEB reads (`peb_ext.c`, see [Core Techniques](04-Core-Techniques.md)).** Modules built for NT 6+ read the
  process environment block through `fs:[30h]`. On Windows 98 that slot points to the process database, which
  Windows 98's own KERNEL32 and KernelEx also use, so it cannot be changed. Before such a module runs, each
  `mov reg, fs:[30h]` is rewritten to a `call` of a helper that loads the address of an emulated Windows 10 PEB.
  Scope: only modules built for NT 6 or later; Windows 98 programs are never scanned.
- **NT TLS slots read straight from the thread block (`veh_ext.c`, `teb_tls_fix`).** NT keeps the first 64 TLS
  slots inside the TEB at `fs:[0E10h + 4*i]` (and COM's data at `fs:[0F80h]`); Windows 98 keeps them in an array
  that `fs:[2Ch]` points to. Programs (the .NET runtime) read the slots directly. When such a read faults, the
  instruction is rewritten once into a call to a 14-byte thunk that reads the same slot from Windows 98's array.
  Scope: only an instruction that has already faulted, only those two exact forms.

Why not an NT-shaped thread block or PEB for everyone? Windows 98 and every 9x and DOS program rely on the
Windows 98 layout of the same structures, so changing them would break Windows 98 itself.

Not program patching (Windows-side changes only):
- **msiexec command lines** from NT programs are rewritten for Windows Installer 2.0 when they are started (the
  package path points to KernelEx-NG's converted copy; `/quiet`, `/passive`, `/norestart`, `/log`, `/package`,
  `/uninstall` become their 2.0 forms). msiexec and the program are not modified.

## Junctions and symbolic links on FAT32

FAT32 cannot store reparse points. KernelEx-NG emulates NTFS junctions and symbolic links (build 149,
`link_ext.c`): a link is an empty folder (or file) plus a record in `HKLM\Software\KernelEx\KexNG\Links`.
Programs built for NT follow it (files, folders, LoadLibrary, CreateProcess, current folder) and see it as a
reparse point. Limits: Explorer, Windows 9x programs and MS-DOS see only the empty folder; uninstalling KernelEx
leaves the empty folders; at most 64 links.

## Office 2010: known limits

- **Outlook:** Exchange 2013 and later and Outlook Anywhere are impossible (RPC over HTTP); older Exchange servers are untested with a real
  server. "Check Name" takes about 3.5 minutes when the server does not answer. The people pane's lists stay empty (Windows Search 4).
  Searches like `from:name` do not work. The Mail applet of the Control Panel sometimes crashes.
- **Word:** Alt-code characters are lost; Cambria is shown slanted; dashed lines of a drawing pasted from another program print solid; Greek
  text in a PDF cannot be searched. A document with an equation has a wrong page count and cannot be printed or exported as PDF (also in build 215;
  probably because Cambria Math only comes as a .TTC file, which Windows 98 cannot use).
- **Excel:** charts cannot be saved as TIF; axis numbers and labels of a chart can jump some pixels when it is drawn again (also in build 215).
- **PowerPoint:** a BMP file that is itself cut short is lost when saving as .ppt. In a PDF made with the HP DeskJet 500 as default printer Greek and
  Cyrillic text cannot be searched.
- **Publisher:** its PDFs contain the text only, no pictures, shapes or table lines.
- **OneNote:** no handwriting recognition, no contextual spelling.
- **SharePoint Workspace:** closing takes 13 to 20 seconds when the account server does not answer; an open dialog of it blocks the restart of Windows.
  Ended by force during its first-start wizard, it can crash at every later start (build 215 too); deleting its folder under Local Settings\Application Data helps.
- **Access:** could crash when it was closed within seconds of its first start after Windows started. Not seen any more in 19 such starts with the build after 222.
- **Printing:** PostScript files are large.
- **PowerPoint started again after it was ended by force** crashed some seconds after its start in builds 216 and 217 (about a quarter to half of such
  starts). Fixed in build 218.
- **Restarting Windows while an Outlook dialog is open** does nothing: Outlook refuses it. Close the dialog first.
- **Fault after the end:** PowerPoint 2010 and Access 2010 log an error in a DLL's end routine after they have closed (KEXCRASH only, nothing visible;
  saved files are complete). In build 217 and earlier Access stayed in memory because of it and blocked the restart of Windows.
- **Not tested:** real printers, a real microphone, Windows 95, and real processors without SSE: the 486 and the Pentium were only tested
  emulated (QEMU), with the self-test and with 512 MB and 64 MB of RAM. Current browsers need SSE2 or SSE3 anyway.

## Chromium-based browsers on a very busy PC

Beside a program that takes most of the processor, Chromium, Google Chrome and Edge can start with an empty page ("Untitled"). Chromium gives each new process
15 seconds to connect and ends it after that; the requests of the pages are lost with it. F5 in the empty tab or a new start of the browser helps.

## Known problem: a rare freeze while a browser is open

Windows can stand still completely (mouse included) while a browser starts or works. Two causes were found in memory images of frozen machines (2026-12-29). In both, one thread
holds Windows' memory lock and waits for something that a second thread can only give back once it gets that lock.

1. **Task Monitor.** Windows 98's `TASKMON.EXE` logs which files a program reads at its start (`C:\WINDOWS\APPLOG`); Disk Defragmenter uses the logs. Its driver writes the log in
   the middle of a disk read, also when that read was made under the memory lock for KernelEx-NG's driver. Since build 225 KernelEx-NG reads the memory in beforehand, and the setup puts
   the large browsers and Steam on Task Monitor's own list of programs to leave alone (`HKLM\Software\Microsoft\Windows\CurrentVersion\TaskMon`, `ExcludeApps`). Entries you made
   yourself stay, and uninstalling takes only KernelEx-NG's out. Disk Defragmenter then no longer arranges the files of these programs by their start.
2. **Windows' driver memory grows at a bad moment** (seen with build 217). It grows page by page, all the time while browsers run, and each time Windows waits until nothing is being read
   from the disk, with the memory lock held. KernelEx-NG's driver now keeps pages ready (4 MB with 512 MB of RAM or more, less below that; `HKLM\Software\KernelEx\KexNG`, `ThreadRoom` =
   KB, 0 = off) and hands one over at once, so there is nothing to wait for. With a breakpoint on that wait: 20 to 55 times in a browser run before;
   now at most 3 times, while the first modern program after a start of Windows is being loaded, and never after that.

A freeze can have other causes, so save your work before long browser sessions.

## What a long session uses up

Some things are gone until the next restart, also with plain Windows 98 programs (`probes/soakcyc.c`, `probes/soakmon.c`):
- Until build 224, **no program started any more after some 1300 browser processes** ("The KEXBASEN.DLL file cannot start", "Failed to get unicows proc
  addr"), until Windows was restarted. Windows counts the uses of its 16-bit modules (USER, GDI, ...); a process that is ended by force, as browsers do with nearly
  all of theirs, never gives its counts back, and at 4000h Windows refuses. Since build 225 KernelEx-NG takes the counts down in time (`probes/neusage.c` shows them).
- A program that listed or opened a printer and is then **ended by force** leaves 1 MB of the shared arena (0x80000000-0xBFFFFFFF).
- Every thread that waits for window messages when its program ends costs one of the 8192 selectors of the whole system. At
  about 7565 used, no program starts any more (`CreateProcess` error 8), although there is plenty of memory. An Office 2010 program
  costs 1 to 7 per run, so that is far more than a thousand runs.

- **Fixed in build 228: damage to Windows' list of memory pages (builds 225 and 226).** The pages these builds keep ready for Windows' driver memory could be taken for swappable ones after a WDM driver
  (sound, USB) had used them. Two blue screens in `VMM(01)` were seen with these builds; that this was their cause fits, but is not proven (`probes/pglock.c`).
- **Fixed in build 228: all browsers hang at once.** When a browser helper process was ended in the very moment Windows 98 was removing one of its windows, a lock all programs share was never given
  back. Every program that closed a window after that waited for ever, until Windows was restarted. Builds up to 226 are affected (`probes/winkill.c`).
- **Fixed in build 228: Basilisk and other browsers at 100 % load after a page used call audio (WebRTC).** Windows 98's sound system has only empty shells for the functions they use; KernelEx-NG has real ones now.

## Swap file and commit limit

Measured with `probes/commitx.c` (several processes committing memory until it fails), 98 SE in QEMU, build 171:

| RAM given to the VM | Windows 98 sees | Commit limit (RAM + swap) | Largest swap file used |
|---|---|---|---|
| 2048 MB | 2047 MB | 4094 MB | 2047 MB |
| 4096 MB | about 3 GB (2.9 GB free at idle) | 4090 MB | about 1.1 GB |

- The whole system can commit about **4 GB, no matter how much RAM there is**. More RAM only means less swap file is
  needed: with about 3 GB of RAM the swap file never grows past about 1.1 GB, even with plenty of free disk.
  A swap file that "stops" at 0.75-1.5 GB on a machine with more than 2 GB of RAM is this limit, not a disk problem.
- `MinPagingFileSize` above 2 GB in SYSTEM.INI is ignored (the file starts small and grows on demand).
  The swap file itself can grow to 2047 MB.
- One process can commit about 2 GB (its own address space); hitting that is not the system limit.
- When the limit is reached, Windows 98 returns error 8. KernelEx-NG turns it into NT's 1455
  (ERROR_COMMITMENT_LIMIT) for programs built for NT, and reports the limit as the page file size like NT
  (`GlobalMemoryStatusEx`, `GetPerformanceInfo`).
- Advice: a 2 GB VM with a 2 GB swap file (Windows-managed or fixed at 2047 MB) already reaches the full 4 GB.
  Giving the VM more RAM makes paging rarer and faster, but adds no commit room. Chromium-based browsers usually run out of the
  shared arena or of a single process's 2 GB before they reach the system limit. Several of them at once (Steam and Chrome, say) do reach it.
- **Large DLLs of browsers cost less since build 228.** Windows 98 shares a DLL's code between processes, but gave every process its own
  copy of the section that holds the import table. In a browser's main DLL that section also holds all constants: 27 MB in Chrome 159, 37 MB in
  Edge 159, the same bytes in every process. KernelEx-NG separates the two in Windows' own description of the DLL in memory: the import table stays
  per process, the constants are shared. The files are not changed, and a process that changes such data still does so for itself only
  (`probes/roshare.c`). Measured with one page open: Chrome 1455 -> 1316 MB for the whole system with 9 processes; duplicates in Edge 123 MB -> under
  1 MB. `HKLM\Software\KernelEx\KexNG\ShareConst` = 0 (DWORD) switches it off. The limit itself stays at about 4 GB.

## Known weak spots

- **Memory.** 2 GB per process, a shared arena for everything shared, and slow paging. Modern browsers are heavy.
  See *Swap file and commit limit* below.
- **32-bit programs written in Go** start since build 228 (Windows 98 only, not 95 or ME). Tried so far: one console program (Go 1.27) and test programs with windows, callbacks and threads. They cannot make network connections yet. In a callback, an error code of 10000h and above reaches the program with its lowest bit set.
- **Console programs made for Windows 10** get its colour and cursor codes in the MS-DOS Prompt since build 228: 16 colours, signs the DOS font lacks are replaced by similar ones or `?`.
- **Disk speed in QEMU.** Without DMA, disk I/O is PIO and very slow under load.
- **Windows 98's 16-bit resource heaps** (USER/GDI "system resources") can run out with very complex UIs.
- **Timing-dependent behaviour.** Windows 98 schedules differently. Code that "works on NT" by luck may not.
- **Windows 98's program-start logger** (TASKMON.EXE with FIOLOG.VXD, which writes `C:\WINDOWS\APPLOG`) can freeze the whole PC when a large
  program starts while the disk is very busy: it writes to a log file it has already closed, with the file system locked. Seen in 4 of 17
  starts, each time at the first start of Chromium while six .NET `ngen` runs were working. Since build 225 the setup excludes the large
  browsers and Steam from it (see "a rare freeze while a browser is open"). For other programs, take *TaskMonitor* out of the start-up list (MSCONFIG).
- **KernelEx 4.6 beta** as an installed base has not been tested.
- Programs that ship Microsoft's app-local Universal CRT (`api-ms-win-core-*.dll` forwarders beside the EXE) start in
  KernelEx's Default mode since build 182: `VerifyVersionInfoA/W` answer for the real Windows 98 there, and a module
  built for Windows 9x still does not find them with GetProcAddress (so Windows Installer 2.0 keeps its 98 path).

## Safety

This software modifies the running Windows 98 kernel's behaviour:
- exception dispatcher hook;
- loader behaviour;
- memory placement in the shared arena;
- a ring-0 helper driver.

A bug can freeze or crash the whole system and corrupt open files. **Use a VM with snapshots.**
