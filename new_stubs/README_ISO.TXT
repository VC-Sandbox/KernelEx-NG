KernelEx-NG CD
==============
Use this only in a virtual machine or on a spare computer with no important data on it (see README.md on
GitHub). Requires Windows 98 SE with KernelEx 4.5.2 installed.

Install (and after every new CD)
  Once KEXSETUP has run, KernelEx maps every "kexnt.dll" to the installed copy
  C:\WINDOWS\KERNELEX\KEXNT.DLL (KnownDLLs); a newer kexnt.dll in C:\KEXTEST is ignored until KEXSETUP runs again.
  1. From an MS-DOS prompt:
       DELTREE /Y C:\KEXTEST
       MKDIR C:\KEXTEST
       XCOPY D:\*.* C:\KEXTEST\ /S /E      (or copy everything, with its folders, in Explorer)
     The CD's folders: SYSTEM (kexnt.dll and the other KernelEx-NG system files), APISETS (api-ms-win-*.dll),
     STUBS (stub DLLs), TOOLS (diagnostic programs, .REG switches, batch files), TESTS (self-tests),
     WIN10 (only on a test CD with Windows 10 DLLs). KEXSETUP.EXE finds everything in them.
  2. C:\KEXTEST\KEXSETUP.EXE
       - installs kexnt.dll and the version profiles into KernelEx (original kept as
         C:\WINDOWS\KERNELEX\KERNELEX.KNG);
       - copies the stub DLLs listed in STUBS\STUB_DLLS.TXT to C:\WINDOWS\SYSTEM, only where Windows has no DLL
         of that name and never over a genuine Microsoft DLL.
     KEXSETUP /u removes everything again.
  3. Restart Windows.

Windows 10 DLLs (optional)
  Some programs need Microsoft's own Windows 10 DLLs (DWrite.dll, TextShaping.dll, ucrtbase.dll). KernelEx-NG
  does not include them; KEXSETUP installs the ones you put in a WIN10 folder next to it from your own Windows 10.
  They need a CPU with SSE2 (Pentium 4 / Athlon 64 or later); on an older CPU KEXSETUP leaves them out.

Windows Imaging Component (optional, for WPF images)
  WPF draws and encodes bitmaps with Microsoft's Windows Imaging Component (WIC). KernelEx-NG does not include it;
  KEXSETUP installs it from Microsoft's own package if WIC_x86_enu.exe is next to KEXSETUP.EXE (or in a WIC folder
  next to it). The file is inside the .NET Framework 3.5 SP1 full setup (dotnetfx35.exe, folder
  wcu\dotNetFramework\dotNetFX30 - open it with 7-Zip) and is also Microsoft's separate WIC download.

Microsoft Office 2010
  Office 2010's setup.exe needs the Windows XP SP3 setting (Properties > KernelEx tab); KEXSETUP sets it for the Office
  programs and installs C:\WINDOWS\SYSTEM\WBEM\MOFCOMP.EXE, a KernelEx stand-in for the WMI compiler that setup runs
  at its end (Windows 98 has no WMI; without it setup rolls back part of the registry and Office "cannot verify the
  license"). Do not install Microsoft's WMI Core 1.5 before Office 2010: its MOFCOMP.EXE takes the stand-in's place
  and rejects Office's file ("HostingModel" exists only in Windows XP's WMI). WMI 1.5 also needs less than 2 GB of
  RAM ("Out of memory" otherwise). Word, Excel and PowerPoint work (slide text in place). Outlook sets up a POP3/SMTP
  account (Test Account Settings passes), receives and sends mail.
  Office 2007 and 2010: exit Groove (it starts with Windows) and the other Office programs before a Repair or an
  update. Windows 98 replaces files in use at the restart and then keeps only their short names (GrooveUtil.dll
  becomes GROOVE~N.DLL and Groove no longer starts).
  Setup itself asks for MSXML 6 (msxml6.msi from Microsoft; KernelEx-NG's .msi helper installs it) and Outlook needs
  Internet Explorer 6 SP1. OneNote takes text, pen strokes, highlighter and shapes. Audio notes need Microsoft's
  Windows Media Format 9 runtime for Windows 98 SE (wmfdist.exe, or Windows Media Player 9). If Office 2010 was installed with build 213 or earlier, run its setup again and
  choose Repair: that adds the ink component OneNote needs.
  Known limits: SharePoint Workspace (Groove) 2010 looks for its account server at every start. When the server or the
  DNS server does not answer, closing it in that moment (also when Windows shuts down) can take about 20 s: let
  Windows wait.
  Builds 210-213 could not verify the trial license of a fresh installation (see "Build 214" below).
  A volume-license (KMS) copy shows the Activation Wizard, as on Windows XP without a KMS server. The first Office
  start after a restart no longer says "cannot verify the license": Office's licensing service loads its license store
  in a check that Windows NT runs before every call to the service and Windows 98 never ran; KernelEx now runs it.
  Fixed for Outlook: "OLE registration error" at start, the whole desktop freezing after the account wizard, and a
  stray character ("@") after the text of plain-text mail in the reading pane.
  Office 2010 draws its own title bar (Quick Access Toolbar, title, its buttons) instead of the Windows 98 caption; on
  a copy that is not activated that title bar is red, as on Windows XP.

Self-tests
  C:\KEXTEST\TESTS\KEXTEST.EXE   kexnt.dll self-test (ends with "N passed, 0 failed"); TESTS\STRESS.BAT repeats it.
  C:\KEXTEST\TOOLS\KEXROUTE.EXE  checks that KernelEx routes the extended functions.
  C:\KEXTEST\TESTS\VERTEST.EXE   shows the Windows version a program sees. Right-click it > Properties > KernelEx tab >
                             "Use specific compatibility mode" > e.g. "Windows 11 24H2" and run it again.
  C:\KEXTEST\TESTS\UCRTLOAD.EXE, UCRTTEST.EXE   the Universal C runtime (needs ucrtbase.dll, see above).

Check a program before running it (KEXIMP)
  KEXIMP reads a program's import list and reports every Windows function that is missing on this machine, all at
  once (Windows 98 only ever shows the first one).
  a) Right-click C:\KEXTEST\TOOLS\KEXIMP.EXE > Properties > KernelEx tab: same mode as the program (e.g. Windows XP).
  b) Command prompt:  C:\KEXTEST\TOOLS\KEXIMP.EXE "C:\Program Files\Some Program\program.exe"
     The report is KEXIMP.LOG in the current folder.

Logs
  KEXCRASH_<program>.LOG (crashes, hangs, notes) and KEXTRACE_<program>.LOG (only with TOOLS\TRACEON.REG) are written next
  to the program. TRACEOFF.REG, PROFOFF.REG and BOOSTOFF.REG switch the diagnostic options off for everyday use.

Chromium sandbox support (on for Google Chrome and Microsoft Edge, off for everything else)
  Chrome and Edge do not work without it, so it is on for these two by itself; there is nothing to set.
  C:\KEXTEST\TOOLS\SANDBOX: SBXON.REG turns it on for every modern program (then remove --no-sandbox from the shortcut
  of a Chromium), SBXOFF.REG turns it off for every program (Chrome and Edge then need --no-sandbox in their shortcuts);
  AUDITON.REG, VXDOFF.REG, ACGOFF.REG, SIGOFF.REG and their ...ON/...OFF partners switch its parts; DEFAULTS.REG puts
  everything back. If you used SBXOFF.REG or DEFAULTS.REG of an earlier build, use the new DEFAULTS.REG once.
  README.TXT in that folder explains each switch and SBXVXD.EXE (driver log).

Explorer crash diagnosis (EXPLDBG) - independent of KernelEx-NG
  Attaches a debugger to the running Explorer and writes C:\EXPLDBG.LOG with the full state of every crash.
  a) KEXDBG.EXE and EXPLDBG.BAT are in C:\KEXTEST\TOOLS (copied with the CD).
  b) Double-click EXPLDBG.BAT. A DOS window says "attached to EXPLORER.EXE". Minimise it - do not close it
     (Windows 98 cannot detach a debugger; closing the window ends Explorer).
  c) The log is appended after each crash. Run EXPLDBG.BAT again after each Windows start.

Build history (most recent first)
  Build 228 (2027-01-02): browsers hang less and need less memory. Install this build over the old one and restart Windows.
    - Fixed: builds 225 and 226 could damage Windows' own list of memory pages when sound, USB or similar drivers were in use.
      That can lead to a blue screen "exception 0E ... in VxD VMM(01)" or other faults in drivers. Please update from 225 or 226.
      If you had set KexNG\ThreadRoom = 0 because of this, delete that value after the installation and restart Windows again.
    - Fixed: all browsers could hang at once until Windows was restarted. When a browser process was ended in the very moment
      Windows 98 removed one of its windows, a lock that all programs share was never given back. The same could happen with
      a lock of KernelEx-NG itself, when the ended process was just finishing a transfer to another one.
    - Fixed: Firefox could end itself right after its start, mostly after a restart of Windows. KernelEx-NG finished a pipe
      connection later than Windows NT does and then wrote into memory that Firefox had already given back.
    - Fixed: Basilisk and other browsers ran at 100 % load after a page had used call audio (WebRTC). Windows 98's sound
      system has only empty shells for the functions they use; KernelEx-NG has real ones now.
    - Fixed: rare cases in which Firefox or its setup stood still because two of its threads waited for each other.
    - Fixed: rare cases of a page that stayed at "Loading..." (programs that start Winsock while a DLL is being loaded), of
      Chrome 159 closing itself, and of a browser process that stayed paused or was not ended completely.
    - Chrome and Edge need less memory: the constants of large DLLs are shared between processes now (Chrome 159 with one page:
      1455 -> 1316 MB for the whole system). HKLM\Software\KernelEx\KexNG, ShareConst = 0 (DWORD) switches it off.
    - Outlook 2007 no longer crashes when it closes.
    - New: 32-bit programs written in Go start (Windows 98 only; no network connections yet), and console programs made for
      Windows 10 get their colours in the MS-DOS Prompt. Pipe names with \\?\pipe\ and CallNamedPipe work.
    - KernelEx settings of a program on a CD belong to that CD:
      * Until now a mode chosen on the KernelEx tab for, say, E:\SETUP.EXE applied to the setup.exe of every CD in that drive. The
        setting is now remembered with the CD (its serial number and name) and applies only while that CD is in the drive. Another
        CD gets the default mode, or its own setting. A setup that asks for the next CD keeps its mode until it ends.
      * Settings made for a CD before this build: nobody knows which CD they were for, so they no longer apply. KEXSETUP lists
        them; choose the mode again on the tab where a program needs it. KEXSETUP /u puts them back.
      * While there is such a setting, a small program (KEXDISC.EXE) runs in the background. Right after a CD is put in, it can take
        a few seconds until its setting is on. With "Auto insert notification" switched off for the drive, a setting comes back when
        you open the KernelEx tab of a file on that CD, or at the next start of Windows.
      * Hard disks, floppies and USB sticks: as before.

  (There is no build 227: that number was used for a test that was never published.)

  Build 226 (2026-12-31): KernelEx-NG now runs on every CPU Windows 98 SE runs on - 486DX,
    Pentium, Pentium MMX, Pentium Pro/II and later. Up to build 225 it needed a Pentium Pro or newer and crashed at the
    start of Windows on older CPUs. Everything on this CD is built for the 486 and checked for it; newer instructions are
    used only after the CPU says it has them, and Pentium Pro and newer CPUs keep the faster code. Tested on EMULATED
    486 and Pentium CPUs only (QEMU), not on a real one yet. KEXSETUP installs Windows 10 DLLs only on a CPU with SSE2;
    on an older CPU it puts the KernelEx-NG stubs back over Windows 10 DLLs that an earlier KEXSETUP installed.
    Modern browsers still need SSE2 (Firefox) or SSE3 (Chrome, Edge, Supermium) by themselves.

  Build 225 (2026-12-30): fewer freezes, no more hanging of all programs. Install this build over the old one and restart Windows.
    - Fixed: all modern programs could hang after Firefox had been installed or closed. Its crash helper frees the memory of
      a request it has just cancelled; KernelEx-NG wrote into it later, and a lock that all programs share was never given
      back. Cancelling is now finished at once, and a program that crashes gives such locks back.
    - Fixed: after some 1300 browser processes (many hours of opening and closing browsers) no program started any more, with
      "The KEXBASEN.DLL file cannot start", until Windows was restarted. Processes that are ended by force never gave back
      their share of Windows' counters for its 16-bit parts; KernelEx-NG now takes these down in time.
    - Fixed: a browser process that was ended could stay for ever, and Windows could not restart then without "End Task".
      Windows 98 misses a thread that is being made or is just going to sleep at that moment; both go now.
    - Fixed: one cause of the rare freeze of Windows while a browser is open. Windows 98's Task Monitor wrote its log while
      memory was being locked. The setup now puts the large browsers and Steam on Task Monitor's own list of programs to
      leave alone (your entries stay, uninstalling removes ours). Disk Defragmenter no longer sorts their files by use.
    - Fixed: a second cause. Windows' driver memory grows all the time while browsers run, and each time Windows waited until
      nothing was being read from the disk. KernelEx-NG's driver now keeps pages ready for it (up to 4 MB, by the size of the
      RAM), so there is nothing to wait for. A freeze can have other causes: save your work before long browser sessions.
    - Modern programs without a special rule get completion ports (before: error 120).
    - Sandbox: a locked-down program can no longer list folders.
    - Fixed: OneNote 2007 crashed at its start on a Windows 98 without Internet Explorer 6, and parts of its page were not
      painted. A password for a section still needs Internet Explorer 6.
    - Less load with several browser processes: data in a pipe wakes only the process that waits for it.
    - Chrome's first start shows its welcome page ("Sign in to Chrome") first; the web page opens after "Stay signed out".

  Build 224 (2026-12-30): an OpenGL layer (GfxEx) can draw Chromium with the graphics card. Install this build over the
  old one and restart Windows. (There is no build 223.)

  Build 222 (2026-12-29): Firefox 162, Supermium 150, Chrome 158. Install this build over the old one and restart Windows.
    - Firefox 162 (the current release, 32-bit) installs with Mozilla's own setup, starts and browses. Keep the file name
      Mozilla gives it ("Firefox Setup 162.0.2.exe"): the setup needs its Windows version rule, which goes by the name.
    - Fixed: Firefox wrote into memory of Windows itself at every start (a part of the thread block that only Windows NT
      has). Windows could crash or stop, also in other programs, after a few starts.
    - Supermium 150 (32-bit) installs with its own setup and starts from its shortcut without extra options.
    - Fixed: Chrome 158 closed about a minute and a half after its start (a check of COM that it has in 39 places). Edge has
      some of these checks too.
    - Fixed for all modern programs: folder names with a doubled backslash, copying a folder's contents into a folder that
      does not exist yet, the question for the local application data folder.

  Build 221 (2026-12-29): Half-Life 2, faster closing of browsers. Install this build over the old one and restart Windows.
    - Half-Life 2 (Steam's current version) starts and plays. Before, it closed after a second: a library of its fonts
      needs _strtoi64, which Windows 98's MSVCRT.DLL does not have.
    - Unity games with IL2CPP load their program code (DeleteVolumeMountPointW). Those that draw only with Direct3D 11,
      such as Among Us, still stop with "Failed to initialize graphics".
    - Modern programs no longer hang at their start while Windows 98's DHCP driver looks for a server on a network card
      without a cable. Windows 98 programs still ask the driver itself.
    - Closing a browser no longer waits several seconds for each process that is stuck.
    - An OpenGL or Direct3D 9 layer can be set for one program (environment variables KEXNG_OPENGLLAYER, KEXNG_D3D9LAYER),
      and an OpenGL layer is told before a program ends itself, so that video memory is given back.
  Build 220 (2026-12-28): Steam. Install this build over the old one and restart Windows.
    - Valve's last client for 32-bit Windows (January 2026) installs, updates itself, signs in, shows store and library
      and installs and starts games. Valve no longer supports it and can switch it off at any time.
    - Sandbox support is now ON by default for every modern program (before: Chrome and Edge only). Plain Chromium and
      other Chromium-based programs need neither SBXON.REG nor --no-sandbox any more. An earlier SBXOFF.REG stays in
      force: use DEFAULTS.REG once. Windows 98 programs are not affected.
    - Games made for Windows 98 that Steam starts keep running on Windows 98's own functions; only Steam's DLLs inside
      them use KernelEx-NG.
    - Steam installs the Visual C++ runtimes a game needs. New: KEXCMD.EXE runs the .cmd files of modern programs.
    - Fixed: Steam could hang before its window appeared. Chromium programs (Chrome, Edge, Steam) now draw by software
      from the start; before, they tried Direct3D 9 first, which never worked. To try it with a good DirectX 9 driver:
      AngleD3D9 = 1 (DWORD) in HKEY_LOCAL_MACHINE\Software\KernelEx\KexNG.
    - New for all modern programs: ConnectEx and sockets on completion ports, ReadFileEx / WriteFileEx on files, the owner
      process of TCP connections, programs that replace their own files while they run, and several smaller repairs.
    - Fixed: the Visual C++ 2008 runtime setup stopped with "R6009 - not enough space for environment".
    - Fixed: games started from Steam could show an "illegal operation" message at start (a DLL was told about a new
      thread before it had been started itself).
    - New: modern programs get cleared memory for blocks up to 64 KB. Some programs read values they never set;
      Geometry Dash 2.204 crashed at start because of that and now reaches its main menu.
    - New: Half-Life from Steam (the current version) starts and plays. See docs/wiki/12-Steam.md for games.
    - New: programs with older Chromium code inside (libcef.dll) can read their thread data the NT way.
    - Fixed: the .NET Framework 4.8 offline setup ended without a message (exit code 3).
    - Fixed: WPF programs did not start with .NET Framework 4.8 (uxtheme.dll not found).
    - Fixed: KEXTEST could end in a blue screen (exception 0E in VWIN32) during its DirectWrite test. Seen only in KEXTEST.
  Build 219 (2026-12-27): Microsoft's small Edge installer. Install this build over the old one and restart Windows.
    - MicrosoftEdgeSetup.exe (the web installer) downloads and installs Edge 159. In build 218 its updater crashed
      (MSEDGEUPDATE.DLL at 1817ae06) and it ended with error 0x80040e80; in older builds it did not work either.
      Edge does not open by itself at the end: start it from its icon on the desktop.
    - Fixed for programs in general: dialogs from language files that are loaded as data; new bitmaps contained leftovers of
      the memory; metafile pictures with filled shapes stayed empty; programs that use WinHTTP could lose the part of an address
      after the question mark; setting a text could be reported as failed although it was set.
  Build 218 (2026-12-24): repairs for build 217. Install this build over the old one and restart Windows.
    - Fixed: PowerPoint 2010 crashed in many starts after it had been ended by force (builds 216 and 217).
    - Fixed: Access 2010 stayed in memory when it was closed after it had been started with a database; Windows then did not
      restart. An error inside a DLL while a program ends no longer reaches the program's own error handler, as on
      Windows NT; this can help other programs that did not end.
    - Fixed: programs that write to a file with several threads while it grows could lose data. Outlook 2010 did: after it had
      fetched many mails its mail file (.pst) could be damaged or cut short. Builds up to 217 have this fault.
    - Fixed: Outlook 2010 could not open its mail file ("The file ... .pst cannot be opened") when it was started again after
      it had fetched mail, until Windows was restarted. A fault of Windows 98 with files mapped in several pieces.
    - Fixed: compiling .NET programs (ngen, a part of the .NET setups) took about twice as long since build 216.
  Build 217 (2026-12-24): Microsoft Office 2010, all programs. Install this build over the old one; Office stays installed.
    Close Google Chrome, Edge and other modern browsers first and restart Windows right after the installation.
    - Printing: Word, Excel, PowerPoint, Publisher, OneNote and Outlook print with Windows 98's own printer drivers, with
      pictures. After a Word printout with a large picture Windows could start hardly any programs any more (fixed).
    - PDF export ("Save as PDF") works in Word, Excel, PowerPoint and OneNote, with photographs and drawings. Publisher's PDFs
      contain the text only.
    - Word crashed when Chinese text copied in it was pasted as a picture elsewhere (fixed; a fault of Windows 98 itself).
    - Publisher 2010 works. Charts work in Word and PowerPoint; saving in the old .ppt format works.
    - Clip Organizer: collections, search, adding pictures, clips into Word and PowerPoint.
    - Outlook: search box, junk filter, contact cards, Auto Account Setup, the Mail applet in the Control Panel.
    - Protected View opens files. PowerPoint leaves no parts of frames on the slide.
    - SharePoint Workspace closes in seconds instead of minutes.
    - Access opens existing databases (it crashed).
    - Fixed: characters were missing or wrong in text boxes (rich edit) with some letters of other alphabets.
    Programs in general:
    - Fixed: Windows restarted by itself, mostly while a Chromium-based browser was starting (build 216 and earlier, with
      the sandbox support on): KernelEx-NG's sandbox driver could install itself twice.
    - Fixed: after many starts of sandboxed browsers or SharePoint Workspace, pages stopped loading.
    - Fixed: Windows could freeze while a large program was loading slowly (KernelEx-NG's own watch for hanging programs).
    - Fixed: a program could stay behind after closing (Excel after a chart in PowerPoint, Microsoft Edge); Windows then hung at
      a black screen when it was restarted or shut down.
    - Fixed: Word, PowerPoint and Publisher 2010 crashed at their start now and then.
    - Fixed: memory above 2 GB of a program that was ended by force stayed taken until the next restart.
    - Pictures drawn through GDI+ into large bitmaps are complete.
    - KEXSETUP replaces nearly all of KernelEx-NG's own DLLs when it is installed over an older build (before: some stayed old).
    Known limits:
    - On a very busy or slow PC a Chromium-based browser can start without showing its page: Chromium gives its processes
      15 seconds to connect. Press F5, or close the browser and start it again.
    - Word 2010: documents with an equation cannot be printed or saved as PDF.
    - PowerPoint 2010 can crash when it is started again right after it was ended by force (less often than in build 216).
    - The full list for Office 2010 is in docs/wiki/10-Status-and-Limitations.md of the source.
  Build 216 (2026-12-24): Microsoft Edge 159 (Microsoft's 32-bit MSI for businesses) installs, starts and browses. Google Chrome
    and Edge need the sandbox support; it is now on for these two by itself, SBXON.REG is no longer needed (see above).
    - Edge can be uninstalled in Add/Remove Programs (its setup refuses that on newer versions of Windows, where Edge is
      a part of the system).
    - Fixed: with the sandbox support on, Chromium-based browsers showed an empty first page until F5 was pressed, and their
      network process could not start in its sandbox. It does now, and may write only in the browser's own data folders.
    - Programs made for Windows XP that read Windows NT's process block directly no longer crash (Edge's and Google's
      updaters). KernelEx-NG did this for programs made for Windows Vista and later already.
    - Signatures with SHA-384 and SHA-512 certificates are checked (Microsoft and others use them now).
    - Google Chrome, Edge and Chromium start about twice as fast and need far less memory: every one of their processes read
      the whole 270 MB browser file at its start (in tests 16 instead of 30 s after a restart of Windows, then 5 to 6 s).
      The many reads at once could also freeze Windows.
    - Google Chrome can update itself: its update package (443 MB) did not fit into the memory all Windows 98 programs share,
      and Windows 98 does not let a running program's file be replaced. The new version is used after the next restart
      of Windows; until then Chrome goes on with the old one.
    - Google Chrome no longer shows an error at the first start of Windows after it was installed.
    - Fixed: with the sandbox support on, a browser process that crashed, stopped responding or was ended by the browser
      could make every modern program started afterwards hang until Windows was restarted.
    - Fixed: after about 30 starts of browsers with sandbox support, none started any more until Windows was restarted.
    - Fixed: when a browser ended one of its processes at the wrong moment, no browser could be started any more until
      Windows was reset (found in a 40-minute test that kept opening and closing Chrome, Edge and Chromium).
    - Fixed: Windows could hang when a browser process ended while its crash report was being written (a fault in Windows
      98's own VirtualQueryEx; programs under KernelEx-NG now get an error instead, as on Windows NT).
    - Fixed: Windows could hang at a black screen while shutting down or restarting when a modern program was still running
      and asked for the time (a fault in Windows 98's own time functions). Asking for the time is also much faster now.
    - Tested on a clean Windows 98 SE with default settings: 45 minutes of opening and closing Chrome, Edge and Chromium.
    - Known problem: in earlier tests Windows 98 once froze in the driver of its own Task Monitor and once restarted by itself;
      the cause is in Windows. Switching Task Monitor off may help: Start, Run, MSCONFIG, Startup, remove the tick at TaskMonitor.
    - Google Chrome: after an uninstall setup.exe is removed at the next restart. Its updater's self-check no longer crashes.
    - Setups of very large programs no longer fail when another large setup is still open (the version of a file could not
      be read then).
    - Programs that draw their own title bar no longer show the Windows 98 one over it for a moment.
    - Programs can start others with long parameter lists (Windows 98 refused them), and many smaller functions of
      Windows 2000 to 10 that Edge's setup and browser ask for are there.
  Build 215 (2026-12-22): Microsoft Office 2010 on a PC that has the .NET Framework 3.5:
    - Its setup failed with "Error 1304. Error writing to file: Microsoft.BusinessData.dll" (or another file), then errors
      2350 and 1334. KernelEx-NG could keep only 64 .NET files open at once; there is no limit any more.
    - Excel ("Not enough memory to run Microsoft Excel"), PowerPoint, OneNote and Publisher 2010 did not start.
    - Office's updates no longer ask for "RosebudMUI_kx98.msi" after an earlier attempt was interrupted.
    - Programs made with .NET's WPF no longer crash once Office 2010 is installed ("Unable to load DLL msctf.dll").
    Office 2010 in general:
    - InfoPath 2010 (Filler and Designer) and Office Picture Manager start.
    - SharePoint Workspace 2010 (formerly Groove) starts; an account can be created and its Launchbar opens.
    - OneNote, Outlook and PowerPoint keep their own title bar and buttons; parts of the Windows 98 caption came through.
    - OneNote: audio notes and attached files appear at the cursor with their icon; text on a zoomed page has the right size.
    Programs in general:
    - A program could hang for good while it was being started by another program; it could not be ended and Windows did
      not shut down. The setup of the .NET Framework 4.0 stopped this way at random (it starts hundreds of programs).
    - A program that fades a window in (Office's notifications) could freeze the whole desktop when it was loading a DLL
      at the same moment.
    - Programs can lock file ranges beyond 4 GB (used as mere markers) and use 64-bit numbers in OLE VARIANTs.
    - More limits of the same kind are gone: many folders watched at once (Java, .NET), many open files that may be
      renamed (Chromium), many SHA-256 hashes, large RPC and COM libraries, more than 63 thread pool waits.
    - KEXSETUP /u also removes the program rules that builds up to 213 had forgotten to record.
    - Programs started from a CD write their KEXCRASH logs to C:\WINDOWS\KEXLOGS.
  Build 214 (2026-12-21): Office 2007's setup no longer ends with "setup did not complete successfully" when the experimental
    Chromium sandbox support is on (TOOLS\SANDBOX\SBXON.REG): Office's Source Engine could not identify its caller.
    Office 2010: a freshly installed copy (30-day trial) said "Microsoft Office Professional Plus 2010 cannot verify the
    license for this product" in every program. Office checks its licensing service with AES encryption, which Windows
    98's CryptoAPI does not have; KernelEx-NG now provides AES keys (128, 192, 256 bits) there.
    - Its Service Pack 2 (part of the SP2 disc) is really installed: setup ended with "Some updates were not installed"
      because Windows Installer 2.0 refuses patches made for version 3 and does not choose what to update.
      Outlook 2010 SP2 also needed a function Windows 98 lacks (StopTrace) and the time zone list in the place
      Windows NT keeps it; KEXSETUP copies Windows 98's own list there.
    - The progress bar no longer stays full for 45 minutes: large copies at an odd file position ran at 0.2-1.6 MB/s
      (no DMA); programs under KernelEx now copy them at the disk's normal speed.
    - OneNote 2010 starts ("the Desktop Experience feature is not installed" is gone) and draws: Office's setup now
      installs its own ink component on Windows 98, and KernelEx-NG supplies what that component needs from Windows XP.
    - OneNote and Outlook 2010 kept the processor at 100% while doing nothing; it now rests.
    - KEXSETUP /u removes every program rule it added (17 were left behind).
  Build 213 (2026-12-21): Java programs can add to the end of an existing file (log files; they stopped with "The parameter is
    incorrect").
  Build 212 (2026-12-20): installers' launchers written with AutoHotkey (an Office 2007 disc's Launcher.exe, set to Windows XP) no
    longer say "You must be an Administrator": they test it by locking the service database, which Windows 98 lacks.
  Build 211 (2026-12-20): Mypal 78 plays video with sound in real time and closes in seconds.
    - Video with sound played too slowly (a 40 s clip took 52-63 s on a real Windows 98 SE PC with SoundMAX, with gaps in the
      sound): that driver stalls unless about 200 ms of audio is queued, and KernelEx-NG queued 80 ms. The queue now
      grows by itself when a sound card plays slower than real time (up to 500 ms; the depth is kept as
      HKLM\Software\KernelEx\KexNG "AudioQueueMs").
    - The audio clock programs time video by (IAudioClock) follows the sound card's real play position: Mypal's 480p
      H.264 with sound dropped 293-370 of 1202 frames, now 1.
    - Mypal 78 took about 20 s to close (every tab process hung closing a pipe and was killed): a read cancelled by
      closing a pipe handle now still reports to its completion port; Mypal closes in 8-9 s.
    - Optional, for GPU layers: HKLM\Software\KernelEx\KexNG "D3D9Layer" = full path of a d3d9.dll layer makes modern
      programs load it instead of Windows 98's d3d9.dll (like "OpenGLLayer"). Nothing changes while the value is
      absent; Windows 98 programs always get Windows 98's d3d9.dll.
    - Thread dumps (KEXDUMP) read a running thread's stack without faulting.
  Build 210 (2026-12-20): Microsoft Office 2010 Professional Plus installs and works (see "Microsoft Office 2010" above).
    - Setup completes with Office's own setup.exe; the licensing service runs as a service, also at the first start
      after a restart (no more "cannot verify the license"). A volume-license copy asks for KMS activation, as on XP.
    - Word, Excel and PowerPoint work; Outlook sets up a POP3/SMTP account, sends and receives mail.
    - Office 2010 draws its own title bar (red on a copy that is not activated).
    - Fixed on the way: a desktop freeze after Outlook's account wizard, Outlook's "OLE registration error", a stray
      character after plain-text mail, PowerPoint's misplaced slide text.
    - Office 2007 still works; exit Groove before an Office Repair or update.
  Build 209 (2026-12-19): the DirectX 9.0c setup (December 2006, the last one for Windows 98) crashed in its Managed DirectX
    step ("DXSETUP has performed an illegal operation"; the core DirectX was installed, the rest not). Windows 98
    programs that use the .NET Framework 2.0 inside themselves were told "Windows XP" by KernelEx-NG's .NET rules;
    they now see Windows 98 again, as .NET 2.0 expects there. .NET programs themselves are unchanged.
  Build 208 (2026-12-19): modern programs can identify the graphics card; Mypal 78 starts, saves and closes.
    - Basilisk's about:support showed every GPU feature as "Blocklisted ... UNKNOWN_DEVICE_VENDOR": it could not
      read the display adapter's ID and driver version on Windows 98. KernelEx-NG now answers those questions the
      way Windows NT does (EnumDisplayDevices, the Unicode SetupAPI device functions, the driver's class key and its
      DriverVersion from the driver's INF). The graphics card, its driver version and date now show in
      about:support. This alone does not switch on GPU acceleration: Windows 98's OpenGL drivers are too old for it.
    - For a future OpenGL layer (the separate GfxEx project, then called GL-Ex): HKLM\Software\KernelEx\KexNG "OpenGLLayer" = the
      layer's full path makes modern programs load it instead of Windows 98's opengl32.dll. Nothing changes while
      that value is absent; Windows 98 programs always get Windows 98's opengl32.dll.
    - Mypal 78 starts, browses and plays H.264 / VP9 video. It did not start (error 31, then an internal error):
      KernelEx-NG now has the Windows NT "keyed event" and read/write-lock functions it needs. Then it crashed
      at once: Windows 98 treated a shared-memory block with an empty name as a named one, so every new block
      opened the first. Empty names now make a new block, as on Windows NT.
    - Mypal 78 could not save its settings files (window sizes, add-ons list, session checkpoints): it renames a
      file it still has open, which Windows NT allows. KernelEx-NG's replacement for that now also works when the
      program opened the file for writing only, and also on PCs where a folder link (junction) is set up.
    - Closing Mypal 78 froze it for about a minute, then it showed "This program has performed an illegal
      operation" (Mypal's own shutdown watchdog), which could also hold up a Windows restart. Its add-on settings
      store locks a file the way Windows NT allows and Windows 98 does not, and the lock then waited for itself.
      KernelEx-NG now handles that the NT way; Mypal closes normally.
  Build 207 (2026-12-19): Basilisk on a real Windows 98 SE PC. Three fixes:
    - Windows froze or showed blue screens in a loop after a modern program failed to start: when one of
      KernelEx-NG's api-ms-win-*.dll could not find a function, it ended the program with a Windows 98 call that
      left the window manager (USER.EXE) broken, and every program then crashed until a restart. Such a failure now
      shows a normal "Program Error" box and only that program ends.
    - Basilisk (and other programs whose bundled ucrtbase.dll asks for VerifyVersionInfoW through
      api-ms-win-core-kernel32-legacy-l1-1-1) stopped at start with "kernel32.dll!VerifyVersionInfoW is not
      available on this system": KernelEx-NG's own api-ms-win DLLs were refused that function. Fixed.
    - Basilisk, Mypal and Pale Moon stopped at start ("MOZ_CRASH(ssManager->Init() failed)") on a PC with Windows
      2000's DNS client (DNSAPI.DLL 5.00.2181.1, installed by the Active Directory Client Extensions for Windows 9x):
      that DLL has no DnsFree. KernelEx-NG now adds DnsFree to it; the DLL itself is left in place.
    Also: Basilisk and Mypal no longer crash in UCRTBASE.DLL in Windows 10/11 modes (the Universal C runtime's own
    Windows 10 check now answers no).
    KernelEx-NG needs KernelEx 4.5.2. The unofficial KernelEx 4.5.2015.x builds are not supported: with 4.5.2015.9
    Basilisk could not start (error 31, "A device attached to the system is not functioning") because modern
    programs' own api-ms-win DLLs did not get KernelEx-NG's functions. Uninstall it, install KernelEx 4.5.2, then run
    KEXSETUP again.
  Build 206 (2026-12-15): Google Chrome 159 from Google's own installers. The online and offline installers
    finish ("Installation complete"), Chrome starts with its shortcuts in the Start menu, Quick Launch and on the
    desktop, browses, plays non-DRM video and downloads; its updater runs; Uninstall in Add/Remove Programs removes
    Chrome and returns (only Installer\setup.exe stays until it is deleted by hand). Programs started with a newer
    Windows profile can open web links and documents again (ShellExecute). DRM video (Widevine) does not play.
    Fixed: Windows could freeze completely, or hang at restart, after Google Chrome had been used a few times (a
    Windows 98 memory-manager error when several programs map the same open file; Chrome does that with fonts).
    Correction (build 216): Chrome starts from its shortcuts only with the sandbox support switched on
    (TOOLS\SANDBOX\SBXON.REG) or with --no-sandbox added to the shortcut. The build was tested with it on.
  Build 205 (2026-12-14): a program process (seen with Chromium's sandboxed tab and GPU processes) could stay
    behind after it ended, unkillable, until Windows restarted: Windows 98 does not end a thread that is being
    created at the moment its process is ended. KernelEx-NG now finishes creating the thread before the process
    is ended, and refuses new threads once it is ending, as Windows NT does.
  Build 204 (2026-12-14): Groove (Office 2007) shows its pictures again instead of "Invalid or unsupported image
    format.". KernelEx-NG's GDI+ can now read JPEG pictures on Windows 98, using Windows' own JPEG decoder.
  Build 203 (2026-12-14): with the experimental sandbox switched on (SBXON.REG), Chromium no longer fails to start
    on profiles where Chromium locks its own main process against generated code (feature BrowserDynamicCodeDisabled,
    switched on by Chromium's field trials): the "no dynamic code" policy with per-thread exceptions is now supported
    as on Windows 10, where KernelEx-NG refused it and Chromium stopped before its first window.
  Build 202 (2026-12-14): the sandbox switches are on the CD as .REG files in TOOLS\SANDBOX (C:\KEXTEST\TOOLS\SANDBOX
    after setup), with a README.TXT and SBXVXD.EXE, which saves what the sandbox driver refused. The CHRVAR test
    launchers (CHRVAR.EXE, CHRVAR1-14.BAT) are no longer on the CD; copies from earlier CDs in C:\KEXTEST\TOOLS can be
    deleted.
  Build 201 (2026-12-14): experimental sandbox support for Chromium-based browsers, OFF by default. With it on,
    Chromium 159 runs without --no-sandbox: its tab processes cannot read or write your files outside the allowed
    folders, write the registry or access the disk directly, even through old DOS calls (a new driver, KXSBX.VXD,
    checks those). To turn it on: HKEY_LOCAL_MACHINE\Software\KernelEx\KexNG, DWORD "SandboxEnforce" = 1, remove
    --no-sandbox from the browser's shortcut, restart the browser. If tabs crash: DWORD "SbxVxdAudit" = 1 (the driver
    only logs); if Windows freezes: DWORD "NoSbxVxd" = 1 (no driver). It raises the bar against ordinary exploits
    but is not a real security boundary: Windows 98 shares memory between all programs and lets any program run
    16-bit code and talk to hardware ports. With it off nothing changes.
  Build 200 (2026-12-14): Windows Media Player with K-Lite plays MP4/MKV again with K-Lite's subtitle filter
    (VSFilter / DirectVobSub) installed. Media Player said "the media type of this file is not recognized"
    (0x80040240) and other DirectShow programs closed with "Runtime Error": DirectShow loads VSFilter through
    Windows 98's own COM library, so KernelEx-NG never prepared the DLL's per-thread data (static TLS), and
    VSFilter's start-up skipped building one of its tables. KernelEx-NG now prepares it for such DLLs too, as
    Windows Vista and later do. New kextest check [TLS DLL via OLE32].
  Build 198 (2026-12-14): Geometry Dash shows its menu background and animations, plays music and sound, and opens
    levels. Windows 98 reports a screen refresh rate of 0 (and an empty "current display mode"); the game timed each
    frame as 1 divided by the refresh rate, so its clock never moved. KernelEx-NG now reports the current mode and the
    screen's refresh rate (60 Hz when the display driver gives none), as Windows 2000 and later do.
  Build 196 (2026-12-14): VLC (and other programs that play sound through KernelEx-NG's audio) no longer crash
    when two of them play at the same time. Windows 98's sound library keeps one lock and its lists in memory that all
    programs share; KernelEx-NG's audio went through it many times a second (two VLCs: one player preparing every
    sound block, the other retrying to open the busy sound card over 100 times a second), and after minutes the
    player crashed in KERNEL32. Sound blocks are now prepared once, and a busy sound card is asked again only once a
    second. KernelEx tab: "Report real OS version to websites" shows only for browsers again (it showed for any
    program next to a folder with a Chromium copy, e.g. on the Desktop).
  Build 195 (2026-12-14): Office 2007 Outlook no longer crashes when it shows a mail-server error; the
    Send/Receive window lists the error text. Cause: in an owner-drawn list that keeps its own strings, Windows 98
    hands the program a 16-bit address of its copy of an item's text when the item is measured, where Windows NT
    hands back the program's own text. KernelEx-NG now passes the program's text, as NT does.
  Build 194 (2026-12-14): Office 2007 OneNote no longer hangs when it closes or when its Activation Wizard is
    cancelled. Cause: Windows 98 refuses a wait on several handles when one object is listed twice (Windows NT
    allows that when any one of them may end the wait), so Office's background job queue never ran its jobs.
    KernelEx-NG now waits on each object once in that case.
  Build 193 (2026-12-14): Office 2007 Groove: an account can be created and logged into, and Groove exits normally
    (it crashed on every exit). The cause was in KernelEx 4.5.2's extra TLS slots (used once a program has taken
    Windows 98's own 80): freeing such a slot always failed; KernelEx-NG now hands out the slot numbers KernelEx's own
    functions expect. New workspaces need an activated Office (reduced functionality mode), as on Windows XP.
  Build 192 (2026-12-14): diagnostic build for Chromium tabs that run out of memory (a Discord tab receiving a
    screen share in a voice call). Nothing behaves differently; KernelEx-NG's crash log (KEXCRASH_chrome.LOG next to
    chrome.exe) now records every reason a memory block above 2 GB could not be given to the tab, instead of only
    the first 20 of all reasons together. To help: run one Discord call with a shared screen until the tab dies,
    then send KEXCRASH_chrome.LOG and debug.log from the chrome-win folder.
  Build 191 (2026-12-14): Office 2007 Groove starts and shows its Account Configuration Wizard. New on the CD:
    SYSTEM\MSFTEDIT.DLL, KernelEx's stand-in for the Windows XP Rich Edit 4.1 library name; it contains no Microsoft
    code and uses the Rich Edit that came with Office (or Windows' own), and is installed only where no MSFTEDIT.DLL
    exists. Programs that ask for Windows NT's low-level keyboard or mouse hook now get one that is never called
    (Windows 98 has none); Groove therefore does not see keystrokes for its idle detection. InfoPath works (its
    start-screen freeze from build 190 was a slow online-content download). Still open: Groove's wizard banner shows "Invalid or unsupported" instead of its picture.
  Build 190 (2026-12-14): more of Microsoft Office 2007. Outlook creates its mail file (.pst), opens its main window
    and runs Send/Receive; Office's own Setup can now take a product key ("Enter your Product Key", the Activation
    Wizard opens); OneNote finds its documents folder and opens its main window. Fixes for programs in general: waiting
    for the result of a disk write, security descriptors and access checks, user and account names, a newer Windows
    Installer function, COM calls between threads made with newer Microsoft compilers, the last error after creating a
    file. Outlook and InfoPath need Internet Explorer 6 (with Outlook Express) installed, as on Windows XP. Not finished:
    OneNote does not close (end it with Ctrl+Alt+Del), InfoPath freezes on its start screen, Groove shows no window,
    Outlook can crash while it shows a mail-server error. An Office copy without an accepted product key runs in
    reduced functionality mode (no new documents) once its trial starts are used up, as on Windows XP.
  Build 189 (2026-12-13): Microsoft Office 2007. The setup installs, and Word, Excel, PowerPoint, Access and Publisher
    start and close normally. Windows Explorer no longer crashes at every start after Office 2007 is installed (Groove's
    icon add-on). The "requires a newer version of Windows" message at the first start of an Office program is gone.
    KEXSETUP gives the Office 2007 programs a Windows XP SP3 setting automatically. Outlook and OneNote now start but
    are not finished (Outlook cannot yet create its mail file, OneNote complains about the documents folder); InfoPath
    needs Internet Explorer 6. The included GDI+ (gdiplus.dll) is now Wine's GDI+; Microsoft's GDI+ redistributable,
    when you install it, is kept and is still the better choice.
  Build 188 (2026-12-12): Chromium's component updater works. Chromium reads a part of the Windows NT thread block
    that Windows 98 does not have when it checks how a thread uses COM; the browser then stopped about 80-100 seconds
    after start (also while a video played) unless it was started with --disable-component-update. KernelEx now
    answers that check itself, the way Windows NT would, without changing the browser's code. The first start of a new
    Chrome version looks the check up in the background (about a minute); later starts use what was found.
  Build 187 (2026-12-12): more Chromium fixes. A browser or tab process that hung while closing (it stayed in
    memory, could not be ended and kept Windows from shutting down) now ends. The browser no longer dies now and then
    with "Not enough storage" while it opens a connection to one of its own processes. Chromium's component updater
    cannot work on Windows 98 (it reads a part of the Windows NT thread block that Windows 98 does not have, and stops
    the browser about 80 seconds after start): fixed in build 188.
  Build 186 (2026-12-12): modern HTTPS for programs written for Windows 7-11. KEXSCHAN.DLL is a TLS 1.2 / 1.3
    security package with the interface of Windows' SChannel (made with the open-source Mbed TLS); programs that use
    Windows' own TLS (SSPI: WinHTTP, .NET's HttpWebRequest/SslStream, curl's schannel version, ...) now reach today's
    websites, check certificates against the root certificates Setup added, and check revocation (OCSP/CRL) when they
    ask for it. Windows 98 programs (Internet Explorer, Outlook Express) keep Windows 98's own SChannel unchanged.
    WINHTTP.DLL is now a real WinHTTP (it used to fail every call). Mojang's Minecraft.exe now downloads and starts
    Minecraft Launcher (its Java launcher; logging in to play still needs a Microsoft account). Also fixed: programs
    that wait for network events and then ask select() (curl, Mojang's launcher) no longer wait forever; curl 8 no
    longer crashes on its first HTTPS transfer.
  Build 185 (2026-12-12): a program that crashes while it is already closing now ends. Before, Chromium-based
    browsers could stay in memory after such a crash (seen when the SoftGPU OpenGL driver aborted them), could not be
    ended from Task Manager's Close Program box and kept Windows from shutting down.
  Build 184 (2026-12-11): programs that run Java 9 or later inside their own program file (made with jpackage and
    similar launchers, with the Java runtime in a folder of their own) start: Java no longer stops with "Unknown
    platform". SetDllDirectory works for modern programs. Small memory blocks from a program's own heaps are
    8-byte aligned, as on Windows NT.
  Build 183 (2026-12-11): Minecraft launchers. Prism Launcher 7.2 Legacy and ATLauncher start, find the installed
    Java versions and download over HTTPS (a Microsoft account is still needed to play). Setup now adds today's
    trusted root certificates (Mozilla's list, 113 roots) so programs that check HTTPS against the Windows store
    recognise current websites; uninstalling removes exactly the ones it added. Programs started with their output
    redirected (Qt's QProcess and others) now receive that output. Mojang's own Minecraft launcher does not work yet
    (it needs WinHTTP with TLS 1.2).
  Build 182 (2026-12-11): programs that bring Microsoft's C runtime along (ucrtbase.dll and api-ms-win-*.dll beside the
    program) start without a KernelEx setting. They stopped at once with "kernel32.dll!VerifyVersionInfoW is not
    available" (a box that could hang Windows). Windows 98 programs are unaffected: they still do not see the function.
  Build 181 (2026-12-08): uninstalling KernelEx-NG removes everything again: files a running program still has open
    are now deleted at the next start (7 api-ms-win-core DLLs used to stay in C:\WINDOWS\SYSTEM with "cannot delete").
  Build 180 (2026-12-08): uninstalling KernelEx-NG and installing it again without restarting in between no longer
    breaks it. The uninstall marks files that are in use for deletion at the next start; the new install now cancels
    those marks, so KEXNT.DLL and KEXVER.DLL stay (before, every modern program then failed with "error 31").
  Build 179 (2026-12-08): Basilisk no longer crashes on x.com (Twitter) with "invalid page fault in module KEXBASES.DLL".
    Some modern programs use a lock that Windows NT lets them use without setting it up first; Windows 98 refused it.
  Build 178 (2026-12-08): programs that ask Windows for the text of a network (Winsock) error now get one, as on
    Windows NT; Chromium's network service no longer stops when network logging (net-export) is on and a host name
    cannot be found.
  Build 177 (2026-12-08): repairs builds 173, 175 and 176, whose CD lacked STUBS\bcryptprimitives.dll: KEXSETUP stopped
    with "ERROR: cannot copy ...\bcryptprimitives.dll (error 2)". Install this build instead of 173, 175 or 176.
  Build 176 (2026-12-08): double-clicking an .msi package now installs packages made for newer Windows too (Java 17,
    Java 21 and other packages for Windows Installer 3 and later, or with "Windows 7 or later" checks): KernelEx-NG's
    small helper KEXMSI decides per package. Packages that Windows 98's own Windows Installer can install still go to
    it exactly as before; only the others are installed by KEXMSI, with the normal setup wizard. Each decision is noted
    in C:\WINDOWS\KEXMSI.LOG. Uninstalling KernelEx-NG puts the original .msi command back.
  Build 175 (2026-12-08): Chromium's first tab no longer stays blank (it did on about 2 of 3 starts), and a key press
    afterwards no longer closes the browser. KernelEx-NG kept a stale record of a shared-memory handle after Chromium
    closed it from another process, so a later read-only block looked writable and Chromium dropped the tab's
    connection. Tested: 16 of 16 cold starts draw the page; a 10-minute session with 12 tabs ran without a crash.
  Build 173 (2026-12-08): Java 8's update scheduler (jusched.exe, "Java Update") no longer shows "This program has
    performed an illegal operation" after Windows starts. Java's crash reports (hs_err_pid*.log) can now be written when
    Java runs from the root of a drive.
  Build 172 (2026-12-08): sound in Basilisk and Mypal again. Their audio code asks Windows' modern audio interface for
    a per-stream volume control that KernelEx-NG's audio layer did not have, and then played nothing. Programs that
    play through that interface are now noted in C:\WINDOWS\TEMP\KEXAUDIO.LOG (and anything they ask for that is
    missing), so a silent program shows why.
  Build 171 (2026-12-08): Chromium-based browsers keep a quarter more shared memory: starting the browser no longer
    loses 235 MB of Windows 98's shared memory area until the next restart (it lost it at every start). Modern programs
    now see the page file and commit figures Windows NT would show (they saw 0). Documented: Windows 98 can commit
    about 4 GB in total whatever the RAM size, so with more than 2 GB of RAM the swap file never grows past
    4 GB minus RAM. Still open: the first Chromium tab often stays blank (about 2 of 3 cold starts on the test VM).
  Build 170 (2026-12-08): Java 17 and Java 21 run: Eclipse Temurin JDK 17 (java, javac) and BellSoft Liberica JRE 21
    start and pass the Java test set (files, network, threads, zip, Swing windows), and their MSI packages accept
    Windows 98 when installed from a modern program. Java 7 and 8 are unchanged and still see Windows 98; Java 9 and
    later see Windows 8.1, which they require. Modern programs now get 8-byte aligned memory blocks as on Windows NT
    (Java 21 crashed now and then without this). Known open: Java 8's update scheduler (jusched.exe) crashes at start;
    double-clicking a Java 17/21 .msi still uses Windows 98's own Windows Installer, which cannot open it.
  Build 169 (2026-12-07): Chromium: its crash handler (Crashpad) now starts - Chromium no longer logs "crash server
    failed to launch", and a crash writes a crash report (C:\<profile>\Crashpad\reports\*.dmp) that names the cause.
    When Windows runs out of memory + swap file, modern programs get the error Windows NT gives (Chromium can then close
    a background tab instead of crashing). Still open: the first tab sometimes stays blank, and a key press then closes
    Chromium - the cause is being measured. Also contains the Java 8 installer work from build 168.
  Build 168 (2026-12-07, released in build 169): Java 8 on a plain Windows 98 SE (Internet Explorer 5): Java 8 Update
    513 and the public Java that comes with JDK 8u181 now install (they failed with error 1603), and so does the Java
    Auto Updater. KernelEx-NG's diagnostic logs of programs installed under Program Files are now written to
    C:\WINDOWS\KEXLOGS instead of the program's folder (they kept installers from re-using a folder after a failed install).

  Build 167 (2026-12-07): Basilisk / Mypal: rotated text and symbols are drawn again (e.g. the small arrows in front of
    html5test's rows). Windows 98 cannot rotate text the way these browsers ask; KernelEx-NG now draws it with a rotated
    font instead.

  Build 166 (2026-12-07): Basilisk / Mypal: fixes missing and overlapping parts of pages after scrolling (rows without
    labels or icons, missing headings, pieces of earlier scroll positions). One rotated character on a page (Windows 98
    cannot draw rotated text this way) made the browser drop the rest of what it was drawing. Rotated text is now drawn
    unrotated instead, so the rest of the page is painted. Known limit: rotated symbols (e.g. small arrows) may be
    missing or upright.

  Build 165 (2026-12-07): Basilisk / Mypal (and other programs that draw from a second thread): fixes the smearing
    when a window is dragged - copies of the window left on the desktop and inside the window. The browser changed the
    clipping of a shared Windows 98 drawing context after giving it back, and the next program to paint (often the
    desktop) painted only part of what it should. Not fixed yet: missing or overlapping blocks while scrolling
    html5test in Basilisk.

  Build 163 (2026-12-06): Mypal / Basilisk: fixes garbled page text (letters replaced by other letters or symbols, e.g.
    on html5test.co). Some web fonts declare no code pages; Windows 98 then installs them but cannot find them by name,
    and the browser drew text with the wrong font. KernelEx-NG now prepares such fonts for Windows 98, and if a font
    still cannot be used, the browser falls back to a normal font.

  Build 162 (2026-12-06): Mypal / Basilisk (and other Firefox-family browsers): fixes wrong symbols in the browser's own
    tabs and toolbar (e.g. every "5" drawn as the HTML5 logo, blank toolbar buttons) and pages whose scripts never
    finished (html5test). Web fonts of a page used to stay installed for the whole Windows session after a browser crash
    and were then taken for system fonts; now they are hidden from other programs and cleaned up.

  Build 161 (2026-12-06): fixes ".NET Framework 4.0: Download failed with error code 0x800B010B" (and other setups
    that check the signature of a very large file). After Windows 98 has been running for a while, its shared memory
    area is too fragmented to map a 181 MB file, so Windows' signature check failed; KernelEx-NG now checks such
    signatures by reading the file in small pieces, including the older timestamp format these 2010 packages use.

  Build 160 (2026-12-06): fixes ".NET Framework 4.0 setup says WIC is missing although it is installed" on machines that
    had an early KernelEx-NG build: a leftover rule of KernelEx-NG's own setup made the .NET setup engine see Windows XP
    SP2, and under SP2 the setup looks for WIC in a folder Windows 98 does not have. Installing this build removes the
    rule; restart Windows afterwards.

  Build 159 (2026-12-06): volume changes (VLC's slider) are heard at once instead of after a long delay. (Its note about
    "Windows XP SP2" on the .NET 4.0 setup's tab was a wrong guess - see build 160.)

  Build 158 (2026-12-06): VLC no longer crashes when you open a menu ("invalid page fault in module LIBQT_PLUGIN.DLL").
    Qt 5 programs register their menu windows with a Windows XP drop-shadow style that Windows 98 refuses; KernelEx-NG
    now registers them without the shadow. Other Qt 5 programs with menus or drop-down lists benefit too.

  Build 157 (2026-12-06): VLC's volume slider works. VLC (and other programs using Windows' modern audio) set the
    volume through the "audio session", which KernelEx-NG's audio layer did not have, so 0-100 % sounded the same.

  Build 156 (2026-12-06): the .NET Framework 4.0 setup now tells you what is missing. When a requirement was not met,
    it ended right after its splash screen without a word, because its message window uses a "SysLink" control that
    Windows 98 does not have; KernelEx-NG now provides it to modern programs. Most common reason on Windows 98: the
    Windows Imaging Component is missing (install .NET 3.5 SP1 first, which brings it, or WIC_x86_enu.exe).

  Build 155 (2026-12-06): the .NET Framework 4.0 setup needs Microsoft's MSXML 3, which Windows 98 SE does not have:
    without it the setup ends right after its splash screen, with no message (its log C:\WINDOWS\TEMP\Setup_*.html
    says "DOMDocument30 ... Class not registered"). Install Internet Explorer 6 SP1 or Microsoft's MSXML 3.0 SP7 first
    (MSXML 6 from the .NET 3.5 setup cannot stand in for it). KEXSETUP's log now says when MSXML 3 is missing. In the
    KernelEx tab "Windows XP SP3" now comes after "Windows XP SP2", and "Windows 98 SE + version API" is called
    "Default mode + version API" (it always reported the real Windows version - 95, 98 or ME).

  Build 154 (2026-12-06): fixes two regressions. Mypal (and other Mozilla browsers with a 1 MB stack) stopped at start
    with "Couldn't load XPCOM" and an illegal operation in XUL.DLL since build 150: KernelEx-NG reported a stack a few
    KB smaller than 1 MB, which Mozilla refuses. Since build 152, installers and other Windows 9x programs that use
    Microsoft's Layer for Unicode (UNICOWS.DLL) could die with "stack fault in module UNICOWS.DLL" (Mypal's setup).

  Build 153 (2026-12-06): .NET Framework 4.8 works on Windows 98 when .NET 4.0 is installed first. Windows 7 and later
    have the .NET 4 start-up file mscoree.dll built in, so the 4.8 setup never installs it; on Windows 98 it comes with
    .NET 4.0. Upgrading 4.0 to 4.8 used to delete it (no .NET program started any more); KEXSETUP now registers it as
    a shared system file, so it stays. Order on a clean Windows 98 SE: MSXML 3 (Internet Explorer 6 SP1), .NET 3.5 SP1
    (brings WIC) or WIC_x86_enu.exe, then .NET 4.0, then .NET 4.8. RSA keys of 1024 bits and more need Microsoft's
    128-bit crypto providers (Internet Explorer 6). WinForms on .NET 4.x now uses Microsoft's GDI+ that the .NET 3.5 SP1
    setup installs (in its .NET 2.0 folder) instead of KernelEx-NG's small one - install .NET 3.5 SP1 first.

  Build 152 (2026-12-06): .NET Framework 3.5 SP1 installs completely on a clean Windows 98 SE, including the
    Windows Imaging Component, which its setup installs with Windows XP's hotfix installer (WPF can now save and render
    images). For that installer KernelEx-NG adds Windows XP's catalog, string-table and version functions, publishes
    Windows 98's own catalog functions under their NT names, and KEXSETUP adds two small data-only files to SYSTEM
    (PIDGEN.DLL, HAL.DLL: no code, only the edition / version data the installer reads) and the registry value
    Windows NT\CurrentVersion\CurrentType. The XPS Essentials Pack (an update of Windows XP's print spooler) is still
    skipped on purpose. Also fixed: .NET 3.0 SP2 service registration ("the handle is invalid"), the .NET 3.5 package
    extraction, process start from programs that use Microsoft's Layer for Unicode, WPF on .NET 4.0, and the .NET 4.0
    native image generator (it crashed over and over during the 4.0 setup).
    .NET Framework 4.0 needs, as on Windows XP, MSXML 3 (Internet Explorer 6 SP1 or Microsoft's MSXML 3.0 SP7;
    without it the 4.0 setup closes right after its splash screen) and the Windows Imaging Component (comes with the
    .NET 3.5 SP1 setup, or run Microsoft's WIC_x86_enu.exe, which now installs on Windows 98).

  Build 151 (2026-12-05): fixes build 150's "Windows XP SP3" profile. Build 150 listed it above "Windows XP SP2",
    but KernelEx builds its profiles in list order and XP SP3 was based on XP SP2, so the XP SP3 profile failed to
    load (the .NET 4.0 setup could not start its Setup.exe). XP SP3 now carries XP SP2's settings itself.

  Build 150 (2026-12-05): the CD keeps its files in folders (SYSTEM, APISETS, STUBS, TOOLS, TESTS; copy it with
    XCOPY /S /E). Pale Moon / Mozilla "stack fault in MOZJS.DLL" fixed: Windows 98 ends a thread's stack 72 KB above
    its start, NT almost at it; programs now get told only the usable part. "Windows XP SP3" is listed right above
    "Windows XP SP2" on the KernelEx tab.

  Build 149 (2026-12-05): Java 7, Java 8u181 and the latest Java 8 (8u513) install and run (Java test 12/12 each).
    Every program built for newer Windows is much faster again: since build 132 each lock/unlock of a critical
    section searched KernelEx's function tables by name (Mypal: a page with 3000 text rows 3 s -> 0.08 s).
    New: NTFS junctions and symbolic links on FAT32 for programs built for NT (Java's "latest\jre-1.8");
    Explorer and Windows 9x programs see an empty folder. NT services are recorded (not run). msiexec command
    lines from NT programs are converted for Windows Installer 2.0. A DLL that other DLLs still forward to is no
    longer unloaded under them. CryptBinaryToString / CryptStringToBinary, SaferiIsExecutableFileType.

  Build 148 (2026-12-05): removing the .NET Framework 4.8 works: ASP.NET's registration tool no longer hits a fatal
    .NET runtime error (the runtime read NT-only per-thread COM data straight from the thread block). Reinstalling
    no longer freezes the whole PC during native image generation: two separate Windows 98 mappings of the same file
    in one program made Windows 98 free one of its memory records twice; kexnt now keeps one mapping per file.

  Build 147 (2026-12-05): .NET native images work: ngen now compiles and installs them (mscorlib, System, ...) and
    .NET 4.8 programs use them. Fixed: unmapping a file view by an address inside it, the program's own views of
    native images, and FILE_SHARE_DELETE (renaming or deleting a file that is still open, as NT allows).

  Build 146 (2026-11-29): the .NET 4.8 setup no longer stops at its native-image step (ngen): programs that load
    the .NET runtime themselves (ngen, mscorsvw, aspnet_regiis) now get the same .NET fixes as .NET programs.
    Native images are not generated yet (programs run without them). Known issue: removing 4.8 can stop at
    aspnet_regiis (a hidden runtime error box) - end it with Ctrl+Alt+Del.

  Build 145 (2026-11-29): the .NET Framework 4.8 offline installer (NDP48-x86-x64-AllOS-ENU.exe) installs. kexnt
    now checks Authenticode signatures made with SHA-256 itself when Windows 98 cannot (files, certificate chains
    and timestamps are verified in full; a changed file is still refused), and KEXSETUP adds Microsoft's public 2010
    and 2011 root certificates. Also: answers for the Windows Installer service, security descriptor functions,
    patches merged for packages with external cabinets, and ASP.NET's registration tool no longer crashes (network
    account functions, a loadperf.dll stub; Software Restriction Policy functions the updated .NET 4.8 runtime needs).
    Diagnostics: the crash log names C++ exceptions and missing delay-load imports.
    (Its ngen known issue is fixed in build 146.)

  Build 144 (2026-11-28): .NET Framework 4.0 passes the whole test suite (console, LINQ, tasks/PLINQ, WinForms, WCF,
    sockets, WPF, XPS, WF 3 and WF 4). The .NET Framework 4.8 runtime works too (same suite) once installed; its
    offline installer now unpacks (very large memory blocks) and starts its setup, which still stops with code 5100 -
    see ARCHITECTURE.md "Build 144" for the way the test VM installed it. New: Windows 7 functions the 4.8 runtime uses,
    COM object contexts, sockets for .NET 4, RSA keys in .NET 4, KernelEx's wtsapi32.dll rebuilt, a D3DCompiler_47
    stub, WPF set to software rendering (only if you have no setting of your own).

  Build 143 (2026-11-28): .NET's LocalPrintServer and print queue lists work: kexnt gives programs the local print
    server handle Windows 98 does not have (OpenPrinter with no name) and its own Unicode EnumPrinters (levels 1, 2,
    4, 5; KernelEx's older one reported wrong sizes). XPS 4/4.

  Build 142 (2026-11-28): Windows Workflow Foundation runs (WorkflowRuntime with the default and the manual
    scheduler). kexnt: GetKernelObjectSecurity gives .NET programs a DACL (Everyone, full access) instead of a NULL
    one; a small HKEY_PERFORMANCE_DATA emulation for modern programs (.NET performance counter categories, which
    get counter indexes registered the way lodctr would). WF 3/3.

  Build 141 (2026-11-28): WPF bitmaps work (RenderTargetBitmap, PNG encoding) with Microsoft's Windows Imaging
    Component: KEXSETUP installs it from WIC_x86_enu.exe next to it (the package's own "/x:" extractor, then its DLLs
    and the registry section of its INF; its installer itself refuses Windows 98). kexnt adds what WIC 1.0 needs on
    Windows 98: MSVCRT operator new[], _aligned_malloc/_aligned_free, _vscwprintf, _wtof; OLE32 HICON_UserSize/
    Marshal/Unmarshal/Free. WPF 5/5, XPS 3/4.

  Build 140 (2026-11-28): WPF runs on Windows 98 SE: a window with animation and data binding, XAML, layout, fonts;
    XPS documents write and read back. Fixes:
    - VirtualQuery reports a program's own file view as NT does (MEM_MAPPED, the protection it was mapped with);
      WPF's font cache checked both and ended the process with "Unrecoverable system error".
    - NT-layout critical sections only for the .NET runtime's own modules. Other code in a .NET process keeps
      Windows 98's layout: SoftGPU's Direct3D driver (MESA3D) read them the 98 way and crashed in every WPF program.
    - KernelEx's uxtheme.dll rebuilt: it refused to load in programs KernelEx runs as NT (WPF themes). KEXSETUP
      installs it into C:\WINDOWS\KERNELEX and keeps the original as UXTHEME.ORG.
    Still open: WPF bitmap encoding/RenderTargetBitmap (needs the Windows Imaging Component), LocalPrintServer,
    Windows Workflow (WF).

  Build 139 (2026-11-28): WCF over net.tcp works on Windows 98 (service host + 500 calls from 10 threads, faults,
    one-way calls). In .NET programs only, sockets can now join I/O completion ports: overlapped WSARecv/WSASend
    complete through an event and kexnt queues the packet; AcceptEx (unsupported by Windows 98's Winsock) is done
    with accept() on a worker thread, and the program's pre-made accept socket is mapped to the accepted one for
    every socket call .NET makes. Other programs are unchanged. kextest 845/0.

  Build 138 (2026-11-28): .NET 2.0-3.5 runtime fixes from a stress test (probes/dotnet). Core .NET 2.0 (25/25),
    LINQ/.NET 3.5 (10/10) and Windows Forms/GDI+ (2/2) pass. Fixed, each proven with a probe first:
    - CryptAcquireContext PROV_RSA_AES (XP SP3 type 24) falls back to the Enhanced RSA provider (.NET hashing, RSA,
      Remoting identities failed with 0x80090017).
    - Service calls answer like a service manager with no services (OpenService, GetServiceKeyName/DisplayName ->
      ERROR_SERVICE_DOES_NOT_EXIST; CloseServiceHandle of the placeholder manager handle succeeds).
    - SystemParametersInfoW: Windows 2000/XP GET actions Windows 98 rejects return the XP defaults (WPF threw).
    - ntdll: RtlInitializeBitMap/SetBits/ClearBits/FindClearBits(AndSet)/AreBits*, DbgPrintEx, RtlFreeSid,
      RtlAllocateAndInitializeSid, RtlInitializeSid, the NT LPC port calls (no port: as NT without the font cache
      service); GDI32 GdiEntry13. wpfgfx_v0300.dll (WPF) can load now.
    - ADVAPI32 LsaLookupSids, SECUR32 LsaGetLogonSessionData (WindowsIdentity.Name / AuthenticationType).
    - VirtualAlloc: committing pages of the program's own file-mapping view is allowed (WPF font cache).
    - Event log calls write the event into the program's KEXCRASH log (Windows 98 has none).
    Still open: WPF/XPS stop with a CLR fatal error while parsing XAML; WF (NullReferenceException in
    DebugController.InitializeProcessSecurity); WCF client cannot connect to its own net.tcp host; WCF's
    ServiceModelReg stops with "The handle is invalid" (machine.config lacked the system.serviceModel declarations).

  Build 137 (2026-11-28): .NET 3.5 SP1 installs completely on Windows 98 SE, with .NET 3.0 SP2 WCF, WF, WPF,
    CardSpace and XPS. Two fixes:
    - WiX custom actions separate their CustomActionData fields with character U+0080, which Windows 98's ANSI
      Windows Installer stored as '?', so ExecSecureObjects/ExecXmlConfig could not read their data (0x80070103).
      MsiSetPropertyW now stores U+0080 as the character of ANSI byte 0x80, and MsiGetPropertyW("CustomActionData")
      returns it as U+0080 again.
    - Windows Installer skips service installation on Windows 98, but the WiX ServiceConfig table still tried to
      configure the (absent) WPF font cache service and rolled the install back. Converted NT-only packages now
      have no ServiceConfig rows.

  Build 136 (2026-11-28): .NET 3.5 SP1 on Windows 98: the WF/WPF/WCS/XPS files of .NET 3.0 SP2 are now merged.
    Cause: the patch merge wrote every patch transform to one temporary file; Windows Installer 2.0 keeps an
    applied transform open, so all transforms after the first failed (share violation) and only the WCF patch
    was merged. Each transform now gets its own temporary file. Build 135's condition rewrite was a wrong guess
    and is removed. Still open: the .NET 3.0 SP2 install stops at the ExecSecureObjects custom action (font cache
    service permissions). If 134/135 was used: uninstall .NET 3.5 SP1 and .NET 3.0 SP2, delete
    C:\WINDOWS\KEXMSI\netfx30a_x86_kx98p*.msi, then run the .NET 3.5 SP1 setup again.

  Build 135 (2026-11-28): WITHDRAWN (wrong guess, removed in 136). Rewrote NOT Version9X component conditions.
    Root cause: patch transforms for WPF/WF/WCS/XPS add Component rows with condition "NOT Version9X".
    On Windows 98 this evaluates to NOT 410 = FALSE, so MSI generates ChangeMedia calls for the cabs
    but no FileCopy operations. nt_component_conditions() in msicompat_ext.c previously only handled
    pure VersionNT conditions and ignored negated Version9X conditions. Fix: collect "NOT Version9X"
    conditions (without VersionNT) into a second list and rewrite them through xp_cond() so they become
    "NOT """ = TRUE, allowing all WF/WPF/WCS/XPS files to be installed. Fixed in msicompat_ext.c.

  Build 134 (2026-11-28): .NET 3.5 SP1 on Windows 98: fix WF/WPF/WCS/XPS components still missing after 133.
    Root cause: DOTNETFX35.EXE makes a second MsiInstallProductW call for netfx30a_x86.msi without PATCH=
    (chain verify/repair pass). Without PATCH=, kex_slip_install returned FALSE so conv_w processed the
    original D:\ extraction MSI and created netfx30a_x86_kx98.msi beside it, but the MSI source cache from
    the first install registered the package as netfx30a_x86_kx98p_kx98.msi in %WINDIR%\KEXMSI\ - name
    mismatch caused error 1316, aborting the WF/WPF/WCS/XPS component install phase. Fixed in
    kex_slip_install: when no PATCH= is in cmd, check if %WINDIR%\KEXMSI\<basename>_kx98p.msi already
    exists; if so, return it so conv_w produces the matching _kx98p_kx98.msi name.

  Build 133 (2026-11-28): .NET 3.5 SP1 on Windows 98: fix .NET 3.0 SP2 partial install (only WCF files were
    installed; WPF, WF, WCS and XPS components missing). Root cause: cabinet streams in .NET 3.0 patches use
    MSI-encoded names that begin with bytes <= 0x20, filtered out by the previous stream-name check. Fixed by
    replacing the MSI API cabinet-extraction path with direct IStorage stream enumeration and MSCF magic
    detection, which is encoding-agnostic.

  Build 132 (2026-11-27): .NET 3.5 SP1 installs to "Setup complete" on Windows 98 SE. Merged: MSI 3
    slipstream (patches merged into the package before install), prntvpt.dll stub (skips XPS print update),
    QueryServiceConfig2W/A stubs (WixCA custom action), PROCESSOR_ARCHITECTURE=x86 supplied to env_ext,
    MsiDetermineApplicablePatches stub.

  Build 131 (2026-11-21): Firefox 115 ESR window appears. KEXTRACE deadlock fix (bounded spin). DWrite.dll,
    TextShaping.dll, ucrtbase.dll via KEXSETUP. kextest regression suite green (772/0).
