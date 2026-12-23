KernelEx-NG sandbox switches (experimental Chromium sandbox support)
=====================================================================

All switches are DWORD values in HKEY_LOCAL_MACHINE\Software\KernelEx\KexNG. A value that does not exist counts
as its default, so a fresh install shows none of them in the Registry Editor. Double-click a .REG file to set it
(the Registry Editor asks to confirm). Restart the browser afterwards; no reboot is needed.

  Default       (no value)           sandbox support ON for Google Chrome and Microsoft Edge, OFF for everything else.
                                     These two do not work without it. Nothing to do.
  SBXON.REG     SandboxEnforce = 1   ON for every modern program (plain Chromium, for example). Then remove
                                     --no-sandbox from the browser's shortcut: with --no-sandbox Chromium
                                     sandboxes nothing and this switch changes nothing.
  SBXOFF.REG    SandboxEnforce = 0   OFF for every program. Chrome and Edge then need --no-sandbox in their shortcuts.
                                     An earlier SBXOFF.REG or DEFAULTS.REG stays in force after an update: use the
                                     new DEFAULTS.REG once.

Only where the sandbox support is on:
  AUDITON.REG   SbxVxdAudit = 1      the ring-0 driver KXSBX.VXD only LOGS what it would refuse (use this when
                                     browser tabs crash, to see what the driver refused)
  AUDITOFF.REG  SbxVxdAudit = 0      the driver refuses (default)
  VXDOFF.REG    NoSbxVxd = 1         no ring-0 driver at all (use this if Windows freezes); the rest of the
                                     sandbox still works in KernelEx-NG's own layer
  VXDON.REG     NoSbxVxd = 0         the driver is used (default)
  ACGOFF.REG    SandboxACG = 0       "no dynamic code" policy refused, as before the sandbox work
  ACGON.REG     SandboxACG = 1       "no dynamic code" policy enforced (default)
  SIGOFF.REG    SandboxSigPolicy = 0 "signed DLLs only" policy refused, as before the sandbox work
  SIGON.REG     SandboxSigPolicy = 1 "signed DLLs only" policy enforced (default)
  DEFAULTS.REG  all five back to their defaults (sandbox for Chrome and Edge only)

Logs
  The browser's KEXCRASH log (next to chrome.exe, or in C:\WINDOWS\KEXLOGS for programs under Program Files) has
  one line "sandbox: process registered with KXSBX.VXD" per sandboxed process and "sandbox: access denied" lines.
  What the driver itself refused (or, with AUDITON, would have refused):
      SBXVXD dump C:\SBXLOG.TXT
  writes the driver's state and its last 2048 verdicts to C:\SBXLOG.TXT. Run it from this folder.
  SBXVXD C:\SBXTEST.TXT (no "dump") runs the driver's self-test (57 checks; it starts test copies of itself;
  close sandboxed browsers first - the test expects no other sandboxed process).

Limits
  The sandbox enforces Chromium's rules, but it is not a real security boundary on Windows 98: every program can
  reach memory shared by all programs, run 16-bit code and use hardware ports. See README.TXT on the CD.
