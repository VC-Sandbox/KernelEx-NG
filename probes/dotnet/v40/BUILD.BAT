@echo off
rem BUILD.BAT for C:\T4: the same tests (sources in C:\T) built with the .NET 4 C# compiler
C:\WINDOWS\Microsoft.NET\Framework\v4.0.30319\csc.exe @C:\T4\CORE20.RSP > C:\T4\CORE20.CSC
C:\WINDOWS\Microsoft.NET\Framework\v4.0.30319\csc.exe @C:\T4\D3DNET.RSP > C:\T4\D3DNET.CSC
C:\WINDOWS\Microsoft.NET\Framework\v4.0.30319\csc.exe @C:\T4\DACL.RSP > C:\T4\DACL.CSC
C:\WINDOWS\Microsoft.NET\Framework\v4.0.30319\csc.exe @C:\T4\FCACHE.RSP > C:\T4\FCACHE.CSC
C:\WINDOWS\Microsoft.NET\Framework\v4.0.30319\csc.exe @C:\T4\FMAP.RSP > C:\T4\FMAP.CSC
C:\WINDOWS\Microsoft.NET\Framework\v4.0.30319\csc.exe @C:\T4\IIS.RSP > C:\T4\IIS.CSC
C:\WINDOWS\Microsoft.NET\Framework\v4.0.30319\csc.exe @C:\T4\NET35.RSP > C:\T4\NET35.CSC
C:\WINDOWS\Microsoft.NET\Framework\v4.0.30319\csc.exe @C:\T4\PCINST.RSP > C:\T4\PCINST.CSC
C:\WINDOWS\Microsoft.NET\Framework\v4.0.30319\csc.exe @C:\T4\PERFCTR.RSP > C:\T4\PERFCTR.CSC
C:\WINDOWS\Microsoft.NET\Framework\v4.0.30319\csc.exe @C:\T4\PINVOKES.RSP > C:\T4\PINVOKES.CSC
C:\WINDOWS\Microsoft.NET\Framework\v4.0.30319\csc.exe @C:\T4\PROCSEC.RSP > C:\T4\PROCSEC.CSC
C:\WINDOWS\Microsoft.NET\Framework\v4.0.30319\csc.exe @C:\T4\SMRCOMP.RSP > C:\T4\SMRCOMP.CSC
C:\WINDOWS\Microsoft.NET\Framework\v4.0.30319\csc.exe @C:\T4\SOCKIOCP.RSP > C:\T4\SOCKIOCP.CSC
C:\WINDOWS\Microsoft.NET\Framework\v4.0.30319\csc.exe @C:\T4\WCF.RSP > C:\T4\WCF.CSC
C:\WINDOWS\Microsoft.NET\Framework\v4.0.30319\csc.exe @C:\T4\WCFHOST.RSP > C:\T4\WCFHOST.CSC
C:\WINDOWS\Microsoft.NET\Framework\v4.0.30319\csc.exe @C:\T4\WF.RSP > C:\T4\WF.CSC
C:\WINDOWS\Microsoft.NET\Framework\v4.0.30319\csc.exe @C:\T4\WFPINV.RSP > C:\T4\WFPINV.CSC
C:\WINDOWS\Microsoft.NET\Framework\v4.0.30319\csc.exe @C:\T4\WINFORMS.RSP > C:\T4\WINFORMS.CSC
C:\WINDOWS\Microsoft.NET\Framework\v4.0.30319\csc.exe @C:\T4\WPF.RSP > C:\T4\WPF.CSC
C:\WINDOWS\Microsoft.NET\Framework\v4.0.30319\csc.exe @C:\T4\WPFSTEP.RSP > C:\T4\WPFSTEP.CSC
C:\WINDOWS\Microsoft.NET\Framework\v4.0.30319\csc.exe @C:\T4\XPS.RSP > C:\T4\XPS.CSC
C:\WINDOWS\Microsoft.NET\Framework\v4.0.30319\csc.exe @C:\T4\NET40.RSP > C:\T4\NET40.CSC
