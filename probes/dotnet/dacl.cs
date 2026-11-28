// dacl.cs - probe: the process security descriptor as WF's DebugController reads it (GetKernelObjectSecurity on
// GetCurrentProcess(), DACL) parsed with RawSecurityDescriptor: is DiscretionaryAcl null? C:\T\DACL.LOG
using System;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
class P {
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetKernelObjectSecurity(IntPtr h, int info, byte[] sd, int len, out int need);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    static int Main() {
        T.Init("DACL");
        T.Run("process DACL via RawSecurityDescriptor", delegate {
            int need; GetKernelObjectSecurity(GetCurrentProcess(), 4, null, 0, out need); T.Log("need " + need);
            byte[] b = new byte[need]; T.Check(GetKernelObjectSecurity(GetCurrentProcess(), 4, b, need, out need), "GetKernelObjectSecurity");
            RawSecurityDescriptor sd = new RawSecurityDescriptor(b, 0);
            T.Log("control " + sd.ControlFlags + " dacl " + (sd.DiscretionaryAcl == null ? "NULL" : sd.DiscretionaryAcl.Count + " ace(s)"));
            T.Check(sd.DiscretionaryAcl != null, "DiscretionaryAcl present");
            sd.DiscretionaryAcl.InsertAce(0, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, 0x1F0FFF, WindowsIdentity.GetCurrent().User, false, null));
            T.Log("ace inserted, now " + sd.DiscretionaryAcl.Count);
        });
        return T.End();
    }
}
