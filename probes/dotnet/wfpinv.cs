// wfpinv.cs - probe: P/Invoke imports of System.Workflow.Runtime (DLL!entry) and the members of its
// DebugEngine.DebugController (reflection metadata only), for WF's NullReferenceException in
// DebugController.InitializeProcessSecurity. C:\T\WFPINV.LOG
using System;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.InteropServices;
class P {
    static int Main() {
        T.Init("WFPINV");
        Assembly a = Assembly.Load("System.Workflow.Runtime, Version=3.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35");
        T.Run("P/Invokes", delegate {
            SortedDictionary<string, int> seen = new SortedDictionary<string, int>();
            foreach (Type t in a.GetTypes())
                foreach (MethodInfo m in t.GetMethods(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly)) {
                    if ((m.Attributes & MethodAttributes.PinvokeImpl) == 0) continue;
                    object[] at = m.GetCustomAttributes(typeof(DllImportAttribute), false); if (at.Length == 0) continue;
                    DllImportAttribute d = (DllImportAttribute)at[0];
                    seen[d.Value.ToLower() + "!" + (d.EntryPoint ?? m.Name) + "  <- " + t.Name] = 1;
                }
            foreach (string k in seen.Keys) T.Log(k);
        });
        T.Run("DebugController members", delegate {
            Type t = a.GetType("System.Workflow.Runtime.DebugEngine.DebugController", true);
            foreach (MemberInfo m in t.GetMembers(BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly)) {
                string d = m.MemberType + " " + m.Name;
                if (m is FieldInfo) d += " : " + ((FieldInfo)m).FieldType.Name;
                if (m is MethodBase) { d += "("; foreach (ParameterInfo p in ((MethodBase)m).GetParameters()) d += p.ParameterType.Name + " "; d += ")"; }
                if (d.IndexOf("Security") >= 0 || m is FieldInfo || d.IndexOf("Initialize") >= 0) T.Log(d);
            }
        });
        return T.End();
    }
}
