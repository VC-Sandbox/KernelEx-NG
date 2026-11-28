// pinvokes.cs - probe: list the P/Invoke imports (DLL!entry point) of .NET assemblies that go to the Winsock DLLs,
// from reflection metadata (DllImportAttribute), to know which socket functions a socket layer must cover. C:\T\PINVOKES.LOG
using System;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.InteropServices;
class P {
    static int Main(string[] args) {
        T.Init("PINVOKES");
        foreach (string an in new string[] { "System, Version=2.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089",
                                             "System.ServiceModel, Version=3.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089" }) {
            string n = an;
            T.Run(n.Split(',')[0], delegate {
                SortedDictionary<string, int> seen = new SortedDictionary<string, int>();
                foreach (Type t in Assembly.Load(n).GetTypes())
                    foreach (MethodInfo m in t.GetMethods(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly)) {
                        if ((m.Attributes & MethodAttributes.PinvokeImpl) == 0) continue;
                        object[] a = m.GetCustomAttributes(typeof(DllImportAttribute), false);
                        if (a.Length == 0) continue;
                        DllImportAttribute d = (DllImportAttribute)a[0];
                        string dll = d.Value.ToLower();
                        if (dll.IndexOf("ws2_32") < 0 && dll.IndexOf("mswsock") < 0 && dll.IndexOf("wsock32") < 0) continue;
                        string ep = (d.EntryPoint ?? m.Name) + "  <- " + t.Name + "." + m.Name + "(" + m.GetParameters().Length + ")";
                        seen[dll + "!" + ep] = 1;
                    }
                foreach (string k in seen.Keys) T.Log(k);
            });
        }
        return T.End();
    }
}
