// perfctr.cs - probe: why .NET calls WF's registered counter category "not custom" (PerformanceCounter with
// readOnly=false -> InvalidOperationException ReadOnlyCounter in WorkflowRuntime.StartRuntime). C:\T\PERFCTR.LOG
using System;
using System.Diagnostics;
using System.Reflection;
using Microsoft.Win32;
class P {
    const string Cat = "Windows Workflow Foundation 3.0.0.0";
    static int Main() {
        T.Init("PERFCTR");
        T.Run("registry Performance key", delegate {
            RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + Cat + @"\Performance");
            T.Log("key " + (k != null));
            if (k != null) foreach (string n in new string[] { "Library", "IsMultiInstance", "CategoryOptions", "First Counter" }) {
                object v = k.GetValue(n, null, RegistryValueOptions.DoNotExpandEnvironmentNames); T.Log(n + " = " + (v == null ? "NULL" : v.GetType().Name + " " + v));
            }
            string[] names = (string[])k.GetValue("Counter Names"); T.Log("Counter Names " + (names == null ? "NULL" : names.Length + " first " + names[0]));
        });
        T.Run("PerformanceData Counter 009 / Perflib key", delegate {
            object v = Registry.PerformanceData.GetValue("Counter 009"); T.Log("PerformanceData 'Counter 009' -> " + (v == null ? "NULL" : v.GetType().Name + (v is byte[] ? " " + ((byte[])v).Length + " bytes" : "")));
            RegistryKey pl = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Perflib\009"); T.Log("Perflib\\009 key " + (pl != null));
            RegistryKey pr = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Perflib"); T.Log("Perflib key " + (pr != null) + (pr != null ? " Last Counter " + pr.GetValue("Last Counter") : ""));
        });
        T.Run("PerformanceCounterCategory.Exists", delegate { T.Log("exists " + PerformanceCounterCategory.Exists(Cat)); });
        T.Run("PerformanceCounterLib.IsCustomCategory", delegate {
            Type lib = typeof(PerformanceCounter).Assembly.GetType("System.Diagnostics.PerformanceCounterLib", true);
            foreach (MethodInfo m in lib.GetMethods(BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public))
                if (m.Name == "IsCustomCategory") { string sg = ""; foreach (ParameterInfo p in m.GetParameters()) sg += p.ParameterType.Name + " "; T.Log("IsCustomCategory(" + sg + ") = " + m.Invoke(null, m.GetParameters().Length == 2 ? new object[] { ".", Cat } : new object[] { Cat })); }
        });
        T.Run("CounterExists(first counter)", delegate {
            RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + Cat + @"\Performance");
            string[] names = (string[])k.GetValue("Counter Names"); T.Log("counter '" + names[0] + "' exists " + PerformanceCounterCategory.CounterExists(names[0], Cat));
        });
        T.Run("new PerformanceCounter(writable)", delegate {
            RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + Cat + @"\Performance");
            string[] names = (string[])k.GetValue("Counter Names");
            using (PerformanceCounter c = new PerformanceCounter(Cat, names[0], "test", false)) { c.Increment(); T.Log("raw " + c.RawValue); }
        });
        return T.End();
    }
}
