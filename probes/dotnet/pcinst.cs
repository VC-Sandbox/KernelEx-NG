// pcinst.cs - probe: run WF's PerformanceCounterInstaller (System.Workflow.PerformanceCounterInstaller.Install) through
// reflection and log its full exception; the .NET 3.0 setup only logged "returned non-zero value: -1". C:\T\PCINST.LOG
using System;
using System.Reflection;
class P {
    static int Main() {
        T.Init("PCINST");
        T.Run("PerformanceCounterInstaller.Install", delegate {
            Assembly a = Assembly.LoadFrom(@"C:\WINDOWS\Microsoft.NET\Framework\v3.0\Windows Workflow Foundation\PerformanceCounterInstaller.exe");
            foreach (Type t in a.GetTypes()) {
                MethodInfo m = t.GetMethod("Install", BindingFlags.Static | BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
                if (m == null) continue;
                T.Log("type " + t.FullName + " Install(" + m.GetParameters().Length + ") static " + m.IsStatic);
                object o = m.IsStatic ? null : Activator.CreateInstance(t, true);
                try { m.Invoke(o, new object[m.GetParameters().Length]); } catch (TargetInvocationException e) { throw new Exception("Install threw", e.InnerException); }
            }
        });
        return T.End();
    }
}
