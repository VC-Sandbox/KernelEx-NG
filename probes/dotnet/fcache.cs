// fcache.cs - probe: the types and methods of WPF 3.0's MS.Internal.FontCache namespace (reflection, names and
// signatures only), to call its start-up pieces one at a time. C:\T\FCACHE.LOG
using System;
using System.Reflection;
class P {
    static int Main() {
        T.Init("FCACHE");
        T.Run("list", delegate {
            Assembly a = typeof(System.Windows.Media.FontFamily).Assembly;
            foreach (Type t in a.GetTypes()) {
                if (t.Namespace != "MS.Internal.FontCache" || t.IsNested) continue;
                if (t.Name != "CacheManager" && t.Name != "ElementCacher" && t.Name != "FontCacheConfig" && t.Name != "FontCacheClient" && t.Name != "CacheManagerProxy" && !t.Name.StartsWith("ServerCache") && !t.Name.StartsWith("LocalCache")) { T.Log("type " + t.Name); continue; }
                T.Log("== " + t.FullName);
                foreach (MemberInfo m in t.GetMembers(BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly)) {
                    string d = "   " + m.MemberType + " " + m.Name;
                    if (m is FieldInfo) d += " : " + ((FieldInfo)m).FieldType.Name + (((FieldInfo)m).IsStatic ? " static" : "");
                    if (m is MethodBase) { d += "("; foreach (ParameterInfo p in ((MethodBase)m).GetParameters()) d += p.ParameterType.Name + " "; d += ")" + (((MethodBase)m).IsStatic ? " static" : ""); }
                    T.Log(d);
                }
            }
        });
        BindingFlags all = BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic;
        Assembly pc = typeof(System.Windows.Media.FontFamily).Assembly;
        Type cm = pc.GetType("MS.Internal.FontCache.CacheManager", true), ec = pc.GetType("MS.Internal.FontCache.ElementCacher", true);
        object cur = null;
        Type ft = pc.GetType("MS.Internal.FontCache.FileMapping", true); object fm = null;
        T.Run("FileMapping.Create(null, 16 MB)", delegate { fm = Activator.CreateInstance(ft, true);
            try { ft.GetMethod("Create", all).Invoke(fm, new object[] { null, (long)(16 << 20) }); } catch (TargetInvocationException e) { throw e.InnerException; } });
        T.Run("ElementCacher statics", delegate { foreach (string fn in new string[] { "numberOfBuckets", "offMarker", "offMaxSize", "offCurSize", "offVersion", "offHashTable", "MinCacheSize", "_cacheVersionString" }) T.Log(fn + " = " + ec.GetField(fn, all).GetValue(null)); });
        object raw = null;
        T.Run("uninitialized ElementCacher + fields", delegate {
            raw = System.Runtime.Serialization.FormatterServices.GetUninitializedObject(ec);
            ec.GetField("_mfile", all).SetValue(raw, fm); ec.GetField("_cacheLock", all).SetValue(raw, new object()); ec.GetField("_shared", all).SetValue(raw, false); });
        T.Run("InitCacheHeader(MinCacheSize, 16 MB)", delegate { int mn = (int)ec.GetField("MinCacheSize", all).GetValue(null);
            try { ec.GetMethod("InitCacheHeader", all).Invoke(raw, new object[] { mn, 16 << 20 }); } catch (TargetInvocationException e) { throw e.InnerException; } });
        foreach (string mname in new string[] { "get_MaxCacheSize", "get_CurrentSize", "VersionUpToDate", "IsObsolete", "SetVersion", "VersionUpToDate", "SetNew", "GetVersionPointer" }) { string mn2 = mname;
            T.Run(mn2, delegate { try { T.Log(mn2 + " = " + ec.GetMethod(mn2, all).Invoke(raw, null)); } catch (TargetInvocationException e) { throw e.InnerException; } }); }
        T.Run("_cacheAllocSize = 16 MB", delegate { T.Log("was " + ec.GetField("_cacheAllocSize", all).GetValue(raw)); ec.GetField("_cacheAllocSize", all).SetValue(raw, 16 << 20); });
        T.Run("GetCheckedPointer(64)", delegate { try { object cp = ec.GetMethod("GetCheckedPointer", all).Invoke(raw, new object[] { 64 }); T.Log("cp " + cp); } catch (TargetInvocationException e) { throw e.InnerException; } });
        T.Run("HashTable ctors", delegate { Type ht = pc.GetType("MS.Internal.FontCache.HashTable", true);
            foreach (ConstructorInfo c in ht.GetConstructors(all)) { string sg = ""; foreach (ParameterInfo pi in c.GetParameters()) sg += pi.ParameterType.Name + " "; T.Log("HashTable(" + sg + ")"); }
            foreach (MethodInfo m in ht.GetMethods(all | BindingFlags.DeclaredOnly)) T.Log("  " + m.Name); });
        T.Run("new ElementCacher(fm, create, not shared)", delegate {
            ConstructorInfo ci = ec.GetConstructor(all, null, new Type[] { ft, typeof(bool), typeof(bool) }, null);
            try { cur = ci.Invoke(new object[] { fm, true, false }); } catch (TargetInvocationException e) { throw e.InnerException; } });
        T.Run("CacheManager.GetCurrentCache", delegate { cur = cm.GetMethod("GetCurrentCache", all).Invoke(null, null); T.Log("cache " + (cur != null)); });
        T.Run("ElementCacher state", delegate {
            if (cur == null) return;
            foreach (string pn in new string[] { "IsShared", "MaxCacheSize", "CurrentSize" }) T.Log(pn + " " + ec.GetProperty(pn, all).GetValue(cur, null));
            T.Log("VersionUpToDate " + ec.GetMethod("VersionUpToDate", all).Invoke(cur, null) + " IsObsolete " + ec.GetMethod("IsObsolete", all).Invoke(cur, null));
        });
        T.Run("CacheManager.GetServerCache", delegate { object sc = cm.GetMethod("GetServerCache", all).Invoke(null, null); T.Log("server cache " + (sc != null)); });
        T.Run("FontCacheConfig.Current", delegate { object c = pc.GetType("MS.Internal.FontCache.FontCacheConfig", true).GetProperty("Current", all).GetValue(null, null);
            foreach (string pn in new string[] { "ClientProtocol", "ClientPortBaseName", "FirstConnectTimeout" }) T.Log(pn + " " + c.GetType().GetProperty(pn, all).GetValue(c, null)); });
        T.Run("new FontFamily(Arial)", delegate { T.Log(new System.Windows.Media.FontFamily("Arial").Source); });
        return T.End();
    }
}
