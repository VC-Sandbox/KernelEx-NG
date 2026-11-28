// d3dnet.cs - probe: Direct3D 9 start-up from a .NET process (P/Invoke + COM vtable calls), the same steps as
// probes/d3dp.c, which works in a Windows 98 mode program. WPF crashed in SoftGPU's MESA3D.DLL. C:\T\D3DNET.LOG
using System;
using System.Runtime.InteropServices;
class P {
    [DllImport("d3d9.dll")] static extern IntPtr Direct3DCreate9(uint v);
    [DllImport("user32.dll")] static extern IntPtr CreateWindowExA(int ex, string cls, string t, int st, int x, int y, int w, int h, IntPtr p, IntPtr m, IntPtr i, IntPtr a);
    delegate uint GetCount(IntPtr self);
    delegate int CreateDevice(IntPtr self, uint adapter, int type, IntPtr wnd, uint flags, int[] pp, out IntPtr dev);
    delegate int Release(IntPtr self);
    static T Fn<T>(IntPtr obj, int slot) where T : class { IntPtr vt = Marshal.ReadIntPtr(obj); return (T)(object)Marshal.GetDelegateForFunctionPointer(Marshal.ReadIntPtr(vt, slot * 4), typeof(T)); }
    static int Main() {
        T.Init("D3DNET");
        IntPtr d = IntPtr.Zero, dev = IntPtr.Zero;
        T.Run("Direct3DCreate9", delegate { d = Direct3DCreate9(32); T.Log("d3d " + d); T.Check(d != IntPtr.Zero, "created"); });
        T.Run("GetAdapterCount", delegate { T.Log("adapters " + Fn<GetCount>(d, 4)(d)); });
        T.Run("CreateDevice (HAL, software VP)", delegate {
            IntPtr w = CreateWindowExA(0, "STATIC", "d3dnet", 0xCF0000, 0, 0, 64, 64, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
            int[] pp = new int[14]; pp[7] = 1; /* SwapEffect DISCARD */ pp[8] = w.ToInt32(); /* hDeviceWindow */ pp[9] = 1; /* Windowed */
            int hr = Fn<CreateDevice>(d, 16)(d, 0, 1, w, 0x20 | 0x4, pp, out dev);
            T.Log("hr " + hr.ToString("X8") + " dev " + dev);
        });
        T.Run("Release", delegate { if (dev != IntPtr.Zero) Fn<Release>(dev, 2)(dev); Fn<Release>(d, 2)(d); });
        return T.End();
    }
}
