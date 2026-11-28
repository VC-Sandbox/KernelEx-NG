// sockiocp.cs - probe: when does .NET's Socket bind to the I/O completion port (WCF: BeginAccept -> BindHandle ->
// PlatformNotSupportedException on 98) and when does it not (core20's BeginAccept works)? Logs Socket's static
// settings and UseOnlyOverlappedIO, and runs BeginAccept/BeginReceive before and after a WCF host. C:\T\SOCKIOCP.LOG
using System;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.ServiceModel;
using System.Threading;
[ServiceContract] public interface IP2 { [OperationContract] int P(int x); }
public class P2 : IP2 { public int P(int x) { return x; } }
class P {
    static void Statics() {
        foreach (FieldInfo f in typeof(Socket).GetFields(BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public))
            if (f.FieldType == typeof(bool) || f.FieldType == typeof(int)) T.Log("Socket." + f.Name + " = " + f.GetValue(null));
    }
    static void Accept(int port, string what) {
        T.Run(what, delegate {
            Socket l = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            T.Log("UseOnlyOverlappedIO " + l.UseOnlyOverlappedIO);
            l.Bind(new IPEndPoint(IPAddress.Any, port)); l.Listen(10);
            IAsyncResult ar = l.BeginAccept(null, null);
            using (TcpClient c = new TcpClient()) {
                c.Connect("127.0.0.1", port); T.Check(ar.AsyncWaitHandle.WaitOne(5000, false), "accepted");
                Socket s = l.EndAccept(ar); byte[] b = new byte[4];
                IAsyncResult rr = s.BeginReceive(b, 0, 4, SocketFlags.None, null, null);
                c.GetStream().Write(new byte[] { 1, 2, 3, 4 }, 0, 4);
                T.Check(rr.AsyncWaitHandle.WaitOne(5000, false) && s.EndReceive(rr) == 4, "received");
                s.Close();
            }
            l.Close();
        });
    }
    static int Main() {
        T.Init("SOCKIOCP");
        T.Run("statics before", Statics);
        Accept(8741, "BeginAccept + BeginReceive, before WCF");
        ServiceHost h = null;
        T.Run("WCF host open", delegate { h = new ServiceHost(typeof(P2)); h.AddServiceEndpoint(typeof(IP2), new NetTcpBinding(SecurityMode.None), "net.tcp://localhost:8742/p"); h.Open(); });
        T.Run("statics after", Statics);
        Accept(8743, "BeginAccept + BeginReceive, after WCF");
        return T.End();
    }
}
