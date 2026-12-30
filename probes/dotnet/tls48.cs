// tls48.cs - .NET Framework 4.8 HTTPS on Windows 98 + KernelEx-NG (build 184): HttpWebRequest, WebClient and SslStream
// over SSPI (security.dll -> kexnt -> KEXSCHAN.DLL, TLS 1.2/1.3). Prints PASS/FAIL lines; log C:\TLS\TLS48.LOG.
// Build: C:\WINDOWS\Microsoft.NET\Framework\v4.0.30319\csc.exe /out:C:\TLS\TLS48.EXE C:\TLS\TLS48.CS
using System;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

class P {
    static StreamWriter log; static int pass, fail;
    static void Out(string s) { Console.WriteLine(s); log.WriteLine(s); log.Flush(); }
    static void Run(string name, Func<string> f) {
        DateTime t0 = DateTime.Now;
        try { string r = f(); pass++; Out("PASS " + name + ": " + r + " (" + (int)(DateTime.Now - t0).TotalMilliseconds + " ms)"); }
        catch (Exception e) {
            fail++; string m = e.GetType().Name + ": " + e.Message;
            for (Exception i = e.InnerException; i != null; i = i.InnerException) m += " <- " + i.GetType().Name + ": " + i.Message;
            Out("FAIL " + name + ": " + m);
        }
    }
    static void Expect(string name, Func<string> f, string want) {   // must fail with an exception whose text contains want
        try { string r = f(); fail++; Out("FAIL " + name + ": succeeded (" + r + ") but should have failed"); }
        catch (Exception e) {
            string m = e.GetType().Name + ": " + e.Message;
            for (Exception i = e.InnerException; i != null; i = i.InnerException) m += " <- " + i.GetType().Name + ": " + i.Message;
            if (m.IndexOf(want, StringComparison.OrdinalIgnoreCase) >= 0) { pass++; Out("PASS " + name + ": refused as expected (" + m + ")"); }
            else { fail++; Out("FAIL " + name + ": wrong error " + m); }
        }
    }
    static string Get(string url) {
        HttpWebRequest r = (HttpWebRequest)WebRequest.Create(url);
        r.UserAgent = "kexng-tls48/1"; r.Timeout = 60000;
        using (HttpWebResponse resp = (HttpWebResponse)r.GetResponse())
        using (Stream s = resp.GetResponseStream()) {
            MemoryStream ms = new MemoryStream(); s.CopyTo(ms);
            return (int)resp.StatusCode + " " + resp.ContentType + ", " + ms.Length + " bytes";
        }
    }
    static string Ssl(string host, SslProtocols prot, RemoteCertificateValidationCallback cb) {
        using (TcpClient tc = new TcpClient(host, 443))
        using (SslStream ss = cb == null ? new SslStream(tc.GetStream(), false) : new SslStream(tc.GetStream(), false, cb)) {
            ss.AuthenticateAsClient(host, null, prot, false);
            string info = ss.SslProtocol + " " + ss.CipherAlgorithm + "/" + ss.CipherStrength + " " + ss.HashAlgorithm + " " + ss.KeyExchangeAlgorithm +
                          ", server " + ss.RemoteCertificate.Subject;
            byte[] q = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n");
            ss.Write(q); ss.Flush();
            byte[] b = new byte[4096]; int n = ss.Read(b, 0, b.Length); int total = n;
            string first = Encoding.ASCII.GetString(b, 0, Math.Min(n, 40)).Split('\r')[0];
            while (n > 0) { n = ss.Read(b, 0, b.Length); total += n; }
            return info + "; " + first + ", " + total + " bytes";
        }
    }
    static int Main(string[] a) {
        Directory.CreateDirectory(@"C:\TLS");
        log = new StreamWriter(@"C:\TLS\TLS48.LOG", false);
        Out("runtime " + Environment.Version + ", OS " + Environment.OSVersion + ", default SecurityProtocol " + ServicePointManager.SecurityProtocol);
        Run("chain errors seen by .NET for www.google.com", () => Ssl("www.google.com", SslProtocols.Tls12, (s, c, ch, e) => {
            string m = "policy " + e + "; chain:";
            foreach (X509ChainElement el in ch.ChainElements) { m += " [" + el.Certificate.Subject.Split(',')[0]; foreach (X509ChainStatus st in el.ChainElementStatus) m += " " + st.Status; m += "]"; }
            Out("    " + m); return true; }));
        Run("HttpWebRequest https://www.google.com/", () => Get("https://www.google.com/"));
        Run("HttpWebRequest Mojang version manifest", () => Get("https://piston-meta.mojang.com/mc/game/version_manifest_v2.json"));
        Run("HttpWebRequest http->https redirect (github.com)", () => Get("http://github.com/"));
        Run("WebClient api.nuget.org", () => { using (WebClient w = new WebClient()) return w.DownloadString("https://api.nuget.org/v3/index.json").Length + " chars"; });
        Run("SslStream github.com (system default)", () => Ssl("github.com", SslProtocols.Tls12, null));
        Run("SslStream www.microsoft.com TLS 1.2 only", () => Ssl("www.microsoft.com", SslProtocols.Tls12, null));
        Run("SslStream cloudflare.com TLS 1.3 only", () => Ssl("cloudflare.com", (SslProtocols)12288, null));
        Expect("expired.badssl.com refused", () => Get("https://expired.badssl.com/"), "trust");
        Expect("wrong.host.badssl.com refused", () => Ssl("wrong.host.badssl.com", SslProtocols.Tls12, null), "remote certificate");
        Run("expired.badssl.com with a validation callback that accepts", () => Ssl("expired.badssl.com", SslProtocols.Tls12, (s, c, ch, e) => { Out("    callback sees: " + e); return true; }));
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        Run("HttpWebRequest with SecurityProtocol = Tls12", () => Get("https://httpbin.org/get"));
        Out("END " + pass + " pass, " + fail + " fail");
        log.Close();
        return fail;
    }
}
