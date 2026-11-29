// net40.cs - .NET Framework 4 features (needs the v4 runtime): Task Parallel Library, PLINQ, concurrent collections,
// Lazy, Barrier/CountdownEvent, dynamic, BigInteger/Complex, memory-mapped files, Tuple, string/IO additions,
// Workflow Foundation 4 (System.Activities). Built from C:\T4\NET40.RSP. Log: C:\T4\NET40.LOG
using System;
using System.Activities;
using System.Activities.Statements;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Linq;
using System.Numerics;
using System.Threading;
using System.Threading.Tasks;

class P {
    static int Main() {
        T.Init("NET40");
        T.Run("Task.Factory.StartNew + ContinueWith + WaitAll", delegate {
            Task<int>[] ts = new Task<int>[20];
            for (int i = 0; i < ts.Length; i++) { int k = i; ts[i] = Task.Factory.StartNew(() => k * k); }
            Task.WaitAll(ts);
            int sum = ts.Sum(t => t.Result);
            Task<string> c = ts[3].ContinueWith(t => "r" + t.Result);
            T.Check(sum == 2470 && c.Result == "r9", "sum " + sum + " cont " + c.Result);
        });
        T.Run("Task exception -> AggregateException", delegate {
            Task t = Task.Factory.StartNew(() => { throw new InvalidOperationException("boom"); });
            try { t.Wait(); T.Check(false, "no exception"); }
            catch (AggregateException e) { T.Check(e.InnerException is InvalidOperationException, "inner " + e.InnerException); }
        });
        T.Run("Task cancellation", delegate {
            CancellationTokenSource cts = new CancellationTokenSource();
            Task t = Task.Factory.StartNew(() => { while (true) { cts.Token.ThrowIfCancellationRequested(); Thread.Sleep(5); } }, cts.Token);
            Thread.Sleep(50); cts.Cancel();
            try { t.Wait(); } catch (AggregateException) { }
            T.Check(t.IsCanceled, "status " + t.Status);
        });
        T.Run("Parallel.For / ForEach 100000", delegate {
            long total = 0;
            System.Threading.Tasks.Parallel.For(0, 100000, () => 0L, (i, s, local) => local + i, local => Interlocked.Add(ref total, local));
            int cnt = 0; System.Threading.Tasks.Parallel.ForEach(Enumerable.Range(0, 5000), i => Interlocked.Increment(ref cnt));
            T.Check(total == 4999950000L && cnt == 5000, "total " + total + " cnt " + cnt);
        });
        T.Run("PLINQ", delegate {
            int[] r = Enumerable.Range(1, 200000).AsParallel().Where(x => x % 7 == 0).Select(x => x / 7).OrderBy(x => x).ToArray();
            T.Check(r.Length == 28571 && r[0] == 1 && r[r.Length - 1] == 28571, "len " + r.Length);
        });
        T.Run("ConcurrentDictionary / Queue / BlockingCollection", delegate {
            ConcurrentDictionary<int, int> d = new ConcurrentDictionary<int, int>();
            System.Threading.Tasks.Parallel.For(0, 10000, i => d.AddOrUpdate(i % 100, 1, (k, v) => v + 1));
            BlockingCollection<int> bc = new BlockingCollection<int>(10);
            Task prod = Task.Factory.StartNew(() => { for (int i = 0; i < 1000; i++) bc.Add(i); bc.CompleteAdding(); });
            long s = 0; foreach (int v in bc.GetConsumingEnumerable()) s += v; prod.Wait();
            ConcurrentQueue<int> q = new ConcurrentQueue<int>(); System.Threading.Tasks.Parallel.For(0, 1000, i => q.Enqueue(i));
            T.Check(d.Count == 100 && d.Values.All(v => v == 100) && s == 499500 && q.Count == 1000, "dict/bc/queue");
        });
        T.Run("Lazy, Barrier, CountdownEvent, SemaphoreSlim", delegate {
            int made = 0; Lazy<string> lz = new Lazy<string>(() => { Interlocked.Increment(ref made); return "x"; }, true);
            System.Threading.Tasks.Parallel.For(0, 50, i => { string v = lz.Value; });
            int phases = 0; Barrier b = new Barrier(4, x => Interlocked.Increment(ref phases));
            CountdownEvent ce = new CountdownEvent(4); SemaphoreSlim ss = new SemaphoreSlim(2);
            for (int i = 0; i < 4; i++) new Thread(() => { for (int p = 0; p < 3; p++) b.SignalAndWait(); ss.Wait(); ss.Release(); ce.Signal(); }).Start();
            T.Check(ce.Wait(10000) && made == 1 && phases == 3, "made " + made + " phases " + phases);
        });
        T.Run("dynamic", delegate {
            dynamic x = 40; dynamic s = "a"; x = x + 2; s = s + x;
            dynamic list = new List<int>(); list.Add(5);
            T.Check(x == 42 && s == "a42" && list.Count == 1, "dynamic " + x + " " + s);
        });
        T.Run("BigInteger, Complex, Tuple", delegate {
            BigInteger f = 1; for (int i = 2; i <= 50; i++) f *= i;
            Complex c = Complex.Sqrt(-4);
            Tuple<int, string> t = Tuple.Create(1, "a");
            T.Check(f.ToString() == "30414093201713378043612608166064768844377641568960512000000000000" && Math.Abs(c.Imaginary - 2) < 1e-9 && t.Item2 == "a", "50! " + f);
        });
        T.Run("MemoryMappedFile (file + named, two views)", delegate {
            string p = Path.Combine(Path.GetTempPath(), "net40mmf.bin");
            using (MemoryMappedFile m = MemoryMappedFile.CreateFromFile(p, FileMode.Create, null, 65536)) {
                using (MemoryMappedViewAccessor a = m.CreateViewAccessor()) a.Write(1000, 0x12345678);
                using (MemoryMappedViewAccessor a = m.CreateViewAccessor(0, 4096)) T.Check(a.ReadInt32(1000) == 0x12345678, "file view");
            }
            File.Delete(p);
            using (MemoryMappedFile m = MemoryMappedFile.CreateNew("net40map", 4096))
            using (MemoryMappedViewStream s = m.CreateViewStream()) { s.WriteByte(7); s.Position = 0; T.Check(s.ReadByte() == 7, "named"); }
        });
        T.Run("string/IO/Enum additions", delegate {
            string d = Path.Combine(Path.GetTempPath(), "net40dir"); Directory.CreateDirectory(d);
            File.WriteAllLines(Path.Combine(d, "a.txt"), new[] { "1", "2" });
            int lines = File.ReadLines(Path.Combine(d, "a.txt")).Count();
            int files = Directory.EnumerateFiles(d).Count(); Directory.Delete(d, true);
            T.Check(lines == 2 && files == 1 && string.IsNullOrWhiteSpace(" ") && string.Join(",", new List<int> { 1, 2 }) == "1,2"
                    && Enum.TryParse("Friday", out DayOfWeekHolder.Day) && Guid.TryParse(Guid.Empty.ToString(), out DayOfWeekHolder.G), "misc");
        });
        T.Run("WF4 WorkflowInvoker (Sequence, While, Assign)", delegate {
            Variable<int> n = new Variable<int>("n", 0);
            Activity wf = new Sequence {
                Variables = { n },
                Activities = { new While(env => n.Get(env) < 10) { Body = new Assign<int> { To = n, Value = new InArgument<int>(env => n.Get(env) + 1) } },
                               new WriteLine { Text = new InArgument<string>(env => "n=" + n.Get(env)) } }
            };
            StringWriter sw = new StringWriter();
            WorkflowInvoker inv = new WorkflowInvoker(wf); inv.Extensions.Add(sw);
            inv.Invoke(TimeSpan.FromSeconds(30));
            T.Check(sw.ToString().Trim() == "n=10", "output '" + sw.ToString().Trim() + "'");
        });
        T.Run("WF4 WorkflowApplication + Delay", delegate {
            ManualResetEvent done = new ManualResetEvent(false); string how = "none";
            WorkflowApplication app = new WorkflowApplication(new Sequence { Activities = { new Delay { Duration = TimeSpan.FromMilliseconds(100) } } });
            app.Completed = e => { how = e.CompletionState.ToString(); done.Set(); };
            app.Run();
            T.Check(done.WaitOne(20000) && how == "Closed", "state " + how);
        });
        return T.End();
    }
}
static class DayOfWeekHolder { public static DayOfWeek Day; public static Guid G; }
