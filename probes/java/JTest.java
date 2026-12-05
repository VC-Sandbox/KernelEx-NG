// JTest.java - Java runtime checks for KernelEx-NG on Windows 98 (Java 7 language level: compiles with javac 7+).
// java JTest <logfile> [gui] [url]  ->  "PASS name" / "FAIL name: reason" lines, then "END pass N fail M".
import java.io.*;
import java.net.*;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.Charset;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.*;

public class JTest {
    static PrintWriter log; static int pass, fail;
    interface T { void run() throws Exception; }
    static void check(boolean ok, String what) throws Exception { if (!ok) throw new Exception("check failed: " + what); }
    static void t(String name, T body) {
        try { body.run(); pass++; log.println("PASS " + name); }
        catch (Throwable e) { fail++; StringWriter sw = new StringWriter(); e.printStackTrace(new PrintWriter(sw));
            log.println("FAIL " + name + ": " + e); log.println(sw.toString().trim()); }
        log.flush();
    }
    public static void main(String[] a) throws Exception {
        log = new PrintWriter(new FileWriter(a.length > 0 ? a[0] : "JTEST.LOG"));
        final boolean gui = a.length > 1 && a[1].equals("gui");
        final String url = a.length > 2 ? a[2] : null;
        log.println("java " + System.getProperty("java.version") + " " + System.getProperty("java.vm.name") + " on "
                + System.getProperty("os.name") + " " + System.getProperty("os.version") + " " + System.getProperty("os.arch"));
        log.flush();
        t("basics: strings, collections, math", new T() { public void run() throws Exception {
            Map<String, Integer> m = new TreeMap<String, Integer>();
            for (String w : "the quick brown fox jumps over the lazy dog the end".split(" "))
                m.put(w, m.containsKey(w) ? m.get(w) + 1 : 1);
            check(m.get("the") == 3 && m.size() == 9, "word count");
            check(String.format("%.3f", Math.sqrt(2)).equals("1.414"), "format");
            check(new java.math.BigInteger("2").pow(100).toString().endsWith("205376"), "BigInteger");
        }});
        t("files: write, read, rename, delete, list", new T() { public void run() throws Exception {
            File d = new File(System.getProperty("java.io.tmpdir"), "jtest" + System.nanoTime()); check(d.mkdirs(), "mkdirs");
            File f = new File(d, "a.txt"); Writer w = new OutputStreamWriter(new FileOutputStream(f), "UTF-8");
            w.write("hello\u00e9\n"); w.close();
            BufferedReader r = new BufferedReader(new InputStreamReader(new FileInputStream(f), "UTF-8"));
            check("hello\u00e9".equals(r.readLine()), "read back"); r.close();
            File g = new File(d, "b.txt"); check(f.renameTo(g), "rename");
            check(d.list().length == 1, "list"); check(g.length() == 8, "length " + g.length());
            RandomAccessFile raf = new RandomAccessFile(g, "rw"); raf.seek(100); raf.write(1); raf.close();
            check(g.length() == 101, "grow"); check(g.delete() && d.delete(), "delete");
        }});
        t("nio: FileChannel, mapped buffer", new T() { public void run() throws Exception {
            File f = File.createTempFile("jtest", ".bin"); RandomAccessFile raf = new RandomAccessFile(f, "rw");
            FileChannel ch = raf.getChannel(); ByteBuffer b = ByteBuffer.allocate(65536);
            for (int i = 0; i < 65536; i++) b.put((byte) i); b.flip(); ch.write(b);
            java.nio.MappedByteBuffer mb = ch.map(FileChannel.MapMode.READ_WRITE, 0, 65536);
            check(mb.get(1000) == (byte) 1000, "mapped read"); mb.put(5, (byte) 77); mb.force();
            ch.close(); raf.close();
            FileInputStream in = new FileInputStream(f); in.skip(5); check(in.read() == 77, "mapped write"); in.close();
            f.delete();
        }});
        t("threads: pool, latch, atomic, wait/notify", new T() { public void run() throws Exception {
            ExecutorService ex = Executors.newFixedThreadPool(4); final AtomicInteger n = new AtomicInteger();
            List<Future<Integer>> fs = new ArrayList<Future<Integer>>();
            for (int i = 0; i < 40; i++) { final int k = i; fs.add(ex.submit(new Callable<Integer>() {
                public Integer call() { n.incrementAndGet(); return k * k; } })); }
            int s = 0; for (Future<Integer> f : fs) s += f.get(10, TimeUnit.SECONDS);
            ex.shutdown(); check(ex.awaitTermination(10, TimeUnit.SECONDS), "pool ends");
            check(s == 20540 && n.get() == 40, "sum " + s);
            final Object lk = new Object(); final boolean[] flag = new boolean[1];
            Thread th = new Thread() { public void run() { synchronized (lk) { flag[0] = true; lk.notifyAll(); } } };
            synchronized (lk) { th.start(); long t0 = System.currentTimeMillis();
                while (!flag[0] && System.currentTimeMillis() - t0 < 5000) lk.wait(1000); }
            th.join(5000); check(flag[0] && !th.isAlive(), "wait/notify");
        }});
        t("zip: deflate round trip, CRC32", new T() { public void run() throws Exception {
            ByteArrayOutputStream bo = new ByteArrayOutputStream(); ZipOutputStream z = new ZipOutputStream(bo);
            z.putNextEntry(new ZipEntry("x/y.txt")); byte[] data = new byte[100000];
            for (int i = 0; i < data.length; i++) data[i] = (byte) (i % 7); z.write(data); z.close();
            ZipInputStream zi = new ZipInputStream(new ByteArrayInputStream(bo.toByteArray()));
            check("x/y.txt".equals(zi.getNextEntry().getName()), "entry");
            ByteArrayOutputStream back = new ByteArrayOutputStream(); byte[] b = new byte[4096]; int k;
            while ((k = zi.read(b)) > 0) back.write(b, 0, k);
            check(Arrays.equals(data, back.toByteArray()), "data"); CRC32 c = new CRC32(); c.update(data);
            check(c.getValue() != 0, "crc");
        }});
        t("time: TimeZone, Calendar, Date format", new T() { public void run() throws Exception {
            TimeZone tz = TimeZone.getDefault(); log.println("    default time zone " + tz.getID());
            Calendar c = Calendar.getInstance(TimeZone.getTimeZone("UTC")); c.setTimeInMillis(0);
            check(c.get(Calendar.YEAR) == 1970, "epoch");
            java.text.SimpleDateFormat f = new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US);
            f.setTimeZone(TimeZone.getTimeZone("UTC")); check(f.format(new Date(86400000L)).equals("1970-01-02 00:00"), "format");
            check(Math.abs(System.currentTimeMillis() - new Date().getTime()) < 1000, "clock");
        }});
        t("charsets and locale", new T() { public void run() throws Exception {
            log.println("    default charset " + Charset.defaultCharset() + ", locale " + Locale.getDefault());
            check(new String("\u20ac".getBytes("UTF-8"), "UTF-8").equals("\u20ac"), "utf-8");
            check(Charset.isSupported("windows-1252"), "cp1252");
        }});
        t("sockets: loopback server/client", new T() { public void run() throws Exception {
            final ServerSocket ss = new ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"));
            Thread th = new Thread() { public void run() { try { Socket c = ss.accept();
                BufferedReader r = new BufferedReader(new InputStreamReader(c.getInputStream()));
                PrintWriter w = new PrintWriter(c.getOutputStream(), true); w.println("echo " + r.readLine()); c.close();
            } catch (IOException e) { } } };
            th.start(); Socket s = new Socket("127.0.0.1", ss.getLocalPort()); s.setSoTimeout(10000);
            new PrintWriter(s.getOutputStream(), true).println("ping");
            String line = new BufferedReader(new InputStreamReader(s.getInputStream())).readLine();
            s.close(); ss.close(); th.join(5000); check("echo ping".equals(line), "got " + line);
        }});
        if (url != null) t("http: GET " + url, new T() { public void run() throws Exception {
            HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection(); c.setConnectTimeout(10000);
            c.setReadTimeout(10000); check(c.getResponseCode() == 200, "status " + c.getResponseCode());
            InputStream in = c.getInputStream(); int n = 0; while (in.read() >= 0) n++; in.close(); check(n > 0, "body");
            log.println("    " + n + " bytes");
        }});
        t("process: run a child and read its output", new T() { public void run() throws Exception {
            String jh = System.getProperty("java.home");
            Process p = new ProcessBuilder(jh + File.separator + "bin" + File.separator + "java.exe", "-version")
                .redirectErrorStream(true).start();
            BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream())); String l, all = "";
            while ((l = r.readLine()) != null) all += l + "\n";
            check(p.waitFor() == 0, "exit"); check(all.contains("version"), "output: " + all.trim());
        }});
        t("memory: 64 MB of objects, GC", new T() { public void run() throws Exception {
            List<byte[]> l = new ArrayList<byte[]>(); for (int i = 0; i < 64; i++) l.add(new byte[1 << 20]);
            check(l.size() == 64, "alloc"); l.clear(); System.gc();
            log.println("    max heap " + (Runtime.getRuntime().maxMemory() >> 20) + " MB");
        }});
        if (gui) t("awt/swing: window, paint, close", new T() { public void run() throws Exception {
            final CountDownLatch painted = new CountDownLatch(1); final javax.swing.JFrame[] fr = new javax.swing.JFrame[1];
            javax.swing.SwingUtilities.invokeAndWait(new Runnable() { public void run() {
                fr[0] = new javax.swing.JFrame("JTest");
                fr[0].add(new javax.swing.JPanel() { protected void paintComponent(java.awt.Graphics g) {
                    super.paintComponent(g); g.drawString("KernelEx-NG Java test", 20, 40); painted.countDown(); } });
                fr[0].add(new javax.swing.JButton("OK"), java.awt.BorderLayout.SOUTH);
                fr[0].setSize(300, 200); fr[0].setVisible(true); } });
            check(painted.await(30, TimeUnit.SECONDS), "painted");
            java.awt.image.BufferedImage img = new java.awt.image.BufferedImage(64, 64, java.awt.image.BufferedImage.TYPE_INT_RGB);
            java.awt.Graphics2D g = img.createGraphics(); g.setColor(java.awt.Color.RED); g.fillRect(0, 0, 64, 64); g.dispose();
            check(img.getRGB(10, 10) == 0xFFFF0000, "BufferedImage");
            javax.swing.SwingUtilities.invokeAndWait(new Runnable() { public void run() { fr[0].dispose(); } });
        }});
        log.println("END pass " + pass + " fail " + fail); log.close();
        System.exit(fail == 0 ? 0 : 1);
    }
}
