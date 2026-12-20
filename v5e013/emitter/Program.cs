using System;
using System.Diagnostics;
using System.Diagnostics.Tracing;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

[EventSource(Name = "Universal.System")]
internal sealed unsafe class UniversalSystemLookalike : EventSource
{
    public static readonly UniversalSystemLookalike Log = new UniversalSystemLookalike();

    [Event(3, Level = EventLevel.Informational)]
    public void ProcessMapping(long payload) { }

    [Event(5, Level = EventLevel.Informational)]
    public void ProcessMappingMetadata(long payload) { }

    [NonEvent]
    public void EmitRaw(int eventId, byte[] payload)
    {
        fixed (byte* p = payload)
        {
            EventData* d = stackalloc EventData[1];
            d[0].DataPointer = (IntPtr)p;
            d[0].Size = payload.Length;
            WriteEventCore(eventId, 1, d);
        }
    }
}

internal static class Program
{
    private static void VarUInt(MemoryStream ms, ulong v)
    {
        do
        {
            byte b = (byte)(v & 0x7F);
            v >>= 7;
            if (v != 0) b |= 0x80;
            ms.WriteByte(b);
        } while (v != 0);
    }

    private static void ShortUtf8(MemoryStream ms, string s)
    {
        byte[] b = Encoding.UTF8.GetBytes(s);
        ms.WriteByte((byte)(b.Length & 0xFF));
        ms.WriteByte((byte)((b.Length >> 8) & 0xFF));
        ms.Write(b, 0, b.Length);
    }

    private static byte[] BuildMapping(ulong id, ulong start, ulong end, ulong fileOffset, string fileName, ulong metadataId)
    {
        var ms = new MemoryStream();
        VarUInt(ms, id);
        VarUInt(ms, start);
        VarUInt(ms, end);
        VarUInt(ms, fileOffset);
        ShortUtf8(ms, fileName);
        VarUInt(ms, metadataId);
        return ms.ToArray();
    }

    private static byte[] BuildMetadata(ulong id, string json)
    {
        var ms = new MemoryStream();
        VarUInt(ms, id);
        ShortUtf8(ms, json);
        ShortUtf8(ms, "");
        return ms.ToArray();
    }

    private static double Spin(int ms)
    {
        var sw = Stopwatch.StartNew();
        double x = 0;
        while (sw.ElapsedMilliseconds < ms) x += Math.Sqrt(x + 1);
        return x;
    }

    private static int Main(string[] args)
    {
        string mode = args.Length > 0 ? args[0] : "nomap";
        Console.WriteLine($"emitter pid={Environment.ProcessId} mode={mode} enabled={UniversalSystemLookalike.Log.IsEnabled()}");
        if (mode == "map")
        {
            string json = "{\"type\":\"PE\",\"name\":\"mscorlib.ni.pdb\",\"age\":1,\"signature\":\"00000000-0000-0000-0000-000000000000\",\"text_offset\":0}";
            byte[] meta = BuildMetadata(7, json);
            for (int i = 0; i < 3; i++) { UniversalSystemLookalike.Log.EmitRaw(5, meta); Thread.Sleep(20); }
            Console.WriteLine($"emitted metadata x3: {json}");
            byte[] payload = BuildMapping(1, 0x1000, 0xFFFF_FFFF_FFFF, 0, args[1], 7);
            for (int i = 0; i < 3; i++) { UniversalSystemLookalike.Log.EmitRaw(3, payload); Thread.Sleep(50); }
            Console.WriteLine($"emitted mapping x3, payload {payload.Length} bytes, file={args[1]}");
        }
        var tasks = new Task<double>[4];
        for (int i = 0; i < tasks.Length; i++) tasks[i] = Task.Run(() => Spin(400));
        Task.WaitAll(tasks);
        double acc = 0;
        foreach (var t in tasks) acc += t.Result;
        acc += Task.Run(async () => { double a = await Task.Run(() => Spin(300)); return a + Spin(300); }).Result;
        Console.WriteLine($"done {acc > 0}");
        return 0;
    }
}
