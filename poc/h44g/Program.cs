// H44-G inert probe: parser-bound arms for the CBOR reader that ASP.NET Core Identity's
// passkey handler hands attacker-supplied bytes to (AuthenticatorData.ParseCore uses
// `new CborReader(rest)` + `ReadEncodedValue()`; the COSE-key path uses Ctap2CborReader,
// a CborReader in CborConformanceMode.Ctap2Canonical).
//
// What this measures: whether a single attacker-controlled CBOR item (the shape the
// passkey assertion parser accepts) can drive unbounded recursion, allocation by a
// declared count, or superlinear validation work on a shipped train.
//
// Inert: fixed bytes built in memory. No files, no network, no processes, no secrets.
// Each arm is one process invocation so an unexpected crash is attributed to one arm.

using System.Diagnostics;
using System.Formats.Cbor;

internal static class Program
{
    private static int Main(string[] args)
    {
        string arm = args.Length > 0 ? args[0] : "none";
        long allocBefore = GC.GetTotalAllocatedBytes(precise: true);
        var sw = Stopwatch.StartNew();
        string result;
        string detail;
        try
        {
            detail = arm switch
            {
                "depth" => Depth(int.Parse(args[1])),
                "array-huge" => HugeHeader(0x9A),
                "map-huge" => HugeHeader(0xBA),
                "dup" => DuplicateKeys(int.Parse(args[1])),
                "keys" => DistinctKeys(int.Parse(args[1]), args.Length > 2 ? args[2] : "strict"),
                "passkey-ext" => PasskeyExtensions(int.Parse(args[1])),
                _ => "unknown-arm",
            };
            result = "ok";
        }
        catch (Exception ex)
        {
            result = ex.GetType().Name;
            detail = ex.Message.Replace('\r', ' ').Replace('\n', ' ');
            if (detail.Length > 120) detail = detail.Substring(0, 120);
        }
        sw.Stop();
        long alloc = GC.GetTotalAllocatedBytes(precise: true) - allocBefore;
        Console.WriteLine(
            $"H44G_ARM={arm} result={result} detail=[{detail}] elapsed_ms={sw.ElapsedMilliseconds} " +
            $"alloc_bytes={alloc} heap_mb={GC.GetGCMemoryInfo().HeapSizeBytes / (1024 * 1024)} " +
            $"runtime={System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}");
        // exit 3 marks "the hostile arm was rejected by the parser" without failing the job's script.
        return result == "ok" ? 0 : 3;
    }

    // N nested single-element arrays: 0x81 repeated N times, then a zero.
    private static string Depth(int n)
    {
        var bytes = new byte[n + 1];
        for (int i = 0; i < n; i++) bytes[i] = 0x81;
        bytes[n] = 0x00;
        var reader = new CborReader(bytes); // passkey extension parse uses the parameterless ctor
        ReadOnlyMemory<byte> value = reader.ReadEncodedValue();
        return $"read={value.Length} bytesRemaining={reader.BytesRemaining}";
    }

    // A single item header declaring 0x7FFFFFFF children, with no payload.
    private static string HugeHeader(byte initialByte)
    {
        var bytes = new byte[] { initialByte, 0x7F, 0xFF, 0xFF, 0xFF };
        var reader = new CborReader(bytes);
        ReadOnlyMemory<byte> value = reader.ReadEncodedValue();
        return $"read={value.Length}";
    }

    // map(20000) with the same key 20000 times.
    private static string DuplicateKeys(int n)
    {
        var bytes = new byte[3 + (n * 2)];
        bytes[0] = 0xB9; // map, 2-byte length
        bytes[1] = (byte)(n >> 8);
        bytes[2] = (byte)n;
        for (int i = 0; i < n; i++)
        {
            bytes[3 + (i * 2)] = 0x01;
            bytes[4 + (i * 2)] = 0x01;
        }
        var reader = new CborReader(bytes);
        ReadOnlyMemory<byte> value = reader.ReadEncodedValue();
        return $"read={value.Length}";
    }

    // map(n) with distinct ascending integer keys: canonical order for both Strict and Ctap2Canonical.
    private static string DistinctKeys(int n, string mode)
    {
        var writer = new CborWriter(CborConformanceMode.Ctap2Canonical);
        writer.WriteStartMap(n);
        for (int i = 0; i < n; i++)
        {
            writer.WriteInt32(i);
            writer.WriteInt32(i);
        }
        writer.WriteEndMap();
        byte[] bytes = writer.Encode();

        var conformance = mode == "ctap2" ? CborConformanceMode.Ctap2Canonical : CborConformanceMode.Strict;
        var reader = new CborReader(bytes, conformance);
        ReadOnlyMemory<byte> value = reader.ReadEncodedValue();
        return $"encoded={bytes.Length} read={value.Length} mode={conformance}";
    }

    // The exact call shape of AuthenticatorData.ParseCore (37-byte prefix, flags 0x80 = extension data):
    //   var reader = new CborReader(bytes[offset..]);
    //   extensions = reader.ReadEncodedValue();
    //   offset += extensions.Value.Length;
    //   if (offset != bytes.Length) throw;
    private static string PasskeyExtensions(int n)
    {
        var writer = new CborWriter(CborConformanceMode.Ctap2Canonical);
        writer.WriteStartMap(n);
        for (int i = 0; i < n; i++)
        {
            writer.WriteInt32(i);
            writer.WriteInt32(i);
        }
        writer.WriteEndMap();
        byte[] ext = writer.Encode();

        var authData = new byte[37 + ext.Length];
        // 32-byte rpIdHash stays zero (inert); flags = 0x80 (has extension data); signCount = 0.
        authData[32] = 0x80;
        Buffer.BlockCopy(ext, 0, authData, 37, ext.Length);

        const int RpIdHashLength = 32;
        const int FlagsLength = 1;
        const int SignCountLength = 4;
        int offset = RpIdHashLength + FlagsLength + SignCountLength; // 37, as in AuthenticatorData.ParseCore
        var flags = (byte)authData[32];
        if ((flags & 0x80) != 0)
        {
            var reader = new CborReader(authData[offset..]);
            ReadOnlyMemory<byte> extensions = reader.ReadEncodedValue();
            offset += extensions.Length;
        }
        bool offsetOk = offset == authData.Length;
        if (!offsetOk) throw new InvalidOperationException("leftover bytes");
        return $"authData={authData.Length} ext={ext.Length} offset_ok={offsetOk}";
    }
}
