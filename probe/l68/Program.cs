using System.IO.Compression;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Text;

static void Emit(string s) => Console.WriteLine(s);
Emit($"ENV os={RuntimeInformation.OSDescription} arch={RuntimeInformation.ProcessArchitecture} ver={Environment.Version}");

const string password = "correct horse battery staple";
const int payloadLen = 1024 * 1024;
byte[] payload = RandomNumberGenerator.GetBytes(payloadLen);

byte[] CreateZip()
{
    using var ms = new MemoryStream();
    using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
    {
        var e = zip.CreateEntry("payload.bin", CompressionLevel.Optimal, password, ZipEncryptionMethod.Aes256);
        using var s = e.Open();
        s.Write(payload);
    }
    return ms.ToArray();
}

int Find(byte[] data, byte[] sig, int start = 0)
{
    for (int i = start; i <= data.Length - sig.Length; i++)
    {
        bool ok = true;
        for (int j = 0; j < sig.Length; j++) { if (data[i + j] != sig[j]) { ok = false; break; } }
        if (ok) return i;
    }
    return -1;
}

int cdPos = -1;
byte[]? PatchUncompressedSize(byte[] zip, uint newSize)
{
    byte[] cdSig = [0x50, 0x4B, 0x01, 0x02];
    int pos = Find(zip, cdSig);
    if (pos < 0) return null;
    cdPos = pos;
    var copy = (byte[])zip.Clone();
    BitConverter.GetBytes(newSize).CopyTo(copy, pos + 24);
    return copy;
}

byte[]? FlipByte(byte[] zip, int index)
{
    if (index < 0 || index >= zip.Length) return null;
    var copy = (byte[])zip.Clone();
    copy[index] ^= 0xFF;
    return copy;
}

// Locate encrypted-data layout: local header + name + extra, then salt(AES-256=16)+verifier(2)+ciphertext.
byte[] baseZip = CreateZip();
byte[] localSig = [0x50, 0x4B, 0x03, 0x04];
int local = Find(baseZip, localSig);
int nameLen = BitConverter.ToUInt16(baseZip, local + 26);
int extraLen = BitConverter.ToUInt16(baseZip, local + 28);
int dataStart = local + 30 + nameLen + extraLen;
int cipherStart = dataStart + 16 + 2;
Emit($"BASE bytes={baseZip.Length} local={local} dataStart={dataStart} cipherStart={cipherStart} cdPos={Find(baseZip, [0x50,0x4B,0x01,0x02])}");

void TryScenario(string label, byte[] zip, int readMode, int declaredRead)
{
    try
    {
        using var ms = new MemoryStream(zip);
        using var archive = new ZipArchive(ms, ZipArchiveMode.Read);
        var entry = archive.GetEntry("payload.bin")!;
        byte[] got;
        string stage = "open";
        try
        {
            using var s = entry.Open(password);
            stage = "read";
            using var outMs = new MemoryStream();
            if (readMode == 0)
            {
                var buf = new byte[declaredRead];
                int total = 0;
                while (total < declaredRead)
                {
                    int n = s.Read(buf, total, declaredRead - total);
                    if (n <= 0) break;
                    total += n;
                }
                got = buf.AsSpan(0, total).ToArray();
                Emit($"{label} partialRead total={total}");
            }
            else
            {
                s.CopyTo(outMs);
                got = outMs.ToArray();
            }
            stage = "dispose";
        }
        catch (Exception e) { Emit($"{label} EX[{stage}] {e.GetType().Name} {e.Message}"); return; }
        bool prefixOk = got.Length <= payloadLen && got.AsSpan().SequenceEqual(payload.AsSpan(0, got.Length));
        Emit($"{label} SUCCESS len={got.Length} prefixOk={prefixOk}");
    }
    catch (Exception e) { Emit($"{label} OUTER_EX {e.GetType().Name}"); }
}

TryScenario("L68_CONTROL_UNPATCHED_FULL", baseZip, 1, 0);

var patched = PatchUncompressedSize(baseZip, 1000)!;
Emit($"PATCHED_SIZE_1000 cdPos={cdPos}");
TryScenario("L68_PATCHED1000_PARTIAL_NOFLIP", patched, 0, 1000);
TryScenario("L68_PATCHED1000_COPYTO_NOFLIP", patched, 1, 0);

// Flip a ciphertext byte in the early consumed region (corrupts the first compressed block).
var flipped = FlipByte(baseZip, cipherStart + 50)!;
TryScenario("L68_UNPATCHED_FULL_FLIP", flipped, 1, 0);

var patchedFlipped = PatchUncompressedSize(flipped, 1000)!;
TryScenario("L68_PATCHED1000_PARTIAL_FLIP", patchedFlipped, 0, 1000);
TryScenario("L68_PATCHED1000_COPYTO_FLIP", patchedFlipped, 1, 0);

// Flip the trailing authentication code (10 bytes at end of data, before CD; try cdPos-1).
var patchedAuthFlip = FlipByte(PatchUncompressedSize(baseZip, 1000)!, Find(baseZip, [0x50,0x4B,0x01,0x02]) - 1)!;
TryScenario("L68_PATCHED1000_PARTIAL_AUTHFLIP", patchedAuthFlip, 0, 1000);

// Wrong password control.
try
{
    using var ms = new MemoryStream(baseZip);
    using var archive = new ZipArchive(ms, ZipArchiveMode.Read);
    var entry = archive.GetEntry("payload.bin")!;
    using var s = entry.Open("wrong-password");
    var buf = new byte[1000];
    s.Read(buf, 0, 1000);
    Emit("L68_WRONGPASSWORD UNEXPECTED_SUCCESS");
}
catch (Exception e) { Emit($"L68_WRONGPASSWORD EX {e.GetType().Name}"); }

// Open + dispose without reading (patched size) — does dispose validate?
try
{
    using var ms = new MemoryStream(patched);
    using var archive = new ZipArchive(ms, ZipArchiveMode.Read);
    var entry = archive.GetEntry("payload.bin")!;
    var s = entry.Open(password);
    s.Dispose();
    Emit("L68_OPEN_DISPOSE_NO_READ SUCCESS_NO_EXCEPTION");
}
catch (Exception e) { Emit($"L68_OPEN_DISPOSE_NO_READ EX {e.GetType().Name}"); }

Emit("L68_DONE");
