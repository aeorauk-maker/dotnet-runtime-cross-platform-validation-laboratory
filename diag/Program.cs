using System;
using System.Buffers;
using System.Buffers.Text;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Runtime.Intrinsics.X86;
using System.Runtime.Intrinsics;

static unsafe class Program
{
    [DllImport("libc", EntryPoint="mmap", SetLastError=true)] static extern IntPtr mmap(IntPtr addr, nuint len, int prot, int flags, int fd, IntPtr off);
    [DllImport("libc", EntryPoint="mprotect", SetLastError=true)] static extern int mprotect(IntPtr addr, nuint len, int prot);
    [DllImport("libc", EntryPoint="munmap", SetLastError=true)] static extern int munmap(IntPtr addr, nuint len);

    static string Sha(string p){ using var f=File.OpenRead(p); using var s=SHA256.Create(); return Convert.ToHexString(s.ComputeHash(f)).ToLowerInvariant(); }

    static byte[] Make(int len, bool chars)
    {
        if (chars) { var c=new char[len]; for(int i=0;i<len;i++) c[i]='A'; return null; }
        var b=new byte[len]; for(int i=0;i<len;i++) b[i]=(byte)'A'; return b;
    }

    static void BufferShape(int srcLen, int destDelta, bool chars)
    {
        int decoded = Base64Url.GetMaxDecodedLength(srcLen);
        int destLen = decoded + destDelta;
        if (destLen < 0) return;
        byte[] buf = new byte[512];
        Array.Fill(buf, (byte)0xAA);
        int start = 16;
        var src = Make(srcLen, false);
        OperationStatus st = OperationStatus.Done; int c=-1,w=-1; string ex="";
        try
        {
            if (chars)
            {
                char[] chs = new char[srcLen]; for (int i=0;i<srcLen;i++) chs[i]='A';
                st = Base64Url.DecodeFromChars(chs, buf.AsSpan(start, destLen), out c, out w);
            }
            else st = Base64Url.DecodeFromUtf8(src, buf.AsSpan(start, destLen), out c, out w);
        }
        catch (Exception e) { ex=e.GetType().Name; }
        int firstChanged = -1; int changed = 0; int maxOff = -1;
        for (int i = start + destLen; i < start + destLen + 32 && i < buf.Length; i++)
        {
            if (buf[i] != 0xAA) { changed++; if (firstChanged < 0) firstChanged = i - (start + destLen); maxOff = i - (start + destLen); }
        }
        string shape = (srcLen % 4 == 0 ? "r0" : "r" + (srcLen % 4));
        string obv = destLen >= 0 && start + destLen < buf.Length ? $"oobByte=0x{buf[start + destLen]:X2}" : "oobByte=n/a";
        Console.WriteLine($"SHAPE|{(chars?"char":"utf8")}|src={srcLen}({shape})|decoded={decoded}|dest={destLen}|status={st}|consumed={c}|written={w}|ex={ex}|oobChanged={changed}|firstOob={firstChanged}|lastOob={maxOff}|{obv}");
    }

    [StructLayout(LayoutKind.Explicit, Size = 64)]
    unsafe struct S
    {
        [FieldOffset(0)] public fixed byte Token[47];
        [FieldOffset(47)] public byte Length;
    }

    static void StructTest()
    {
        S h = default;
        {
            byte* p = h.Token;
            new Span<byte>(p, 64).Fill(0xAA);
            var src = new byte[45]; for (int i=0;i<45;i++) src[i]=(byte)'A';
            byte* dest = p + 16;
            var st = Base64Url.DecodeFromUtf8(src, new Span<byte>(dest, 31), out int c, out int w);
            byte* lenp = p + 47;
            Console.WriteLine($"STRUCT|status={st}|c={c}|w={w}|volatileLen=0x{System.Threading.Volatile.Read(ref *lenp):X2}|normalLen=0x{h.Length:X2}|raw47=0x{*(byte*)lenp:X2}|raw46=0x{*(byte*)(p+46):X2}|raw48=0x{*(byte*)(p+48):X2}");
        }
        S h2 = default;
        {
            byte* p = h2.Token;
            new Span<byte>(p, 64).Fill(0xAA);
            *(byte*)(p+47) = 1;
            var src = new byte[45]; for (int i=0;i<45;i++) src[i]=(byte)'A';
            var st = Base64Url.DecodeFromUtf8(src, new Span<byte>(p + 16, 31), out int c, out int w);
            Console.WriteLine($"STRUCT2|status={st}|c={c}|w={w}|volatileLen=0x{System.Threading.Volatile.Read(ref *(byte*)(p+47)):X2}|normalLen=0x{h2.Length:X2}");
        }
    }

    static void Vary()
    {
        // x64 AVX2 decodes 32 chars -> 24 data bytes + 8 zero pad bytes. Vary the last input group
        // of the 32-char SIMD block and inspect the byte one past a 31-byte destination.
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        var seen = new System.Collections.Generic.HashSet<byte>();
        for (int v = 0; v < 256; v++)
        {
            var src = new byte[45]; for (int i=0;i<src.Length;i++) src[i]=(byte)'A';
            src[28]=(byte)'A'; src[29]=(byte)'A';
            src[30]=(byte)alphabet[(v>>6)&3]; src[31]=(byte)alphabet[v&63];
            for (int i=32;i<45;i++) src[i]=(byte)'A';
            var buf=new byte[128]; Array.Fill(buf,(byte)0xAA);
            try { Base64Url.DecodeFromUtf8(src, buf.AsSpan(16,31), out _, out _); } catch { }
            seen.Add(buf[47]);
        }
        Console.WriteLine($"VARY|x64_lastgroup_256|distinct_oob_bytes={seen.Count}|values=[{string.Join(",", seen)}]");
    }

    static void Warm()
    {
        int N = 100000;
        for (int v = 0; v < 2; v++)
        {
            var buf = new byte[128];
            var src = new byte[45]; for (int i = 0; i < src.Length; i++) src[i] = (byte)'A';
            int first = -1; byte firstVal = 0;
            for (int i = 0; i < N; i++)
            {
                Array.Fill(buf, (byte)0xAA);
                try { Base64Url.DecodeFromUtf8(src, buf.AsSpan(16, 31), out _, out _); } catch { }
                if (buf[47] != 0xAA) { first = i; firstVal = buf[47]; break; }
            }
            Console.WriteLine($"WARM|utf8|N={N}|firstOobIter={first}|value=0x{firstVal:X2}|finalBuf47=0x{buf[47]:X2}");
        }
        {
            var buf = new byte[128];
            var src = new char[45]; for (int i = 0; i < src.Length; i++) src[i] = 'A';
            int first = -1; byte firstVal = 0;
            for (int i = 0; i < N; i++)
            {
                Array.Fill(buf, (byte)0xAA);
                try { Base64Url.DecodeFromChars(src, buf.AsSpan(16, 31), out _, out _); } catch { }
                if (buf[47] != 0xAA) { first = i; firstVal = buf[47]; break; }
            }
            Console.WriteLine($"WARM|chars|N={N}|firstOobIter={first}|value=0x{firstVal:X2}|finalBuf47=0x{buf[47]:X2}");
        }
    }

    static void Guard()
    {
        int prot = 3; int flags = 0x02 | 0x20 | 0x10; // MAP_PRIVATE|MAP_ANON|MAP_FIXED
        IntPtr basep = mmap((IntPtr)0x200000000, (nuint)8192, prot, flags, -1, IntPtr.Zero);
        if (basep == (IntPtr)(-1)) { Console.WriteLine("GUARD|mmap_failed|errno=" + Marshal.GetLastWin32Error()); return; }
        int r = mprotect(basep + 4096, (nuint)4096, 0);
        Console.WriteLine($"GUARD|base=0x{(ulong)basep:X}|mprotect_guard={r}|errno={Marshal.GetLastWin32Error()}");
        Console.Out.Flush();
        byte* dest = (byte*)(basep + 4096 - 31);
        new Span<byte>(dest, 31).Fill(0xAA);
        var src = new byte[45]; for (int i=0;i<45;i++) src[i]=(byte)'A';
        OperationStatus st = OperationStatus.Done; int c = -1, w = -1;
        for (int i = 0; i < 100000; i++)
        {
            st = Base64Url.DecodeFromUtf8(src, new Span<byte>(dest, 31), out c, out w);
        }
        Console.WriteLine($"GUARD|completed=100000|status={st}|c={c}|w={w}|no_guard_fault");
        Console.Out.Flush();
    }

    static void Main(string[] args)
    {
        string mode = args.Length > 0 ? args[0] : "buffer";
        var corelib = typeof(object).Assembly.Location;
        Console.WriteLine($"DIAG|arch={RuntimeInformation.ProcessArchitecture}|os={RuntimeInformation.OSDescription}|avx2={Avx2.IsSupported}|avx512accel={Vector512.IsHardwareAccelerated}|avx512vbmi={Avx512Vbmi.IsSupported}|corelib={corelib}|sha256={Sha(corelib)}");
        Console.Out.Flush();
        if (mode == "buffer")
        {
            for (int srcLen = 40; srcLen <= 200; srcLen++)
                BufferShape(srcLen, -2, false);
            for (int srcLen = 40; srcLen <= 200; srcLen += 7)
                BufferShape(srcLen, -2, true);
            Console.WriteLine("--- explicit 45/31 utf8 and chars ---");
            BufferShape(45, -2, false); BufferShape(45, -2, true);
            Console.WriteLine("--- explicit 45 dest variants ---");
            foreach (int d in new[]{-3,-2,-1,0}) BufferShape(45, d, false);
        }
        else if (mode == "guard") Guard();
        else if (mode == "struct") StructTest();
        else if (mode == "vary") Vary();
        else if (mode == "warm") Warm();
        else if (mode == "guard2")
        {
            // 45-char source into 31-byte dest at guard page, chars variant
            int flags = 0x02 | 0x20 | 0x10;
            IntPtr basep = mmap((IntPtr)0x200000000, (nuint)8192, 3, flags, -1, IntPtr.Zero);
            if (basep == (IntPtr)(-1)) { Console.WriteLine("GUARD2|mmap_failed|errno=" + Marshal.GetLastWin32Error()); return; }
            mprotect(basep + 4096, (nuint)4096, 0);
            Console.WriteLine($"GUARD2|base=0x{(ulong)basep:X}");
            Console.Out.Flush();
            byte* dest = (byte*)(basep + 4096 - 31);
            new Span<byte>(dest, 31).Fill(0xAA);
            var chs = new char[45]; for (int i=0;i<45;i++) chs[i]='A';
            OperationStatus st = OperationStatus.Done; int c = -1, w = -1;
            for (int i = 0; i < 100000; i++)
            {
                st = Base64Url.DecodeFromChars(chs, new Span<byte>(dest, 31), out c, out w);
            }
            Console.WriteLine($"GUARD2|completed=100000|status={st}|c={c}|w={w}|no_guard_fault");
            Console.Out.Flush();
        }
    }
}
