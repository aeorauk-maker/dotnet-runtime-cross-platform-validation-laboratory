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
        Console.WriteLine($"SHAPE|{(chars?"char":"utf8")}|src={srcLen}({shape})|decoded={decoded}|dest={destLen}|status={st}|consumed={c}|written={w}|ex={ex}|oobChanged={changed}|firstOob={firstChanged}|lastOob={maxOff}");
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
        var st = Base64Url.DecodeFromUtf8(src, new Span<byte>(dest, 31), out int c, out int w);
        Console.WriteLine($"GUARD|status={st}|c={c}|w={w}|byteAtDest31=0x{dest[31]:X}");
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
            var st = Base64Url.DecodeFromChars(chs, new Span<byte>(dest, 31), out int c, out int w);
            Console.WriteLine($"GUARD2|status={st}|c={c}|w={w}|byteAtDest31=0x{dest[31]:X}");
            Console.Out.Flush();
        }
    }
}
