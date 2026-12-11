using System;
using System.Collections;
using System.Collections.Generic;
using System.Formats.Nrbf;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Resources;
using System.Resources.Extensions;
using System.Runtime.InteropServices;
using System.Runtime.Serialization;
using System.Text;

namespace G07;

public sealed class Canary
{
    public string Tag = "";
    [OnDeserialized]
    private void OnDeserialized(StreamingContext ctx) => Program.WriteCanary(Tag);
}

internal static class Program
{
    private const string Marker = "G07-MATERIALIZED-CALLBACK";
    private static string s_canaryPath = "";

    internal static void WriteCanary(string tag)
    {
        File.WriteAllText(s_canaryPath, Marker + ":" + tag);
    }

    private static int Main(string[] args)
    {
        Console.WriteLine("RUNTIME=" + RuntimeInformation.FrameworkDescription);
        Console.WriteLine("RUNTIME_DIR=" + RuntimeEnvironment.GetRuntimeDirectory());
        Console.WriteLine("OS=" + RuntimeInformation.OSDescription);
        Console.WriteLine("ARCH=" + RuntimeInformation.ProcessArchitecture);
        s_canaryPath = Path.Combine(Path.GetTempPath(), "g07-canary-" + Environment.ProcessId + ".txt");
        TryDelete(s_canaryPath);
        Console.WriteLine("CANARY_PATH=" + s_canaryPath);

        try { MaterializerPair(); }
        catch (Exception e) { Console.WriteLine("MAT|FATAL|" + e); }
        try { Census(); }
        catch (Exception e) { Console.WriteLine("CENSUS|FATAL|" + e.GetType().Name + "|" + e.Message); }
        TryDelete(s_canaryPath);
        return 0;
    }

    private static void TryDelete(string p)
    {
        try { if (File.Exists(p)) File.Delete(p); } catch { }
    }

    // NRBF: header + BinaryLibrary + ClassWithMembersAndTypes(Canary, member Tag:string) + MessageEnd
    private static byte[] BuildNrbfPayload()
    {
        var ms = new MemoryStream();
        void I32(int v)
        {
            ms.WriteByte((byte)v); ms.WriteByte((byte)(v >> 8));
            ms.WriteByte((byte)(v >> 16)); ms.WriteByte((byte)(v >> 24));
        }
        void LP(string s)
        {
            byte[] b = Encoding.UTF8.GetBytes(s);
            ms.WriteByte((byte)b.Length);
            ms.Write(b, 0, b.Length);
        }
        // SerializationHeaderRecord
        ms.WriteByte(0x00); I32(1); I32(-1); I32(1); I32(0);
        // BinaryLibrary: library id 2 = probe assembly
        ms.WriteByte(0x0C); I32(2); LP(typeof(Canary).Assembly.FullName!);
        // ClassWithMembersAndTypes: object id 1, one string member "Tag"
        ms.WriteByte(0x05); I32(1); LP(typeof(Canary).FullName!); I32(1); LP("Tag");
        ms.WriteByte(0x01); // MemberTypeInfo: BinaryType.String
        I32(2);             // LibraryId (after MemberTypeInfo per NrbfDecoder.ClassWithMembersAndTypesRecord)
        // String member values are BinaryObjectString records (record type 6), not inline strings.
        ms.WriteByte(0x06); I32(3); LP("NRBF-OK");
        ms.WriteByte(0x0B); // MessageEnd
        return ms.ToArray();
    }

    private static void MaterializerPair()
    {
        string dir = Path.Combine(Path.GetTempPath(), "g07-" + Environment.ProcessId);
        Directory.CreateDirectory(dir);
        string ghost = Path.Combine(dir, "ghost.resources");
        string benign = Path.Combine(dir, "benign.resources");
        byte[] nrbf = BuildNrbfPayload();
        Console.WriteLine("NRBF_LEN=" + nrbf.Length + " NRBF_HEX=" + Convert.ToHexString(nrbf));

        try
        {
            var root = NrbfDecoder.Decode(new MemoryStream(nrbf));
            Console.WriteLine("DECODE|OK|root=" + root.GetType().Name + "|id=" + root.Id);
        }
        catch (Exception e) { Console.WriteLine("DECODE|ERR|" + e.GetType().FullName + "|" + e.Message); }

        using (var fs = File.Create(ghost))
        using (var w = new PreserializedResourceWriter(fs))
        {
#pragma warning disable SYSLIB0011
            w.AddBinaryFormattedResource("g", nrbf, typeof(Canary).AssemblyQualifiedName);
#pragma warning restore SYSLIB0011
        }
        using (var fs = File.Create(benign))
        using (var w = new PreserializedResourceWriter(fs))
        {
            w.AddResource("g", "BENIGN-STRING");
        }

        // A: hostile .resources (NRBF user type) - one factor vs B
        TryDelete(s_canaryPath);
        try
        {
            using var r = new DeserializingResourceReader(ghost);
            foreach (DictionaryEntry e in r)
                Console.WriteLine("MAT|ghost|key=" + e.Key + "|type=" + (e.Value?.GetType().FullName ?? "<null>"));
            Console.WriteLine("MAT|ghost|CANARY=" + File.Exists(s_canaryPath) + "|CONTENT=" + (File.Exists(s_canaryPath) ? File.ReadAllText(s_canaryPath) : ""));
        }
        catch (Exception e) { Console.WriteLine("MAT|ghost|ERR|" + e.GetType().FullName + "|" + e.Message); }

        // B: benign .resources (string only)
        TryDelete(s_canaryPath);
        try
        {
            using var r = new DeserializingResourceReader(benign);
            foreach (DictionaryEntry e in r)
                Console.WriteLine("MAT|benign|key=" + e.Key + "|type=" + (e.Value?.GetType().FullName ?? "<null>") + "|value=" + e.Value);
            Console.WriteLine("MAT|benign|CANARY=" + File.Exists(s_canaryPath));
        }
        catch (Exception e) { Console.WriteLine("MAT|benign|ERR|" + e.GetType().FullName + "|" + e.Message); }

        // C: hostile again after benign (reverse)
        TryDelete(s_canaryPath);
        try
        {
            using var r = new DeserializingResourceReader(ghost);
            foreach (DictionaryEntry e in r) { }
            Console.WriteLine("MAT|ghost2|CANARY=" + File.Exists(s_canaryPath) + "|CONTENT=" + (File.Exists(s_canaryPath) ? File.ReadAllText(s_canaryPath) : ""));
        }
        catch (Exception e) { Console.WriteLine("MAT|ghost2|ERR|" + e.GetType().FullName + "|" + e.Message); }
    }

    private static readonly string[] Wanted = { "DeserializingResourceReader", "BinaryFormattedObject", "PreserializedResourceWriter", "NrbfDecoder" };

    private static void Census()
    {
        string coreDir = RuntimeEnvironment.GetRuntimeDirectory().TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string dotnetRoot = Path.GetFullPath(Path.Combine(coreDir, "..", "..", ".."));
        Console.WriteLine("DOTNET_ROOT=" + dotnetRoot);

        string[] frameworks = { "Microsoft.NETCore.App", "Microsoft.AspNetCore.App", "Microsoft.WindowsDesktop.App" };
        string[] versions = { "10.0.16", "11.0.1" };
        foreach (string fw in frameworks)
            foreach (string ver in versions)
            {
                string dir = Path.Combine(dotnetRoot, "shared", fw, ver);
                if (!Directory.Exists(dir)) { Console.WriteLine("CENSUS|fw=" + fw + "|ver=" + ver + "|ABSENT"); continue; }
                Console.WriteLine("CENSUS|fw=" + fw + "|ver=" + ver + "|sre_present=" + File.Exists(Path.Combine(dir, "System.Resources.Extensions.dll")));
                ScanDir(dir, fw + "/" + ver);
            }

        foreach (string sdkVer in new[] { "10.0.405", "11.0.101" })
        {
            string dir = Path.Combine(dotnetRoot, "sdk", sdkVer);
            if (!Directory.Exists(dir)) { Console.WriteLine("CENSUS|sdk=" + sdkVer + "|ABSENT"); continue; }
            ScanDir(dir, "sdk/" + sdkVer, recursive: true);
        }
    }

    private static void ScanDir(string dir, string label, bool recursive = false)
    {
        int dlls = 0, dr = 0, bfo = 0, pre = 0, nrbf = 0, sre = 0;
        var consumer = new List<string>();
        var definer = new List<string>();
        foreach (string file in Directory.EnumerateFiles(dir, "*.dll", recursive ? SearchOption.AllDirectories : SearchOption.TopDirectoryOnly))
        {
            dlls++;
            try
            {
                using var fs = File.OpenRead(file);
                using var pe = new PEReader(fs);
                if (!pe.HasMetadata) continue;
                MetadataReader mr = pe.GetMetadataReader();
                var hits = new HashSet<string>();
                foreach (TypeReferenceHandle h in mr.TypeReferences)
                {
                    string n = mr.GetString(mr.GetTypeReference(h).Name);
                    if (Array.IndexOf(Wanted, n) >= 0) hits.Add(n);
                }
                if (hits.Count > 0)
                {
                    dr += hits.Contains("DeserializingResourceReader") ? 1 : 0;
                    bfo += hits.Contains("BinaryFormattedObject") ? 1 : 0;
                    pre += hits.Contains("PreserializedResourceWriter") ? 1 : 0;
                    nrbf += hits.Contains("NrbfDecoder") ? 1 : 0;
                    consumer.Add(label + "/" + Path.GetFileName(file) + ":" + string.Join(",", hits.OrderBy(x => x)));
                }
                foreach (TypeDefinitionHandle h in mr.TypeDefinitions)
                {
                    string n = mr.GetString(mr.GetTypeDefinition(h).Name);
                    if (Array.IndexOf(Wanted, n) >= 0) definer.Add(label + "/" + Path.GetFileName(file) + ":" + n);
                }
                bool sreRef = false;
                foreach (AssemblyReferenceHandle h in mr.AssemblyReferences)
                    if (mr.GetString(mr.GetAssemblyReference(h).Name) == "System.Resources.Extensions") { sreRef = true; break; }
                if (sreRef) sre++;
            }
            catch { }
        }
        Console.WriteLine($"CENSUS|{label}|dlls={dlls}|dr_refs={dr}|bfo_refs={bfo}|pre_refs={pre}|nrbf_refs={nrbf}|sre_asmrefs={sre}");
        foreach (string c in consumer) Console.WriteLine("CONSUMER|" + c);
        foreach (string d in definer) Console.WriteLine("DEFINER|" + d);
    }
}
