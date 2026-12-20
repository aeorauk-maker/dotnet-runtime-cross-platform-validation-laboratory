using System.Globalization;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Resources.Extensions;
using System.Text;

internal static class Program
{
    private static int Main(string[] args)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine("usage: gen resources|resx|corepatch|manifest ...");
            return 2;
        }

        switch (args[0])
        {
            case "resources":
                return GenResources(args[1], args[2], args[3]);
            case "resx":
                return GenResx(args[1], args[2], args[3], args[4]);
            case "corepatch":
                return CorePatch(args[1], args[2]);
            case "manifest":
                return Manifest(args[1]);
            case "nrbfhex":
                Console.WriteLine(Convert.ToHexString(BuildNrbf(args[1], args[2])));
                return 0;
            default:
                Console.Error.WriteLine("unknown command");
                return 2;
        }
    }

    private static byte[] BuildNrbf(string assemblyFullName, string typeFullName, int value = 4242)
    {
        using var ms = new MemoryStream();
        using (var bw = new BinaryWriter(ms, new UTF8Encoding(false), leaveOpen: true))
        {
            bw.Write((byte)0);            // SerializedStreamHeader
            bw.Write(1);                  // RootId
            bw.Write(-1);                 // HeaderId
            bw.Write(1);                  // MajorVersion
            bw.Write(0);                  // MinorVersion
            bw.Write((byte)12);           // BinaryLibrary
            bw.Write(2);                  // LibraryId (distinct from root object id 1)
            WriteLpString(bw, assemblyFullName);
            bw.Write((byte)5);            // ClassWithMembersAndTypes
            bw.Write(1);                  // ObjectId
            WriteLpString(bw, typeFullName);
            bw.Write(1);                  // MemberCount
            WriteLpString(bw, "Value");
            bw.Write((byte)0);            // BinaryType.Primitive
            bw.Write((byte)8);            // PrimitiveType.Int32
            bw.Write(2);                  // LibraryId
            bw.Write(value);              // member value
            bw.Write((byte)11);           // MessageEnd
        }

        return ms.ToArray();
    }

    private static void WriteLpString(BinaryWriter bw, string s)
    {
        byte[] b = Encoding.UTF8.GetBytes(s);
        int len = b.Length;
        while (len >= 0x80)
        {
            bw.Write((byte)(len | 0x80));
            len >>= 7;
        }
        bw.Write((byte)len);
        bw.Write(b);
    }

    private static int GenResources(string outPath, string assemblyFullName, string typeFullName)
    {
        byte[] nrbf = BuildNrbf(assemblyFullName, typeFullName);
#pragma warning disable SYSLIB0011
        using (var writer = new PreserializedResourceWriter(outPath))
        {
            writer.AddResource("Greeting", "hello");
            writer.AddBinaryFormattedResource("Evil", nrbf);
            writer.Close();
        }
#pragma warning restore SYSLIB0011
        Console.WriteLine($"wrote resources={outPath} bytes={new FileInfo(outPath).Length}");
        return 0;
    }

    private static int GenResx(string outPath, string assemblyFullName, string typeFullName, string resourceName)
    {
        byte[] nrbf = BuildNrbf(assemblyFullName, typeFullName);
        string b64 = Convert.ToBase64String(nrbf);
        string xml =
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n" +
            "<root>\n" +
            "  <resheader name=\"resmimetype\"><value>text/microsoft-resx</value></resheader>\n" +
            "  <resheader name=\"version\"><value>2.0</value></resheader>\n" +
            "  <resheader name=\"reader\"><value>System.Resources.ResXResourceReader, System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089</value></resheader>\n" +
            "  <resheader name=\"writer\"><value>System.Resources.ResXResourceWriter, System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089</value></resheader>\n" +
            "  <data name=\"" + resourceName + "\" mimetype=\"application/x-microsoft.net.object.binary.base64\">\n" +
            "    <value>" + b64 + "</value>\n" +
            "  </data>\n" +
            "</root>\n";
        File.WriteAllText(outPath, xml, new UTF8Encoding(false));
        Console.WriteLine($"wrote resx={outPath} bytes={new FileInfo(outPath).Length} nrbf={nrbf.Length}");
        return 0;
    }

    private static int CorePatch(string inPath, string outPath)
    {
        byte[] data = File.ReadAllBytes(inPath);
        using var ms = new MemoryStream(data, writable: true);
        using var br = new BinaryReader(ms, Encoding.UTF8, leaveOpen: true);
        int magic = br.ReadInt32();
        int headerVersion = br.ReadInt32();
        _ = br.ReadInt32(); // numBytesToSkip
        long pos1 = ms.Position;
        string readerType = br.ReadString();
        long end1 = ms.Position;
        long pos2 = ms.Position;
        string resSetType = br.ReadString();
        long end2 = ms.Position;

        string newReader = Pad("System.Resources.ResourceReader, mscorlib, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089", (int)(end1 - pos1 - StringPrefixLength(data, pos1)));
        string newResSet = Pad("System.Resources.RuntimeResourceSet, mscorlib, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089", (int)(end2 - pos2 - StringPrefixLength(data, pos2)));

        WriteStringAt(data, (int)pos1, newReader);
        WriteStringAt(data, (int)pos2, newResSet);
        File.WriteAllBytes(outPath, data);
        Console.WriteLine($"corepatch magic=0x{magic:X8} headerVersion={headerVersion} readerLen={Encoding.UTF8.GetByteCount(readerType)} resSetLen={Encoding.UTF8.GetByteCount(resSetType)} outBytes={data.Length}");
        return 0;
    }

    private static int StringPrefixLength(byte[] data, long pos)
    {
        int p = (int)pos;
        int len = 0;
        int shift = 0;
        while (true)
        {
            byte b = data[p++];
            len |= (b & 0x7F) << shift;
            if ((b & 0x80) == 0)
            {
                return p - (int)pos;
            }
            shift += 7;
        }
    }

    private static string Pad(string value, int payloadByteLength)
    {
        int len = Encoding.UTF8.GetByteCount(value);
        if (len > payloadByteLength)
        {
            throw new InvalidOperationException($"replacement {len} longer than slot {payloadByteLength}");
        }

        return value + new string(' ', payloadByteLength - len);
    }

    private static void WriteStringAt(byte[] data, int pos, string value)
    {
        int prefixLength = 0;
        int p = pos;
        int len = 0;
        int shift = 0;
        while (true)
        {
            byte b = data[p++];
            prefixLength++;
            len |= (b & 0x7F) << shift;
            if ((b & 0x80) == 0)
            {
                break;
            }
            shift += 7;
        }

        byte[] payload = Encoding.UTF8.GetBytes(value);
        if (payload.Length != len)
        {
            throw new InvalidOperationException($"payload length changed {payload.Length} != {len}");
        }

        Buffer.BlockCopy(payload, 0, data, p, payload.Length);
    }

    private static int Manifest(string path)
    {
        using FileStream fs = File.OpenRead(path);
        using var pe = new PEReader(fs);
        MetadataReader mr = pe.GetMetadataReader();
        Console.WriteLine($"ASSEMBLY={mr.GetString(mr.GetAssemblyDefinition().Name)} RESOURCES_BEGIN");
        foreach (ManifestResourceHandle h in mr.ManifestResources)
        {
            ManifestResource r = mr.GetManifestResource(h);
            Console.WriteLine($"  RESOURCE={mr.GetString(r.Name)} OFFSET={r.Offset} ATTR={r.Attributes}");
        }
        Console.WriteLine("RESOURCES_END");
        return 0;
    }
}
