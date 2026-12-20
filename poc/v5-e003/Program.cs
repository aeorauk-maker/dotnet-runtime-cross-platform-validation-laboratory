using System;
using System.Formats.Asn1;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

internal static class Program
{
    private const string TstOid = "1.2.840.113549.1.9.16.1.4";
    private const string DataOid = "1.2.840.113549.1.7.1";
    private static X509Certificate2 _cert = null!;

    private static void Main()
    {
        var pkcs = typeof(SignedCms).Assembly;
        Console.WriteLine($"V5E003|ENV|FRAMEWORK={System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}");
        Console.WriteLine($"V5E003|ENV|CLR={Environment.Version}");
        Console.WriteLine($"V5E003|ENV|PKCS_VERSION={pkcs.GetName().Version}");
        try
        {
            byte[] asm = File.ReadAllBytes(pkcs.Location);
            Console.WriteLine($"V5E003|ENV|PKCS_SHA256={Convert.ToHexString(SHA256.HashData(asm))}");
        }
        catch (Exception e)
        {
            Console.WriteLine($"V5E003|ENV|PKCS_HASH_ERR={e.GetType().Name}");
        }

        using (RSA rsa = RSA.Create(2048))
        {
            var req = new CertificateRequest("CN=v5-e003.invalid", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            _cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2));
        }

        byte[] tstValue = BuildTstInfoValue();
        byte[] tstDer = AsSequence(tstValue);

        // Legacy-style message: digest over the value octets, wrapper can be any tag.
        byte[] legacySigned = Sign(TstOid, tstValue);
        byte[] legacyBase = RetagContent(legacySigned, tstValue, 0x04, 0x30);
        Run("LEGACY_BASE", legacyBase, 0x30, true, true);
        byte[] legacySet = RetagContent(legacySigned, tstValue, 0x04, 0x31);
        Run("LEGACY_TAG_SET", legacySet, 0x31, true, false);
        byte[] legacyPrim = RetagContent(legacySigned, tstValue, 0x04, 0x10);
        Run("LEGACY_TAG_PRIMITIVE", legacyPrim, 0x10, true, false);
        byte[] legacyMut = MutateValue(legacyBase, new byte[] { 0x11, 0x22, 0x33, 0x44 });
        Run("LEGACY_VALUE_MUTATION", legacyMut, 0x30, false, null);

        // id-data control path: OCTET STRING wrapper is required.
        byte[] data = System.Text.Encoding.ASCII.GetBytes("v5-h049-e003-inert-payload-20261220");
        byte[] dataSigned = Sign(DataOid, data);
        Run("DATA_BASE", dataSigned, null, true, null);
        byte[] dataTagFlip = RetagContent(dataSigned, data, 0x04, 0x30);
        RunDecodeFail("DATA_TAG_FLIP", dataTagFlip);
        byte[] dataMut = MutateValue(dataSigned, System.Text.Encoding.ASCII.GetBytes("inert-payload"));
        Run("DATA_VALUE_MUTATION", dataMut, null, false, null);

        // Modern non-id-data message: OCTET STRING wrapper is replaced by another tag.
        byte[] modernSigned = Sign(TstOid, tstDer);
        Run("MODERN_TST_BASE", modernSigned, 0x30, true, true);
        byte[] modernSeq = RetagContent(modernSigned, tstDer, 0x04, 0x30);
        Run("MODERN_TST_TAG_SEQUENCE", modernSeq, 0x30, true, false);
        byte[] modernSet = RetagContent(modernSigned, tstDer, 0x04, 0x31);
        Run("MODERN_TST_TAG_SET", modernSet, 0x31, true, false);

        // Public-record analogue check: an ANY-typed eContent followed by extra bytes in the
        // explicit [0] wrapper. The first element is still the signed element.
        byte[] trailing = new byte[] { 0xDE, 0xAD, 0xBE, 0xEF };
        byte[] appended = AppendTrailingToEContent(modernSigned, tstDer, trailing);
        RunDecodeFail("MODERN_TST_APPEND_TRAILING", appended);
        byte[] inside = PutTrailingInsideEContent(modernSigned, tstDer, trailing);
        Run("MODERN_TST_TRAILING_INSIDE", inside, 0x30, false, false);

        Console.WriteLine("V5E003|DONE");
    }

    private static byte[] Sign(string oid, byte[] content)
    {
        var cms = new SignedCms(new ContentInfo(new Oid(oid), content));
        var signer = new CmsSigner(_cert)
        {
            DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1"),
            IncludeOption = X509IncludeOption.EndCertOnly,
        };
        cms.ComputeSignature(signer, silent: true);
        return cms.Encode();
    }

    private static byte[] BuildTstInfoValue()
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        w.WriteInteger(1);
        w.WriteObjectIdentifier("1.2.3.4.5.6.7");
        w.PushSequence();
        w.PushSequence();
        w.WriteObjectIdentifier("2.16.840.1.101.3.4.2.1");
        w.WriteNull();
        w.PopSequence();
        w.WriteOctetString(new byte[32]);
        w.PopSequence();
        w.WriteInteger(12345);
        w.WriteGeneralizedTime(new DateTimeOffset(2026, 12, 20, 20, 0, 0, TimeSpan.Zero), omitFractionalSeconds: true);
        w.WriteInteger(new ReadOnlySpan<byte>(new byte[] { 0x11, 0x22, 0x33, 0x44 }));
        return w.Encode();
    }

    private static byte[] AsSequence(byte[] value)
    {
        byte[] len = EncodeLength(value.Length);
        byte[] result = new byte[1 + len.Length + value.Length];
        result[0] = 0x30;
        Buffer.BlockCopy(len, 0, result, 1, len.Length);
        Buffer.BlockCopy(value, 0, result, 1 + len.Length, value.Length);
        return result;
    }

    private static byte[] EncodeLength(int length)
    {
        if (length < 128)
        {
            return new byte[] { (byte)length };
        }
        var bytes = new System.Collections.Generic.List<byte>();
        int x = length;
        while (x > 0)
        {
            bytes.Insert(0, (byte)(x & 0xFF));
            x >>= 8;
        }
        var result = new System.Collections.Generic.List<byte> { (byte)(0x80 | bytes.Count) };
        result.AddRange(bytes);
        return result.ToArray();
    }

    private static byte[] EncodeOctetString(byte[] value)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        w.WriteOctetString(value);
        return w.Encode();
    }

    private sealed class Node
    {
        public byte[] Tag = Array.Empty<byte>();
        public byte[]? RawEncoded;
        public byte[]? Leaf;
        public List<Node>? Children;
        public Node? Parent;

        public byte[] Encode()
        {
            if (RawEncoded != null)
            {
                return RawEncoded;
            }
            byte[] content;
            if (Children != null)
            {
                using var ms = new MemoryStream();
                foreach (Node child in Children)
                {
                    byte[] encoded = child.Encode();
                    ms.Write(encoded, 0, encoded.Length);
                }
                content = ms.ToArray();
            }
            else
            {
                content = Leaf ?? Array.Empty<byte>();
            }
            byte[] length = EncodeLength(content.Length);
            byte[] result = new byte[Tag.Length + length.Length + content.Length];
            Buffer.BlockCopy(Tag, 0, result, 0, Tag.Length);
            Buffer.BlockCopy(length, 0, result, Tag.Length, length.Length);
            Buffer.BlockCopy(content, 0, result, Tag.Length + length.Length, content.Length);
            return result;
        }
    }

    private static Node ParseNode(byte[] data, ref int pos, int end, Node? parent)
    {
        int tagStart = pos;
        byte firstTag = data[pos++];
        if ((firstTag & 0x1F) == 0x1F)
        {
            while ((data[pos] & 0x80) != 0)
            {
                pos++;
            }
            pos++;
        }
        byte[] tag = new byte[pos - tagStart];
        Buffer.BlockCopy(data, tagStart, tag, 0, tag.Length);

        byte lenByte = data[pos++];
        int length;
        if ((lenByte & 0x80) == 0)
        {
            length = lenByte;
        }
        else
        {
            int count = lenByte & 0x7F;
            if (count == 0)
            {
                throw new InvalidOperationException("indefinite length");
            }
            length = 0;
            for (int i = 0; i < count; i++)
            {
                length = (length << 8) | data[pos++];
            }
        }

        int valueStart = pos;
        if (valueStart + length > end)
        {
            throw new InvalidOperationException("length beyond end");
        }
        var node = new Node { Tag = tag, Parent = parent };
        bool constructed = (firstTag & 0x20) != 0;
        if (constructed)
        {
            node.Children = new List<Node>();
            int p = valueStart;
            while (p < valueStart + length)
            {
                node.Children.Add(ParseNode(data, ref p, valueStart + length, node));
            }
            if (p != valueStart + length)
            {
                throw new InvalidOperationException("child mismatch");
            }
        }
        else
        {
            node.Leaf = new byte[length];
            Buffer.BlockCopy(data, valueStart, node.Leaf, 0, length);
        }
        pos = valueStart + length;
        return node;
    }

    private static Node? FindLeaf(Node node, byte[] value)
    {
        if (node.Leaf != null)
        {
            return node.Leaf.AsSpan().SequenceEqual(value) ? node : null;
        }
        if (node.Children != null)
        {
            foreach (Node child in node.Children)
            {
                Node? found = FindLeaf(child, value);
                if (found != null)
                {
                    return found;
                }
            }
        }
        return null;
    }

    private static Node ParseMessage(byte[] message)
    {
        int pos = 0;
        Node root = ParseNode(message, ref pos, message.Length, null);
        if (pos != message.Length)
        {
            throw new InvalidOperationException("trailing message bytes");
        }
        return root;
    }

    private static byte[] AppendTrailingToEContent(byte[] message, byte[] content, byte[] trailing)
    {
        Node root = ParseMessage(message);
        Node leaf = FindLeaf(root, content) ?? throw new InvalidOperationException("content leaf not found");
        Node parent = leaf.Parent ?? throw new InvalidOperationException("content parent not found");
        leaf.Tag = new byte[] { 0x30 };
        parent.Children!.Add(new Node { RawEncoded = trailing, Parent = parent });
        return root.Encode();
    }

    private static byte[] PutTrailingInsideEContent(byte[] message, byte[] content, byte[] trailing)
    {
        Node root = ParseMessage(message);
        Node leaf = FindLeaf(root, content) ?? throw new InvalidOperationException("content leaf not found");
        byte[] combined = new byte[content.Length + trailing.Length];
        Buffer.BlockCopy(content, 0, combined, 0, content.Length);
        Buffer.BlockCopy(trailing, 0, combined, content.Length, trailing.Length);
        leaf.Tag = new byte[] { 0x30 };
        leaf.Leaf = combined;
        return root.Encode();
    }

    private static byte[] RetagContent(byte[] message, byte[] content, byte oldTag, byte newTag)
    {
        byte[] wrapper = EncodeOctetString(content);
        int idx = Find(message, wrapper);
        if (idx < 0)
        {
            Console.WriteLine($"V5E003|WRAPPER|NOT_FOUND old=0x{oldTag:X2}");
            return message;
        }
        if (message[idx] != oldTag)
        {
            Console.WriteLine($"V5E003|WRAPPER|TAG_MISMATCH at={idx} got=0x{message[idx]:X2} want=0x{oldTag:X2}");
        }
        byte[] mutated = (byte[])message.Clone();
        mutated[idx] = newTag;
        Console.WriteLine($"V5E003|WRAPPER|at={idx} old=0x{oldTag:X2} new=0x{newTag:X2} occurrences={Count(message, wrapper)}");
        return mutated;
    }

    private static byte[] MutateValue(byte[] message, byte[] marker)
    {
        int idx = Find(message, marker);
        if (idx < 0)
        {
            Console.WriteLine("V5E003|MUTATE|MARKER_NOT_FOUND");
            return message;
        }
        byte[] mutated = (byte[])message.Clone();
        mutated[idx] ^= 0x01;
        Console.WriteLine($"V5E003|MUTATE|at={idx} occurrences={Count(message, marker)}");
        return mutated;
    }

    private static void RunDecodeFail(string label, byte[] message)
    {
        var cms = new SignedCms();
        try
        {
            cms.Decode(message);
            Console.WriteLine($"V5E003|{label}|DECODE=OK");
            Console.WriteLine($"V5E003|{label}|RESULT=FAIL_EXPECTED_DECODE_THROW");
        }
        catch (Exception e)
        {
            Console.WriteLine($"V5E003|{label}|DECODE=THROW:{e.GetType().Name}");
            Console.WriteLine($"V5E003|{label}|RESULT=PASS");
        }
    }

    private static void Run(string label, byte[] message, byte? expectedTag, bool expectCheckOk, bool? expectTstParse)
    {
        var cms = new SignedCms();
        try
        {
            cms.Decode(message);
        }
        catch (Exception e)
        {
            Console.WriteLine($"V5E003|{label}|DECODE=THROW:{e.GetType().Name}");
            Console.WriteLine($"V5E003|{label}|RESULT=FAIL");
            return;
        }

        bool checkOk = false;
        try
        {
            cms.CheckSignature(true);
            checkOk = true;
            Console.WriteLine($"V5E003|{label}|CHECK=OK");
        }
        catch (Exception e)
        {
            Console.WriteLine($"V5E003|{label}|CHECK=THROW:{e.GetType().Name}");
        }

        byte[] content = cms.ContentInfo.Content;
        Console.WriteLine($"V5E003|{label}|CONTENT_TYPE={cms.ContentInfo.ContentType.Value}");
        Console.WriteLine($"V5E003|{label}|CONTENT_LEN={content.Length}");

        bool tagOk = true;
        if (expectedTag.HasValue)
        {
            byte tag = content.Length > 0 ? content[0] : (byte)0;
            Console.WriteLine($"V5E003|{label}|CONTENT_TAG=0x{tag:X2}");
            tagOk = tag == expectedTag.Value;
        }

        bool tstOk = true;
        if (expectTstParse.HasValue)
        {
            bool parsed = false;
            try
            {
                parsed = Rfc3161TimestampTokenInfo.TryDecode(content, out _, out _);
            }
            catch (Exception e)
            {
                Console.WriteLine($"V5E003|{label}|TST_PARSE=THROW:{e.GetType().Name}");
            }
            Console.WriteLine($"V5E003|{label}|TST_PARSE={(parsed ? "TRUE" : "FALSE")}");
            tstOk = parsed == expectTstParse.Value;
        }

        bool pass = checkOk == expectCheckOk && tagOk && tstOk;
        Console.WriteLine($"V5E003|{label}|RESULT={(pass ? "PASS" : "FAIL")}");
    }

    private static int Find(byte[] haystack, byte[] needle)
    {
        return haystack.AsSpan().IndexOf(needle);
    }

    private static int Count(byte[] haystack, byte[] needle)
    {
        int count = 0;
        int pos = 0;
        while (pos <= haystack.Length - needle.Length)
        {
            int idx = haystack.AsSpan(pos).IndexOf(needle);
            if (idx < 0) break;
            count++;
            pos += idx + needle.Length;
        }
        return count;
    }
}
