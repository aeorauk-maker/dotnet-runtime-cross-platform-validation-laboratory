// V4-H050 inert synthetic NRBF boundary probe.
// All payloads are hand-built, synthetic, in-memory NRBF bytes. No external target,
// no credentials, no customer data, no production system.

using System.Diagnostics;
using System.Formats.Nrbf;
using System.IO;
using System.Reflection;
using System.Runtime.Serialization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

internal static class Probe
{
    private const byte RecHeader = (byte)SerializationRecordType.SerializedStreamHeader;
    private const byte RecString = (byte)SerializationRecordType.BinaryObjectString;
    private const byte RecBinaryArray = (byte)SerializationRecordType.BinaryArray;
    private const byte RecMemberReference = (byte)SerializationRecordType.MemberReference;
    private const byte RecMessageEnd = (byte)SerializationRecordType.MessageEnd;
    private const byte RecBinaryLibrary = (byte)SerializationRecordType.BinaryLibrary;
    private const byte RecClassWithMembersAndTypes = (byte)SerializationRecordType.ClassWithMembersAndTypes;

    private const byte BinaryArrayRectangular = 2;
    private const byte BinaryTypePrimitive = 0;
    private const byte BinaryTypeObject = 2;
    private const byte BinaryTypeClass = 4;
    private const byte PrimitiveByte = 2;

    private const int AllocationThreshold = 4 * 1024 * 1024; // 4 MiB: way below a multi-GB preallocation.

    private static int _pass;
    private static int _fail;

    private static int Main()
    {
        Console.WriteLine($"RUNTIME|{RuntimeInformation.FrameworkDescription}|{RuntimeInformation.OSDescription}|{RuntimeInformation.ProcessArchitecture}");

        Assembly nrbfAssembly = typeof(NrbfDecoder).Assembly;
        string location = nrbfAssembly.Location;
        string sha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(location))).ToLowerInvariant();
        Console.WriteLine($"PACKAGE|assembly={nrbfAssembly.GetName().Name}|version={nrbfAssembly.GetName().Version}|fileVersion={FileVersionInfo.GetVersionInfo(location).FileVersion}|location={location}|sha256={sha}");
#if NET11_0
        Console.WriteLine("TRAIN|net11.0|expected-package=System.Formats.Nrbf 11.0.1");
#elif NET10_0
        Console.WriteLine("TRAIN|net10.0|expected-package=System.Formats.Nrbf 10.0.16");
#else
        Console.WriteLine("TRAIN|other");
#endif
        Console.WriteLine($"HEADER|startsWithPayloadHeader(valid)={NrbfDecoder.StartsWithPayloadHeader(MakeHeader(1).ToArray())}");

        RunSuccessArm("benign-string", () =>
        {
            using MemoryStream ms = StringPayload("hello");
            SerializationRecord record = NrbfDecoder.Decode(ms);
            if (record is not PrimitiveTypeRecord<string> str || str.Value != "hello")
            {
                return $"unexpected-record={record.RecordType}:{record.GetType().Name}";
            }
            return null;
        });

        RunSuccessArm("benign-rect-2x3-byte-array", () =>
        {
            using MemoryStream ms = RectArrayPayload(new[] { 2, 3 }, new byte[] { 1, 2, 3, 4, 5, 6 });
            SerializationRecord record = NrbfDecoder.Decode(ms);
            if (record is not ArrayRecord array || array.Rank != 2 ||
                array.Lengths.Length != 2 || array.Lengths[0] != 2 || array.Lengths[1] != 3)
            {
                return $"unexpected-array-rank={((record as ArrayRecord)?.Rank.ToString() ?? "n/a")}";
            }
            Array result = array.GetArray(typeof(byte[,]));
            byte[,] bytes = (byte[,])result;
            for (int i = 0; i < 2; i++)
            {
                for (int j = 0; j < 3; j++)
                {
                    if (bytes[i, j] != (byte)(i * 3 + j + 1))
                    {
                        return $"unexpected-value[{i},{j}]={bytes[i, j]}";
                    }
                }
            }
            return null;
        });

        RunSuccessArm("benign-cycle-class", () =>
        {
            using MemoryStream ms = CyclicClassPayload();
            ClassRecord record = NrbfDecoder.DecodeClassRecord(ms);
            if (!ReferenceEquals(record, record.GetSerializationRecord("Self")))
            {
                return "cycle-member-not-same-record";
            }
            return null;
        });

        RunSuccessArm("benign-deep-10000-classes", () =>
        {
            using MemoryStream ms = DeepClassesPayload(10_000);
            SerializationRecord record = NrbfDecoder.Decode(ms);
            if (record.RecordType != SerializationRecordType.ClassWithMembersAndTypes)
            {
                return $"unexpected-root={record.RecordType}";
            }
            return null;
        });

        RunRejectArm("reject-rank-33", () =>
        {
            using MemoryStream ms = HeaderThen(w =>
            {
                w.Write(RecBinaryArray);
                w.Write(1);
                w.Write(BinaryArrayRectangular);
                w.Write(33);
            });
            NrbfDecoder.Decode(ms);
        });

        RunRejectArm("reject-product-over-maxarraylength", () =>
        {
            using MemoryStream ms = RectArrayPayloadNoValues(new[] { 100_000, 100_000 });
            NrbfDecoder.Decode(ms);
        });

        RunRejectArm("reject-negative-dimension", () =>
        {
            using MemoryStream ms = RectArrayPayloadNoValues(new[] { -1, 1 });
            NrbfDecoder.Decode(ms);
        });

        RunRejectArm("reject-huge-rect-no-data", () =>
        {
            // 50,000 * 40,000 = 2,000,000,000 elements, just under Array.MaxLength (2,147,483,591),
            // with only 1 KiB of payload. Must be rejected without preallocating multi-GB.
            using MemoryStream ms = RectArrayPayloadNoValues(new[] { 50_000, 40_000 }, trailingBytes: 1024);
            NrbfDecoder.Decode(ms);
        });

        RunRejectArm("reject-huge-rect-nonseekable", () =>
        {
            using MemoryStream backing = RectArrayPayloadNoValues(new[] { 50_000, 40_000 }, trailingBytes: 1024);
            using NonSeekableStream nonSeekable = new(backing);
            NrbfDecoder.Decode(nonSeekable);
        });

        RunRejectArm("reject-huge-string-length", () =>
        {
            using MemoryStream ms = HugeStringPayload(2_000_000_000, trailingBytes: 1024);
            NrbfDecoder.Decode(ms);
        });

        Console.WriteLine($"PROBE_SUMMARY pass={_pass} fail={_fail}");
        Console.WriteLine(_fail == 0 ? "PROBE_VERDICT=GUARD_HOLDS" : "PROBE_VERDICT=GUARD_BROKEN");
        return _fail == 0 ? 0 : 2;
    }

    private static void RunSuccessArm(string name, Func<string?> arm)
    {
        try
        {
            long before = GetAllocated();
            string? problem = arm();
            long delta = GetAllocated() - before;
            if (problem is null)
            {
                _pass++;
                Console.WriteLine($"ARM|{name}|result=PASS|allocated_delta={delta}");
            }
            else
            {
                _fail++;
                Console.WriteLine($"ARM|{name}|result=FAIL|reason={problem}|allocated_delta={delta}");
            }
        }
        catch (Exception ex)
        {
            _fail++;
            Console.WriteLine($"ARM|{name}|result=FAIL|reason=unexpected-exception:{ex.GetType().Name}:{ex.Message}");
        }
    }

    private static void RunRejectArm(string name, Action arm)
    {
        long before = GetAllocated();
        try
        {
            arm();
            long delta = GetAllocated() - before;
            _fail++;
            Console.WriteLine($"ARM|{name}|result=FAIL|reason=UNEXPECTED_SUCCESS|allocated_delta={delta}");
        }
        catch (Exception ex) when (ex is EndOfStreamException or SerializationException or IOException or NotSupportedException or DecoderFallbackException)
        {
            long delta = GetAllocated() - before;
            if (delta > AllocationThreshold)
            {
                _fail++;
                Console.WriteLine($"ARM|{name}|result=FAIL|reason=EXCESSIVE_ALLOCATION|exception={ex.GetType().Name}|allocated_delta={delta}");
            }
            else
            {
                _pass++;
                Console.WriteLine($"ARM|{name}|result=PASS|exception={ex.GetType().Name}|allocated_delta={delta}");
            }
        }
        catch (Exception ex)
        {
            long delta = GetAllocated() - before;
            _fail++;
            Console.WriteLine($"ARM|{name}|result=FAIL|reason=UNEXPECTED_EXCEPTION|exception={ex.GetType().Name}:{ex.Message}|allocated_delta={delta}");
        }
    }

    private static long GetAllocated()
    {
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        return GC.GetAllocatedBytesForCurrentThread();
    }

    private static MemoryStream HeaderThen(Action<BinaryWriter> writeRecords)
    {
        MemoryStream ms = new();
        BinaryWriter w = new(ms, Encoding.UTF8, leaveOpen: true);
        WriteHeader(w);
        writeRecords(w);
        w.Flush();
        ms.Position = 0;
        return ms;
    }

    private static MemoryStream StringPayload(string value)
    {
        return HeaderThen(w =>
        {
            w.Write(RecString);
            w.Write(1);
            w.Write(value);
            w.Write(RecMessageEnd);
        });
    }

    private static MemoryStream RectArrayPayload(int[] lengths, byte[] values)
    {
        MemoryStream ms = RectArrayPayloadNoValues(lengths, trailingBytes: 0, writeValues: values);
        return ms;
    }

    private static MemoryStream RectArrayPayloadNoValues(int[] lengths, int trailingBytes = 0, byte[]? writeValues = null)
    {
        return HeaderThen(w =>
        {
            w.Write(RecBinaryArray);
            w.Write(1);
            w.Write(BinaryArrayRectangular);
            w.Write(lengths.Length);
            foreach (int length in lengths)
            {
                w.Write(length);
            }
            w.Write(BinaryTypePrimitive);
            w.Write(PrimitiveByte);
            if (writeValues is not null)
            {
                w.Write(writeValues);
                w.Write(RecMessageEnd);
            }
            else if (trailingBytes > 0)
            {
                w.Write(new byte[trailingBytes]);
            }
        });
    }

    private static MemoryStream CyclicClassPayload()
    {
        return HeaderThen(w =>
        {
            w.Write(RecBinaryLibrary);
            w.Write(100);
            w.Write("SyntheticLibrary");

            w.Write(RecClassWithMembersAndTypes);
            w.Write(1); // object id (root)
            w.Write("Cycle");
            w.Write(1); // one member
            w.Write("Self");
            w.Write(BinaryTypeObject);
            w.Write(100); // library id of this class record

            w.Write(RecMemberReference);
            w.Write(1); // references the class above

            w.Write(RecMessageEnd);
        });
    }

    private static MemoryStream DeepClassesPayload(int count)
    {
        int libraryId = count + 1;
        return HeaderThen(w =>
        {
            w.Write(RecBinaryLibrary);
            w.Write(libraryId);
            w.Write("SyntheticLibrary");

            for (int i = 1; i <= count; i++)
            {
                bool isLast = i == count;
                w.Write(RecClassWithMembersAndTypes);
                w.Write(i);
                w.Write($"Class{i}");
                w.Write(isLast ? 0 : 1);
                if (!isLast)
                {
                    w.Write("memberName");
                    w.Write(BinaryTypeClass);
                    w.Write($"Class{i + 1}");
                    w.Write(libraryId);
                }
                w.Write(libraryId);
            }

            w.Write(RecMessageEnd);
        });
    }

    private static MemoryStream HugeStringPayload(int claimedLength, int trailingBytes)
    {
        return HeaderThen(w =>
        {
            w.Write(RecString);
            w.Write(1);
            Write7BitEncodedInt(w, claimedLength);
            w.Write(new byte[trailingBytes]);
        });
    }

    private static MemoryStream MakeHeader(int rootId)
    {
        MemoryStream ms = new();
        BinaryWriter w = new(ms, Encoding.UTF8, leaveOpen: true);
        WriteHeader(w, rootId);
        w.Flush();
        ms.Position = 0;
        return ms;
    }

    private static void WriteHeader(BinaryWriter w, int rootId = 1)
    {
        w.Write(RecHeader);
        w.Write(rootId);
        w.Write(1); // header id
        w.Write(1); // major
        w.Write(0); // minor
    }

    private static void Write7BitEncodedInt(BinaryWriter w, int value)
    {
        uint v = (uint)value;
        while (v >= 0x80)
        {
            w.Write((byte)(v | 0x80));
            v >>= 7;
        }
        w.Write((byte)v);
    }

    private sealed class NonSeekableStream(Stream inner) : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);
        public override int Read(Span<byte> buffer) => inner.Read(buffer);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
