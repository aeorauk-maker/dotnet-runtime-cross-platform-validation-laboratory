using System.Buffers.Binary;
using System.Buffers.Text;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

public sealed class SoftwareAuthenticator
{
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    public byte[] CredentialId { get; } = RandomNumberGenerator.GetBytes(16);

    private byte[] CosePublicKey()
    {
        var p = _key.ExportParameters(false);
        var w = new CborWriter(CborConformanceMode.Ctap2Canonical);
        w.WriteStartMap(5);
        w.WriteInt32(1); w.WriteInt32(2);              // kty: EC2
        w.WriteInt32(3); w.WriteInt32(-7);             // alg: ES256
        w.WriteInt32(-1); w.WriteInt32(1);             // crv: P-256
        w.WriteInt32(-2); w.WriteByteString(p.Q.X!);
        w.WriteInt32(-3); w.WriteByteString(p.Q.Y!);
        w.WriteEndMap();
        return w.Encode();
    }

    private static string B64u(ReadOnlySpan<byte> b) => Base64Url.EncodeToString(b);

    private static byte[] AuthData(string rpId, byte flags, uint signCount, byte[]? attested)
    {
        var rpHash = SHA256.HashData(Encoding.UTF8.GetBytes(rpId));
        var len = 32 + 1 + 4 + (attested?.Length ?? 0);
        var buf = new byte[len];
        rpHash.CopyTo(buf, 0);
        buf[32] = flags;
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(33, 4), signCount);
        attested?.CopyTo(buf, 37);
        return buf;
    }

    public string BuildAttestation(string challengeB64u, string rpId, string origin)
    {
        var clientData = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["type"] = "webauthn.create",
            ["challenge"] = challengeB64u,
            ["origin"] = origin,
            ["crossOrigin"] = false,
        }));
        var attested = new List<byte>();
        attested.AddRange(new byte[16]); // aaguid
        attested.AddRange(new byte[] { (byte)(CredentialId.Length >> 8), (byte)(CredentialId.Length & 0xff) });
        attested.AddRange(CredentialId);
        attested.AddRange(CosePublicKey());
        var authData = AuthData(rpId, 0x45 /*UP|UV|AT*/, 0, attested.ToArray());
        var w = new CborWriter(CborConformanceMode.Ctap2Canonical);
        w.WriteStartMap(3);
        w.WriteTextString("fmt"); w.WriteTextString("none");
        w.WriteTextString("attStmt"); w.WriteStartMap(0); w.WriteEndMap();
        w.WriteTextString("authData"); w.WriteByteString(authData);
        w.WriteEndMap();
        var credential = new Dictionary<string, object?>
        {
            ["id"] = B64u(CredentialId),
            ["type"] = "public-key",
            ["clientExtensionResults"] = new Dictionary<string, object?>(),
            ["authenticatorAttachment"] = "platform",
            ["response"] = new Dictionary<string, object?>
            {
                ["clientDataJSON"] = B64u(clientData),
                ["attestationObject"] = B64u(w.Encode()),
            },
        };
        return JsonSerializer.Serialize(credential);
    }

    public string BuildAssertion(string challengeB64u, string rpId, string origin, bool crossOrigin, string userHandle, uint signCount = 1)
    {
        var clientData = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["type"] = "webauthn.get",
            ["challenge"] = challengeB64u,
            ["origin"] = origin,
            ["crossOrigin"] = crossOrigin,
        }));
        var authData = AuthData(rpId, 0x05 /*UP|UV*/, signCount, null);
        var signed = new byte[authData.Length + 32];
        authData.CopyTo(signed, 0);
        SHA256.HashData(clientData).CopyTo(signed, authData.Length);
        var signature = _key.SignData(signed, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        var credential = new Dictionary<string, object?>
        {
            ["id"] = B64u(CredentialId),
            ["type"] = "public-key",
            ["clientExtensionResults"] = new Dictionary<string, object?>(),
            ["authenticatorAttachment"] = "platform",
            ["response"] = new Dictionary<string, object?>
            {
                ["authenticatorData"] = B64u(authData),
                ["clientDataJSON"] = B64u(clientData),
                ["signature"] = B64u(signature),
                ["userHandle"] = B64u(Encoding.UTF8.GetBytes(userHandle)),
            },
        };
        return JsonSerializer.Serialize(credential);
    }
}
