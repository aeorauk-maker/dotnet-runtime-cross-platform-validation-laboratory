using System.Buffers.Binary;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;

namespace H018;

internal sealed class ProbeCredential : IDisposable
{
    private const int UserPresentFlag = 1 << 0;
    private const int UserVerifiedFlag = 1 << 2;
    private readonly RSA _rsa = RSA.Create(2048);

    public byte[] CredentialId { get; } = RandomNumberGenerator.GetBytes(16);
    public byte[] PublicKey { get; }

    public ProbeCredential()
    {
        RSAParameters parameters = _rsa.ExportParameters(includePrivateParameters: false);
        var writer = new CborWriter(CborConformanceMode.Ctap2Canonical);
        writer.WriteStartMap(4);
        writer.WriteInt32(1);
        writer.WriteInt32(3);
        writer.WriteInt32(3);
        writer.WriteInt32(-257);
        writer.WriteInt32(-1);
        writer.WriteByteString(parameters.Modulus!);
        writer.WriteInt32(-2);
        writer.WriteByteString(parameters.Exponent!);
        writer.WriteEndMap();
        PublicKey = writer.Encode();
    }

    public UserPasskeyInfo ToPasskey()
        => new(
            CredentialId,
            PublicKey,
            DateTimeOffset.UtcNow,
            signCount: 0,
            transports: ["internal"],
            isUserVerified: true,
            isBackupEligible: false,
            isBackedUp: false,
            attestationObject: [],
            clientDataJson: [])
        {
            Name = "synthetic",
            Aaguid = new byte[16],
        };

    public string CreateAssertion(string challenge, string rpId, string origin, byte[]? signatureMutator = null)
    {
        byte[] clientDataJson = JsonSerializer.SerializeToUtf8Bytes(new
        {
            type = "webauthn.get",
            challenge,
            origin,
        });

        byte[] authData = new byte[37];
        SHA256.HashData(Encoding.UTF8.GetBytes(rpId)).CopyTo(authData, 0);
        authData[32] = UserPresentFlag | UserVerifiedFlag;
        BinaryPrimitives.WriteUInt32BigEndian(authData.AsSpan(33, 4), 0u);

        byte[] clientDataHash = SHA256.HashData(clientDataJson);
        byte[] signedData = [.. authData, .. clientDataHash];
        byte[] signature = _rsa.SignData(signedData, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        if (signatureMutator is not null)
        {
            signatureMutator.CopyTo(signature, signature.Length - signatureMutator.Length);
        }

        return JsonSerializer.Serialize(new
        {
            id = WebEncoders.Base64UrlEncode(CredentialId),
            type = "public-key",
            response = new
            {
                authenticatorData = WebEncoders.Base64UrlEncode(authData),
                clientDataJSON = WebEncoders.Base64UrlEncode(clientDataJson),
                signature = WebEncoders.Base64UrlEncode(signature),
            },
            clientExtensionResults = new { },
            authenticatorAttachment = "platform",
        });
    }

    public void Dispose() => _rsa.Dispose();
}
