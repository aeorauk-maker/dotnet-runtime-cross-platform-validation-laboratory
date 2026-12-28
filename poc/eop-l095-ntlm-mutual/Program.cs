using System.Net;
using System.Net.Security;

namespace EopL095NtlmMutual;

public static class Program
{
    public static int Main()
    {
        int trials = int.Parse(Environment.GetEnvironmentVariable("EOP_TRIALS") ?? "1");
        var credential = new NetworkCredential("rightusername", "rightpassword");

        for (int trial = 1; trial <= trials; trial++)
        {
            try
            {
                using var server = new FakeNtlmServer(credential);
                using var client = new NegotiateAuthentication(
                    new NegotiateAuthenticationClientOptions
                    {
                        Package = "NTLM",
                        Credential = credential,
                        TargetName = "HTTP/foo",
                        RequiredProtectionLevel = ProtectionLevel.EncryptAndSign,
                        RequireMutualAuthentication = true,
                    });

                byte[]? negotiateBlob = client.GetOutgoingBlob((byte[]?)null, out NegotiateAuthenticationStatusCode status1);
                byte[]? challengeBlob = negotiateBlob is null ? null : server.GetOutgoingBlob(negotiateBlob);
                NegotiateAuthenticationStatusCode status2 = default;
                byte[]? authenticateBlob = challengeBlob is null ? null : client.GetOutgoingBlob(challengeBlob, out status2);

                // Mirrors WCF SpnegoTokenProvider.ValidateSspiNegotiation:
                // completes only if IsValidContext and the required server authentication flag is true.
                bool wcfStyleGateAccepted =
                    status2 == NegotiateAuthenticationStatusCode.Completed &&
                    client.IsAuthenticated &&
                    client.IsMutuallyAuthenticated;

                Console.WriteLine(
                    $"TRIAL={trial} RUNTIME={Environment.Version} OS={Environment.OSVersion.VersionString} " +
                    $"STATUS1={status1} STATUS2={status2} IS_AUTHENTICATED={client.IsAuthenticated} " +
                    $"IS_MUTUALLY_AUTHENTICATED={client.IsMutuallyAuthenticated} PACKAGE={client.Package} " +
                    $"AUTH_LEN={authenticateBlob?.Length ?? 0} WCF_STYLE_GATE_ACCEPTED={wcfStyleGateAccepted}");
            }
            catch (Exception exception)
            {
                Console.WriteLine($"TRIAL={trial} RUNTIME={Environment.Version} EXCEPTION={exception.GetType().FullName}: {exception.Message}");
                return 2;
            }
        }

        return 0;
    }
}
