namespace Eop416R3;

internal sealed class Request
{
    public string? CallerSid { get; set; }
    public string? Op { get; set; }
    public string? PayloadPath { get; set; }
    public string? ExePath { get; set; }
    public string? SvcName { get; set; }
}

internal sealed class Response
{
    public bool Ok { get; set; }
    public string? Reason { get; set; }
    public string? Guard { get; set; }
    public string? Role { get; set; }
    public string? ResolvedSid { get; set; }
    public bool Nul { get; set; }
    public int CallerLength { get; set; }
    public string? Value { get; set; }
    public string? Detail { get; set; }
    public string? ClientName { get; set; }
    public string? ClientSid { get; set; }
    public string? BrokerName { get; set; }
    public string? BrokerRuntime { get; set; }
    public bool BrokerIsSystem { get; set; }
    public string[]? AceIdentities { get; set; }
    public bool? Persistence { get; set; }
    public string? ServiceStatus { get; set; }
    public string? ServiceName { get; set; }
    public string? ProofText { get; set; }
    public int MarkerLines { get; set; }
    public string[]? Rights { get; set; }
}

internal sealed class BrokerConfig
{
    public string Guard { get; set; } = "combined";
    public string Pipe { get; set; } = "eop416r3";
    public string Root { get; set; } = @"C:\eop416r3";
    public string AllowedSuffix { get; set; } = "-1003";
    public string[] DenySids { get; set; } = Array.Empty<string>();
    public string? MachineAdminSid { get; set; }
    public string? MachineDomainPrefix { get; set; }
    public string Train { get; set; } = "11";

    public static BrokerConfig Load(string path)
    {
        try
        {
            string json = File.ReadAllText(path);
            return System.Text.Json.JsonSerializer.Deserialize<BrokerConfig>(json,
                new System.Text.Json.JsonSerializerOptions { PropertyNamingPolicy = System.Text.Json.JsonNamingPolicy.CamelCase })
                ?? new BrokerConfig();
        }
        catch
        {
            return new BrokerConfig();
        }
    }
}
