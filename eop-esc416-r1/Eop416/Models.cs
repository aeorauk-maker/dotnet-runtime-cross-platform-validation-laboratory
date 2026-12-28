namespace Eop416;

internal sealed class Request
{
    public string? CallerSid { get; set; }
    public string? Op { get; set; }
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
}

internal sealed class BrokerConfig
{
    public string Guard { get; set; } = "combined";
    public string Pipe { get; set; } = "eop416";
    public string Root { get; set; } = @"C:\eop416";
    public string AllowedSuffix { get; set; } = "-1001";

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
