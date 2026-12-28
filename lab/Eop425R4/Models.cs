namespace Eop425R4;

internal sealed class ClientOutput
{
    public string Tag { get; set; } = "";
    public string Mode { get; set; } = "";
    public string User { get; set; } = "";
    public string Sid { get; set; } = "";
    public bool IsAdmin { get; set; }
    public bool IsSystem { get; set; }
    public Dictionary<string, string> Scalar { get; set; } = new();
    public Dictionary<string, int> Counts { get; set; } = new();
    public List<ItemResult> Items { get; set; } = new();
}

internal sealed class ItemResult
{
    public string Key { get; set; } = "";
    public int Index { get; set; }
    public Dictionary<string, string> Fields { get; set; } = new();
    public Dictionary<string, string> Blobs { get; set; } = new();
}

internal sealed class Summary
{
    public string Tag { get; set; } = "";
    public string Guid { get; set; } = "";
    public string Runtime { get; set; } = "";
    public string User { get; set; } = "";
    public string RunAtUtc { get; set; } = "";
    public Dictionary<string, int> Counts { get; set; } = new();
    public Dictionary<string, bool> Flags { get; set; } = new();
    public Dictionary<string, string> Notes { get; set; } = new();
    public List<string> Failures { get; set; } = new();
}
