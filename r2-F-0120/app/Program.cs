// Stock webapiaot host. The only application code of interest is class Note: a new note publishes itself as the
// newest one on the board from its constructor. No unsafe code, no reflection, no setting.
using System.Text.Json.Serialization;
var builder = WebApplication.CreateSlimBuilder(args);
builder.Services.ConfigureHttpJsonOptions(o => o.SerializerOptions.TypeInfoResolverChain.Insert(0, AppJson.Default));
builder.Logging.ClearProviders();
var app = builder.Build();
app.MapPost("/notes", (NewNote n) => { new Note(Board.Root, n.User, n.Text); return "ok"; });
app.MapGet("/newest", () => Board.Root.Newest is { } n ? new NewNote(n.User!, n.Text!) : new NewNote("", ""));
app.MapPost("/upload", async (HttpRequest r) => { var ms = new MemoryStream(); await r.Body.CopyToAsync(ms); return Files.Keep(ms.ToArray()).ToString(); });
app.MapPost("/private", (NewNote n) => { Vault.Put(n); return "stored"; });   // never handed out by any endpoint
app.MapGet("/mode", () => System.Runtime.CompilerServices.RuntimeFeature.IsDynamicCodeSupported ? "jit" : "aot");
app.Run();

static class Board { public static readonly Note Root = new Note(null, null, null); }
static class Vault { static readonly Dictionary<string, NewNote> s = new(); public static void Put(NewNote n) { lock (s) s[n.User] = n; } }
static class Files { static readonly Queue<byte[]> s = new(); public static int Keep(byte[] b) { lock (s) { s.Enqueue(b); if (s.Count > 4000) s.Dequeue(); return s.Count; } } }

sealed class Note
{
    public Note? Newest; public readonly Note? Previous; public readonly string? User, Text;
    public Note(Note? board, string? user, string? text)
    {
        User = user; Text = text;
        if (board != null)
#if CTL
            Previous = Publish(board);
#else
            Previous = Interlocked.Exchange(ref board.Newest, this);
#endif
    }
#if CTL
    Note? Publish(Note board) => Interlocked.Exchange(ref board.Newest, this);
#endif
}
record NewNote(string User, string Text);
[JsonSerializable(typeof(NewNote))] partial class AppJson : JsonSerializerContext;
