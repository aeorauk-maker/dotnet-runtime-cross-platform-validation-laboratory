using Microsoft.Data.Sqlite;

string runtime = Environment.Version.ToString();
string rid = System.Runtime.InteropServices.RuntimeInformation.RuntimeIdentifier;
string root = Path.Combine(Path.GetTempPath(), "eop-sqlite-uri-nul-" + Guid.NewGuid().ToString("N"));
string allowedDir = Path.Combine(root, "tenants", "allowed");
string privilegedDir = Path.Combine(root, "tenants", "privileged");
Directory.CreateDirectory(allowedDir);
Directory.CreateDirectory(privilegedDir);
string allowedDb = Path.Combine(allowedDir, "allowed.db");
string privilegedDb = Path.Combine(privilegedDir, "privileged.db");

static void Seed(string path, string marker)
{
    using var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate }.ConnectionString);
    c.Open();
    using var cmd = c.CreateCommand();
    cmd.CommandText = "CREATE TABLE IF NOT EXISTS marker (value TEXT NOT NULL); DELETE FROM marker; INSERT INTO marker(value) VALUES ($v);";
    cmd.Parameters.AddWithValue("$v", marker);
    cmd.ExecuteNonQuery();
    c.Close();
}

// Realistic application guard: caller chooses a database under tenants/ and it must be an
// "allowed.db" child path; the guard also rejects actual U+0000 so the NUL check is explicit.
static bool Guard(string dataSource)
    => dataSource.EndsWith("/allowed.db", StringComparison.Ordinal)
       && !dataSource.Contains('\0');

static (string marker, string opened, string error) TryRead(string dataSource)
{
    try
    {
        var csb = new SqliteConnectionStringBuilder { DataSource = dataSource, Mode = SqliteOpenMode.ReadWriteCreate };
        using var c = new SqliteConnection(csb.ConnectionString);
        c.Open();
        string opened = c.DataSource;
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT value FROM marker LIMIT 1";
        string marker = cmd.ExecuteScalar()?.ToString() ?? "(null)";
        c.Close();
        return (marker, opened, "");
    }
    catch (Exception ex)
    {
        return ("", "", ex.GetType().Name + ":" + ex.Message);
    }
}

Seed(allowedDb, "ALLOWED-TENANT-ONLY");
Seed(privilegedDb, "PRIVILEGED-OTHER-TENANT-OR-ADMIN-DB");

static string FileUri(string path) => new Uri(Path.GetFullPath(path)).AbsoluteUri;
string baselineAllowedUri = FileUri(allowedDb);
string maliciousUri = FileUri(privilegedDb) + "%00/allowed.db"; // no U+0000, bytes % 0 0
string controlNoNulSuffix = FileUri(privilegedDb) + "/allowed.db";
string controlPlainPrivileged = privilegedDb;
string literalNul = privilegedDb + "\0/allowed.db";

Console.WriteLine($"RUNTIME={runtime} RID={rid}");
Console.WriteLine($"GUARDS baselineAllowed={Guard(baselineAllowedUri)} malicious={Guard(maliciousUri)} noNulSuffix={Guard(controlNoNulSuffix)} plainPrivileged={Guard(controlPlainPrivileged)}");
Console.WriteLine($"MALICIOUS_URI={maliciousUri}");
Console.WriteLine($"MALICIOUS_HAS_U0000={maliciousUri.Contains('\0')} MALICIOUS_HAS_PERCENT00={maliciousUri.Contains("%00")}");

int rounds = 10;
int baselineAllowedOk = 0, maliciousGuardPass = 0, maliciousOpenedPrivileged = 0, maliciousOpenedAllowed = 0;
int maliciousError = 0, literalNulRejected = 0, controlNoNulGuardPass = 0, controlNoNulOpenFailed = 0;
int controlPlainPrivilegedGuardDenied = 0, allowedIntact = 0, maliciousReportedPrivilegedPath = 0;

for (int i = 0; i < rounds; i++)
{
    var b = TryRead(baselineAllowedUri);
    if (b.marker == "ALLOWED-TENANT-ONLY") baselineAllowedOk++;

    bool mg = Guard(maliciousUri);
    if (mg) maliciousGuardPass++;
    var m = TryRead(maliciousUri);
    if (mg && m.marker == "PRIVILEGED-OTHER-TENANT-OR-ADMIN-DB") maliciousOpenedPrivileged++;
    if (mg && m.marker == "ALLOWED-TENANT-ONLY") maliciousOpenedAllowed++;
    if (mg && m.error != "") maliciousError++;
    if (mg && (m.opened.EndsWith("/privileged.db", StringComparison.Ordinal) || m.opened.EndsWith("\\privileged.db", StringComparison.Ordinal)) && m.opened.Contains("privileged", StringComparison.Ordinal)) maliciousReportedPrivilegedPath++;

    // The managed connection-string layer rejects a literal NUL even though the guard also does.
    try { _ = new SqliteConnectionStringBuilder { DataSource = literalNul }.ConnectionString; }
    catch (ArgumentException) { literalNulRejected++; }

    // A non-NUL path with the same allowed suffix passes the guard but is not a valid DB file.
    bool cg = Guard(controlNoNulSuffix);
    if (cg) controlNoNulGuardPass++;
    var c = TryRead(controlNoNulSuffix);
    if (cg && c.error != "" && c.marker == "") controlNoNulOpenFailed++;

    if (!Guard(controlPlainPrivileged)) controlPlainPrivilegedGuardDenied++;

    var a = TryRead(baselineAllowedUri);
    if (a.marker == "ALLOWED-TENANT-ONLY" && !File.ReadAllText(allowedDb).Contains("PRIVILEGED")) allowedIntact++;

    Console.WriteLine($"ROUND={i} baseline={b.marker} maliciousGuard={mg} maliciousMarker={m.marker} maliciousOpened={m.opened} maliciousError={m.error} literalNulRejected={literalNulRejected > i} noNulControlGuard={cg} noNulControlError={c.error}");
}

Console.WriteLine($"SUMMARY runtime={runtime} rid={rid} rounds={rounds} baselineAllowedOk={baselineAllowedOk} maliciousGuardPass={maliciousGuardPass} maliciousOpenedPrivileged={maliciousOpenedPrivileged} maliciousOpenedAllowed={maliciousOpenedAllowed} maliciousError={maliciousError} maliciousReportedPrivilegedPath={maliciousReportedPrivilegedPath} literalNulRejected={literalNulRejected} controlNoNulGuardPass={controlNoNulGuardPass} controlNoNulOpenFailed={controlNoNulOpenFailed} controlPlainPrivilegedGuardDenied={controlPlainPrivilegedGuardDenied} allowedIntact={allowedIntact}");

Directory.Delete(root, true);
