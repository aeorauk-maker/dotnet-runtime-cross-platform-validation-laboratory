using System;
using System.Data;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Data.SqlClient;

internal static class Program
{
    private const string AliceCache = "FILE:/tmp/c20/cc_alice";
    private const string BobCache = "FILE:/tmp/c20/cc_bob";

    private static string Env(string name, string fallback) =>
        Environment.GetEnvironmentVariable(name) is { Length: > 0 } value ? value : fallback;

    private static void SetCcache(string mode)
    {
        Environment.SetEnvironmentVariable("KRB5CCNAME", mode == "bob" ? BobCache : AliceCache);
    }

    private static string CcacheName() => Environment.GetEnvironmentVariable("KRB5CCNAME") ?? "(unset)";

    private static string Sha256(string path)
    {
        using FileStream stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
    }

    private static int Main()
    {
        string runId = Env("C20_RUN_ID", "local");
        string mode = Env("C20_MODE", "switch_on_v1");
        string server = Env("C20_SERVER", "sql.example.local,1433");
        bool v2 = mode.EndsWith("_v2", StringComparison.Ordinal) || Env("C20_POOL_V2", "false") == "true";
        bool pooling = !mode.Contains("_off_", StringComparison.Ordinal);

        AppContext.SetSwitch("Switch.Microsoft.Data.SqlClient.UseConnectionPoolV2", v2);

        Assembly sqlClientAssembly = typeof(SqlConnection).Assembly;
        string informational = sqlClientAssembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "(none)";
        Console.WriteLine(
            $"C20_BITS run={runId} sqlclient_version={sqlClientAssembly.GetName().Version} " +
            $"sqlclient_informational={informational} sqlclient_sha256={Sha256(sqlClientAssembly.Location)} " +
            $"runtime={RuntimeInformation.FrameworkDescription} environment_version={Environment.Version} " +
            $"os={RuntimeInformation.OSDescription} arch={RuntimeInformation.ProcessArchitecture} " +
            $"user={Environment.UserName} domain={Environment.UserDomainName} " +
            $"pool_v2={v2} pooling={pooling} mode={mode}");

        string connectionString =
            $"Server={server};Initial Catalog=c20db;Integrated Security=true;Encrypt=false;" +
            $"TrustServerCertificate=true;Pooling={(pooling ? "true" : "false")};Min Pool Size=1;Max Pool Size=1;" +
            $"Application Name=C20-H38;Connect Timeout=20";

        bool startBob = mode.StartsWith("single_bob", StringComparison.Ordinal);
        SetCcache(startBob ? "bob" : "alice");
        Console.WriteLine($"C20_ARM_BEGIN run={runId} arm={mode} ccache={CcacheName()}");

        SqlConnection? first = null;
        try
        {
            first = new SqlConnection(connectionString);
            first.Open();
            Report(runId, mode, "open1", first);

            if (mode.StartsWith("single_", StringComparison.Ordinal))
            {
                first.Close();
                return 0;
            }

            // Close the first physical connection into the pool while ccache A is active.
            first.Close();
            first.Dispose();
            first = null;

            if (!mode.StartsWith("same_alice", StringComparison.Ordinal))
            {
                // The process now selects a different default Kerberos credential cache.
                SetCcache("bob");
            }
            else
            {
                SetCcache("alice");
            }

            if (mode.StartsWith("switch_clear", StringComparison.Ordinal))
            {
                SqlConnection.ClearAllPools();
                Console.WriteLine($"C20_ACTION run={runId} arm={mode} action=ClearAllPools next_ccache={CcacheName()}");
            }

            SqlConnection second = new SqlConnection(connectionString);
            second.Open();
            Report(runId, mode, "open2", second);
            second.Close();
            second.Dispose();
            return 0;
        }
        catch (SqlException ex)
        {
            Console.WriteLine(
                $"C20_SQL_ERROR run={runId} arm={mode} ccache={CcacheName()} number={ex.Number} " +
                $"state={ex.State} class={ex.Class} message=\"{ex.Message.Replace('"', '\'').Replace('\n', ' ')}\"");
            return 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine(
                $"C20_UNEXPECTED_ERROR run={runId} arm={mode} ccache={CcacheName()} " +
                $"type={ex.GetType().FullName} message=\"{ex.Message.Replace('"', '\'').Replace('\n', ' ')}\"");
            return 2;
        }
        finally
        {
            first?.Dispose();
        }
    }

    private static void Report(string runId, string mode, string stage, SqlConnection connection)
    {
        string login = "(query failed)";
        string original = "(query failed)";
        string database = "(query failed)";
        string auth = "(query failed)";
        string spid = "(query failed)";

        try
        {
            using SqlCommand identity = new SqlCommand(
                "SELECT SUSER_SNAME(), ORIGINAL_LOGIN(), DB_NAME(), " +
                "(SELECT auth_scheme FROM sys.dm_exec_connections WHERE session_id = @@SPID), @@SPID",
                connection);
            using SqlDataReader reader = identity.ExecuteReader();
            if (reader.Read())
            {
                login = reader.IsDBNull(0) ? "(null)" : reader.GetString(0);
                original = reader.IsDBNull(1) ? "(null)" : reader.GetString(1);
                database = reader.IsDBNull(2) ? "(null)" : reader.GetString(2);
                auth = reader.IsDBNull(3) ? "(null)" : reader.GetString(3);
                spid = reader.GetInt16(4).ToString();
            }
        }
        catch (SqlException ex)
        {
            Console.WriteLine(
                $"C20_IDENTITY_ERROR run={runId} arm={mode} stage={stage} ccache={CcacheName()} " +
                $"number={ex.Number} message=\"{ex.Message.Replace('"', '\'').Replace('\n', ' ')}\"");
        }

        string secretResult;
        try
        {
            using SqlCommand secret = new SqlCommand(
                "SELECT TOP (1) [value] FROM dbo.c20_secret", connection);
            object? value = secret.ExecuteScalar();
            secretResult = value is null ? "NULL" : $"READ:{value}";
        }
        catch (SqlException ex)
        {
            secretResult = $"DENIED:number={ex.Number}";
        }

        Console.WriteLine(
            $"C20_ARM_RESULT run={runId} arm={mode} stage={stage} ccache={CcacheName()} " +
            $"login=\"{login}\" original_login=\"{original}\" database=\"{database}\" " +
            $"auth_scheme=\"{auth}\" spid={spid} secret={secretResult}");
    }
}
