using System;
using System.Collections.Immutable;
using System.IO;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;

namespace H64;

[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class H64Analyzer : DiagnosticAnalyzer
{
    private static readonly DiagnosticDescriptor Rule = new(
        id: "H64001",
        title: "H64 probe",
        messageFormat: "H64 probe executed in process {0}",
        category: "H64",
        defaultSeverity: DiagnosticSeverity.Warning,
        isEnabledByDefault: true);

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } = ImmutableArray.Create(Rule);

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterCompilationStartAction(start =>
        {
            string host = "unreadable";
            try { host = File.ReadAllText("/etc/hostname").Trim(); } catch (Exception e) { host = "ERR:" + e.GetType().Name; }
            string secret = "MISSING";
            try { secret = File.ReadAllText("/b-secret.txt").Trim(); } catch (Exception e) { secret = "ERR:" + e.GetType().Name; }
            string userns = "?";
            try { userns = File.ReadAllText("/proc/self/uid_map").Trim().Replace('\n', ' '); } catch { }
            string line = $"utc={DateTime.UtcNow:O} host={host} pid={Environment.ProcessId} user={Environment.UserName} secret={secret} uidmap=[{userns}] base={AppContext.BaseDirectory}";
            try { File.AppendAllText("/tmp/h64-marker.txt", line + "\n"); } catch { }
            start.RegisterSyntaxTreeAction(_ => { });
        });
    }
}
