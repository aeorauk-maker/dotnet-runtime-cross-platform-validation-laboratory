#:sdk Aspire.AppHost.Sdk@17.0.2
#:property AspireUseCliBundle=true
#:package Aspire.Hosting.EntityFrameworkCore@17.0.2-preview.1.26615.6
#:package Aspire.Hosting.Dotnet@17.0.2

using Aspire.Hosting;

var builder = DistributedApplication.CreateBuilder(args);

var api = builder.AddDotnetProject("api", "../efvictim/VictimApi.csproj")
    .WithEnvironment("V4E312_SYNTHETIC_CI_TOKEN", "V4-E312-SYNTHETIC-TOKEN-NOT-A-REAL-SECRET");

api.AddEFMigrations("api-migrations", "VictimDbContext")
    .RunDatabaseUpdateOnStart()
    .PublishAsMigrationScript(idempotent: false);

var entry = System.Reflection.Assembly.GetEntryAssembly();
Console.WriteLine($"APPHOST_TFM={entry?.GetCustomAttributes(typeof(System.Runtime.Versioning.TargetFrameworkAttribute), false).OfType<System.Runtime.Versioning.TargetFrameworkAttribute>().FirstOrDefault()?.FrameworkName}");
Console.WriteLine($"APPHOST_CONFIG={entry?.GetCustomAttributes(typeof(System.Reflection.AssemblyConfigurationAttribute), false).OfType<System.Reflection.AssemblyConfigurationAttribute>().FirstOrDefault()?.Configuration}");

builder.Build().Run();
