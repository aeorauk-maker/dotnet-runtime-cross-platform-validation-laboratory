var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.MapGet("/", () => "V4-E312 synthetic Aspire victim");
app.Run();
