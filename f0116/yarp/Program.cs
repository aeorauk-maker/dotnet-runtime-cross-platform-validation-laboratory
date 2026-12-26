// front: stock YARP 2.3.0, public port 9000, HTTP/2 to the stock Kestrel at https://127.0.0.1:8443 (self-signed, validator disabled for the lab)
using Yarp.ReverseProxy;
var b = WebApplication.CreateBuilder(args);
b.Logging.ClearProviders(); b.Logging.SetMinimumLevel(LogLevel.Error);
b.WebHost.ConfigureKestrel(o => o.ListenAnyIP(9000));
var c = new Dictionary<string,string?>{
  ["ReverseProxy:Routes:r:ClusterId"]="c",
  ["ReverseProxy:Routes:r:Match:Path"]="{**x}",
  ["ReverseProxy:Clusters:c:Destinations:d:Address"]="https://127.0.0.1:8443/",
  ["ReverseProxy:Clusters:c:HttpClient:DangerousAcceptAnyServerCertificateValidator"]="true",
  ["ReverseProxy:Clusters:c:HttpClient:Version"]="2.0"
};
b.Configuration.AddInMemoryCollection(c);
b.Services.AddReverseProxy().LoadFromConfig(b.Configuration.GetSection("ReverseProxy"));
var app = b.Build(); app.MapReverseProxy(); app.Run();
