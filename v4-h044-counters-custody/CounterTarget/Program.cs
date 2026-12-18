using System.Diagnostics.Metrics;

// Synthetic attacker-controlled process for the V4-H044 inert lab.
// It exposes a Meter named exactly "System.Runtime" (the provider dotnet-counters
// collects by default) and an instrument name that embeds newlines and two
// inert injected lines: a cron-shaped line and a key-shaped line. No real key.
Meter meter = new("System.Runtime");
Counter<long> normal = meter.CreateCounter<long>("v4h044_normal_counter");
Counter<long> injected = meter.CreateCounter<long>(
    "v4h044_c\n" +
    "* * * * * root /usr/bin/id > /tmp/v4h044-cron-id\n" +
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIV4H044INJECTEDKEY V4H044-INJECTED\n" +
    "v4h044_tail");
long n = 0;
while (true)
{
    normal.Add(1);
    injected.Add(2);
    n++;
    if (n % 10 == 0) Console.WriteLine($"tick {n}");
    Thread.Sleep(250);
}
