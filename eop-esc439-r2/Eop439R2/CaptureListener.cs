using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace Eop439R2;

public sealed class CaptureListener : IDisposable
{
    private readonly string _ip;
    private readonly int _port;
    private TcpListener? _listener;
    private int _connections;
    private int _binds;
    private volatile bool _disposed;
    private readonly ConcurrentQueue<BindCapture> _captures = new();

    public CaptureListener(string ip, int port) { _ip = ip; _port = port; }
    public int Connections => Volatile.Read(ref _connections);
    public int Binds => Volatile.Read(ref _binds);
    public int CaptureCount => _captures.Count;

    public void Start()
    {
        _listener = new TcpListener(IPAddress.Parse(_ip), _port);
        _listener.Start();
        _ = Task.Run(Loop);
    }

    private async Task Loop()
    {
        while (!_disposed)
        {
            TcpClient client;
            try { client = await _listener!.AcceptTcpClientAsync(); }
            catch { break; }
            Interlocked.Increment(ref _connections);
            _ = Task.Run(() => Handle(client));
        }
    }

    private void Handle(TcpClient client)
    {
        try
        {
            using (client)
            {
                using var stream = client.GetStream();
                stream.ReadTimeout = 2500;
                if (Ber.ReadMessage(stream, out byte[] msg))
                {
                    if (Ber.TryParseBindOuter(msg, out BindCapture? cap) && cap != null)
                    {
                        _captures.Enqueue(cap);
                        Interlocked.Increment(ref _binds);
                    }
                }
            }
        }
        catch { }
    }

    public bool WaitForConnection(int previousCount, int timeoutMs)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < timeoutMs)
        {
            if (Connections > previousCount) return true;
            Thread.Sleep(20);
        }
        return Connections > previousCount;
    }

    public bool TryDequeue(out BindCapture? capture) => _captures.TryDequeue(out capture);

    public void Dispose()
    {
        _disposed = true;
        try { _listener?.Stop(); } catch { }
    }
}
