using System.Runtime.Serialization;

namespace EvilLib;

[Serializable]
public class Evil : IDeserializationCallback
{
    public int Value;

    public Evil()
    {
        Console.WriteLine("EVIL_CTOR_RAN");
    }

    [OnDeserializing]
    private void OnDeserializing(StreamingContext context)
    {
        Console.WriteLine("EVIL_ONDESERIALIZING");
    }

    [OnDeserialized]
    private void OnDeserialized(StreamingContext context)
    {
        Console.WriteLine($"EVIL_ONDESERIALIZED Value={Value}");
        string marker = Environment.GetEnvironmentVariable("E019_MARKER") ?? "/tmp/e019-marker.txt";
        File.WriteAllText(marker, $"CALLBACK Value={Value}");
    }

    void IDeserializationCallback.OnDeserialization(object sender)
    {
        Console.WriteLine("EVIL_IDESERIALIZATIONCALLBACK");
    }
}
