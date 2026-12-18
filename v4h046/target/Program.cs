using System.Reflection;
using System.Runtime.InteropServices;
class Program {
  static void Main(string[] args) {
    string path = args[0];
    Console.WriteLine("Runtime: " + RuntimeInformation.FrameworkDescription);
    Console.WriteLine("OS: " + RuntimeInformation.OSDescription);
    Console.WriteLine("Loading from " + path);
    var asm = Assembly.LoadFrom(path);
    Console.WriteLine("Loaded: " + asm.FullName);
    Console.WriteLine("Location: " + asm.Location);
    var t = asm.GetType("H046EvilLib.Marker")!;
    var spin = t.GetMethod("Spin")!;
    var val = t.GetProperty("Value")!;
    Console.WriteLine("Value: " + val.GetValue(null));
    Console.WriteLine("READY");
    Console.Out.Flush();
    for (int i = 0; i < 200; i++) { spin.Invoke(null, new object[] { 20000000L }); Thread.Sleep(50); }
    Console.WriteLine("DONE");
  }
}
