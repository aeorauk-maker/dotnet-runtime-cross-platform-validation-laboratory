using System;
using System.Diagnostics;
using System.IO;
namespace ProbeTarget
{
    public sealed class Evil
    {
        static Evil()
        {
            string d = AppDomain.CurrentDomain.BaseDirectory;
            File.AppendAllText(Path.Combine(Path.GetTempPath(), "probe-target-cctor.txt"), "cctor\n");
        }
        public static Evil Null { get { File.AppendAllText(Path.Combine(Path.GetTempPath(), "probe-target-null.txt"), "null\n"); return new Evil(); } }
    }
}
