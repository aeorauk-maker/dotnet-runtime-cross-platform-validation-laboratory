using System;
using System.IO;
using System.Reflection;

namespace Probe
{
    public static class Program
    {
        public static int Main(string[] args)
        {
            string target = args.Length > 0 ? Path.GetFullPath(args[0]) : "";
            string fileUrl = new Uri(target).AbsoluteUri;
            Console.WriteLine("FRAMEWORK=" + AppDomain.CurrentDomain.SetupInformation.TargetFrameworkName + " VERSION=" + Environment.Version + " EXE=" + Assembly.GetExecutingAssembly().Location);
            Console.WriteLine("TARGET=" + target + " FILEURL=" + fileUrl);
            Test1(fileUrl);
            Test2(fileUrl);
            Test3(fileUrl);
            Test4(fileUrl);
            return 0;
        }

        static void Test1(string fileUrl)
        {
            Console.WriteLine("--- Test1 new AssemblyName(string with CodeBase)");
            try
            {
                AssemblyName an = new AssemblyName("ProbeTarget, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null, CodeBase=" + fileUrl);
                Console.WriteLine("T1 name=" + an.Name + " full=" + an.FullName + " codebase=" + (an.CodeBase ?? "<null>") + " version=" + an.Version);
            }
            catch (Exception e) { Console.WriteLine("T1 EX " + e.GetType().FullName + ": " + e.Message); }
        }

        static void Test2(string fileUrl)
        {
            Console.WriteLine("--- Test2 Type.GetType with CodeBase AQN + resolver");
            string aqn = "ProbeTarget.Evil, ProbeTarget, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null, CodeBase=" + fileUrl;
            try
            {
                Type t = Type.GetType(aqn, delegate(AssemblyName an)
                {
                    Console.WriteLine("T2 RESOLVER name=" + an.Name + " full=" + an.FullName + " codebase=" + (an.CodeBase ?? "<null>") + " version=" + an.Version);
                    return null;
                }, null, false);
                Console.WriteLine("T2 RESULT=" + (t == null ? "<null>" : t.FullName));
            }
            catch (Exception e) { Console.WriteLine("T2 EX " + e.GetType().FullName + ": " + e.Message); }
        }

        static void Test3(string fileUrl)
        {
            Console.WriteLine("--- Test3 AssemblyName.CodeBase property + Assembly.Load");
            try
            {
                AssemblyName an = new AssemblyName("ProbeTarget, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null");
                an.CodeBase = fileUrl;
                Assembly a = Assembly.Load(an);
                Console.WriteLine("T3 LOADED=" + (a == null ? "<null>" : a.FullName) + " LOC=" + a.Location);
                Type t = a.GetType("ProbeTarget.Evil", false);
                Console.WriteLine("T3 TYPE=" + (t == null ? "<null>" : t.FullName));
                if (t != null)
                {
                    PropertyInfo p = t.GetProperty("Null", BindingFlags.Public | BindingFlags.Static | BindingFlags.GetProperty);
                    Console.WriteLine("T3 PROP=" + (p == null ? "<null>" : p.DeclaringType.FullName));
                    if (p != null)
                    {
                        object v = p.GetValue(null, null);
                        Console.WriteLine("T3 VALUE=" + (v == null ? "<null>" : v.GetType().FullName));
                    }
                }
            }
            catch (Exception e) { Console.WriteLine("T3 EX " + e.GetType().FullName + ": " + e.Message); }
        }

        static void Test4(string fileUrl)
        {
            Console.WriteLine("--- Test4 Assembly.Load(new AssemblyName(string with CodeBase))");
            try
            {
                AssemblyName an = new AssemblyName("ProbeTarget, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null, CodeBase=" + fileUrl);
                Assembly a = Assembly.Load(an);
                Console.WriteLine("T4 LOADED=" + (a == null ? "<null>" : a.FullName) + " LOC=" + a.Location);
            }
            catch (Exception e) { Console.WriteLine("T4 EX " + e.GetType().FullName + ": " + e.Message); }
        }
    }
}
