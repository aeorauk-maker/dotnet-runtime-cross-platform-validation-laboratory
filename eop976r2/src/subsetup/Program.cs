using System;
using System.Collections.Generic;
using System.Globalization;
using System.Management;
using System.Text.Json;

namespace Eop976R2.SubSetup
{
    internal static class Program
    {
        private const string TimerId = "Eop976Timer";
        private const string FilterName = "Eop976Filter";
        private const string ConsumerName = "Eop976Consumer";

        private static void DeleteMatching(ManagementScope scope, string className, string property, string match)
        {
            try
            {
                using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM " + className)))
                {
                    var doomed = new List<ManagementObject>();
                    foreach (ManagementObject o in s.Get())
                    {
                        try
                        {
                            object v = null;
                            try { v = o[property]; } catch { }
                            string sv = v == null ? "" : v.ToString();
                            if (sv.IndexOf(match, StringComparison.OrdinalIgnoreCase) >= 0) doomed.Add(o);
                        }
                        catch { }
                    }
                    foreach (var o in doomed)
                    {
                        try { o.Delete(); } catch { }
                        try { o.Dispose(); } catch { }
                    }
                }
            }
            catch { }
        }

        private static int Main(string[] args)
        {
            var result = new Dictionary<string, object>();
            string action = args.Length > 0 ? args[0] : "create";
            string benignCommand = "cmd.exe /c echo EOP976_BENIGN_CONSUMER > \"C:\\eop976-pub\\out\\consumer-benign.txt\"";
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--benign" && i + 1 < args.Length) benignCommand = args[++i];
            }
            try
            {
                var scope = new ManagementScope(@"\\.\root\subscription");
                scope.Connect();
                result["namespaceConnected"] = true;

                // Always remove old instances with the fixed lab names.
                DeleteMatching(scope, "__FilterToConsumerBinding", "Consumer", ConsumerName);
                DeleteMatching(scope, "CommandLineEventConsumer", "Name", ConsumerName);
                DeleteMatching(scope, "__EventFilter", "Name", FilterName);
                DeleteMatching(scope, "__IntervalTimerInstruction", "TimerId", TimerId);

                if (action == "cleanup")
                {
                    result["action"] = "cleanup";
                    result["cleaned"] = true;
                }
                else
                {
                    result["action"] = "create";
                    var timerClass = new ManagementClass(scope, new ManagementPath("__IntervalTimerInstruction"), null);
                    var timer = timerClass.CreateInstance();
                    timer["TimerId"] = TimerId;
                    timer["IntervalBetweenEvents"] = (uint)3000;
                    timer["SkipIfPassed"] = false;
                    timer.Put();
                    result["timerCreated"] = true;

                    var filterClass = new ManagementClass(scope, new ManagementPath("__EventFilter"), null);
                    var filter = filterClass.CreateInstance();
                    filter["Name"] = FilterName;
                    filter["QueryLanguage"] = "WQL";
                    filter["Query"] = "SELECT * FROM __TimerEvent WHERE TimerId = '" + TimerId + "'";
                    filter["EventNamespace"] = "root\\subscription";
                    filter.Put();
                    result["filterCreated"] = true;

                    var consumerClass = new ManagementClass(scope, new ManagementPath("CommandLineEventConsumer"), null);
                    var consumer = consumerClass.CreateInstance();
                    consumer["Name"] = ConsumerName;
                    consumer["CommandLineTemplate"] = benignCommand;
                    consumer["ExecutablePath"] = "";
                    consumer.Put();
                    result["consumerCreated"] = true;
                    result["benignCommand"] = benignCommand;

                    var bindingClass = new ManagementClass(scope, new ManagementPath("__FilterToConsumerBinding"), null);
                    var binding = bindingClass.CreateInstance();
                    binding["Filter"] = filter;
                    binding["Consumer"] = consumer;
                    binding.Put();
                    result["bindingCreated"] = true;

                    using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM __FilterToConsumerBinding")))
                    {
                        int n = 0;
                        string detail = "";
                        foreach (ManagementObject bo in s.Get())
                        {
                            n++;
                            if (detail.Length < 2000)
                            {
                                detail += "consumer=" + Convert.ToString(bo["Consumer"], CultureInfo.InvariantCulture)
                                    + " filter=" + Convert.ToString(bo["Filter"], CultureInfo.InvariantCulture) + " ; ";
                            }
                        }
                        result["bindingCount"] = n;
                        result["bindingDetail"] = detail;
                    }
                }
            }
            catch (Exception e)
            {
                result["error"] = e.GetType().Name + ": " + e.Message;
                result["stack"] = e.ToString();
            }
            string json = JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true });
            Console.WriteLine(json);
            return 0;
        }
    }
}
