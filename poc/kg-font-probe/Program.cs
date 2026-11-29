// Generic XAML render probe: loads a caller-supplied XAML fragment from an environment
// variable (or a caller-supplied font family string in direct mode) and forces layout.
// The fragment/string is supplied at run time and is not stored in this repository.
using System;
using System.IO;
using System.Windows.Documents;
using System.Windows;
using System.Windows.Markup;
using System.Windows.Media;
using System.Xml;

internal static class Program
{
    [STAThread]
    private static int Main()
    {
        string mode = Environment.GetEnvironmentVariable("KG_MODE") ?? "xaml";
        string restrictiveRaw = Environment.GetEnvironmentVariable("KG_RESTRICTIVE") ?? "1";
        bool restrictive = restrictiveRaw != "0";
        string outcome;

        try
        {
            if (mode == "paste")
            {
                string doc = Environment.GetEnvironmentVariable("KG_XAML_PASTE") ?? string.Empty;
                var rtb = new System.Windows.Controls.RichTextBox();
                var range = new TextRange(rtb.Document.ContentStart, rtb.Document.ContentEnd);
                using (var ms = new MemoryStream(System.Text.Encoding.UTF8.GetBytes(doc)))
                {
                    range.Load(ms, System.Windows.DataFormats.Xaml);
                }
                rtb.Measure(new Size(320, 120));
                rtb.Arrange(new Rect(0, 0, 320, 120));
                rtb.UpdateLayout();
                outcome = "PASTE_LOADED blocks=" + rtb.Document.Blocks.Count;
            }
            else if (mode == "direct")
            {
                string ff = Environment.GetEnvironmentVariable("KG_FONT") ?? string.Empty;
                var family = new FontFamily(ff);
                int count = 0;
                foreach (var tf in family.GetTypefaces()) count++;
                outcome = "DIRECT_TYPEFACES " + count + " base=" + (family.BaseUri == null ? "null" : family.BaseUri.ToString());
            }
            else
            {
                string text = Environment.GetEnvironmentVariable("KG_XAML") ?? string.Empty;
                object obj;
                using (var sr = new StringReader(text))
                using (var xr = XmlReader.Create(sr, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit }))
                {
#if NET11_0_OR_GREATER
                    obj = restrictive ? XamlReader.Load(xr, useRestrictiveXamlReader: true) : XamlReader.Load(xr);
#else
                    obj = XamlReader.Load(xr);
#endif
                }
                if (obj is FrameworkElement fe)
                {
                    fe.Measure(new Size(320, 120));
                    fe.Arrange(new Rect(0, 0, 320, 120));
                    fe.UpdateLayout();
                }
                outcome = "LOADED " + (obj == null ? "null" : obj.GetType().FullName);
            }
        }
        catch (Exception ex)
        {
            outcome = "EXCEPTION " + ex.GetType().Name + ": " + ex.Message;
        }

        Console.WriteLine("MODE=" + mode + " RESTRICTIVE=" + (restrictive ? "1" : "0"));
        Console.WriteLine("OUTCOME=" + outcome);
        return 0;
    }
}
