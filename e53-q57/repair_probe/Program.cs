using System;
using System.IO;
using System.Net;
using System.Xml;
using System.Xml.Xsl;

internal sealed class RestrictedResolver : XmlResolver
{
    private readonly string _rootWithSeparator;

    public RestrictedResolver(string rootDirectory)
    {
        _rootWithSeparator = Path.GetFullPath(rootDirectory) + Path.DirectorySeparatorChar;
    }

    public override ICredentials Credentials
    {
        set { }
    }

    public override Uri ResolveUri(Uri baseUri, string relativeUri)
    {
        Uri resolved = base.ResolveUri(baseUri, relativeUri);
        if (!resolved.IsFile)
        {
            throw new XmlException("Q57_REPAIR_BLOCKED_NON_FILE scheme=" + resolved.Scheme);
        }

        string fullPath = Path.GetFullPath(resolved.LocalPath);
        if (!fullPath.StartsWith(_rootWithSeparator, StringComparison.OrdinalIgnoreCase))
        {
            throw new XmlException("Q57_REPAIR_BLOCKED_OUTSIDE_BASE");
        }

        return resolved;
    }

    public override object GetEntity(Uri absoluteUri, string role, Type ofObjectToReturn)
    {
        return new FileStream(absoluteUri.LocalPath, FileMode.Open, FileAccess.Read, FileShare.Read);
    }
}

internal static class Program
{
    private static int Main(string[] args)
    {
        if (args.Length < 2)
        {
            Console.WriteLine("Q57_REPAIR_USAGE mode xsl allowedDirectory");
            return 2;
        }

        string mode = args[0];
        if (mode == "uriprobe")
        {
            return UriProbe(args[1]);
        }

        if (args.Length < 3)
        {
            Console.WriteLine("Q57_REPAIR_USAGE mode xsl allowedDirectory");
            return 2;
        }

        string xsl = args[1];
        string allowedDirectory = args[2];
        XmlResolver resolver = mode == "repair"
            ? (XmlResolver)new RestrictedResolver(allowedDirectory)
            : new XmlUrlResolver();

        try
        {
            var transform = new XslCompiledTransform();
            transform.Load(xsl, XsltSettings.Default, resolver);
            Console.WriteLine("Q57_REPAIR_RESULT mode={0} xsl={1} load=ok", mode, Path.GetFileName(xsl));
            return 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine("Q57_REPAIR_RESULT mode={0} xsl={1} load=blocked exception={2}",
                mode, Path.GetFileName(xsl), ex.GetType().Name);
            PrintException("Q57_REPAIR_MESSAGE", ex);
            return 1;
        }
    }

    private static void PrintException(string prefix, Exception ex)
    {
        Console.WriteLine(prefix + " " + ex.Message.Replace('\n', ' '));
        for (Exception inner = ex.InnerException; inner != null; inner = inner.InnerException)
        {
            Console.WriteLine(prefix + "_INNER " + inner.GetType().Name + ": " + inner.Message.Replace('\n', ' '));
        }
    }

    private static int UriProbe(string uriText)
    {
        Console.WriteLine("Q57_URI_INPUT " + uriText);
        Uri parsed = null;
        try
        {
            parsed = new Uri(uriText, UriKind.RelativeOrAbsolute);
        }
        catch (Exception ex)
        {
            PrintException("Q57_URI_PARSE", ex);
        }

        try
        {
            Console.WriteLine("Q57_URI_RAW_FILEEXISTS " + File.Exists(uriText));
        }
        catch (Exception ex)
        {
            PrintException("Q57_URI_RAW_FILEEXISTS_EX", ex);
        }

        if (uriText.StartsWith("\\\\"))
        {
            try
            {
                using FileStream fs = new FileStream(uriText, FileMode.Open, FileAccess.Read, FileShare.Read, 1);
                Console.WriteLine("Q57_URI_RAW_FILESTREAM_OPEN ok length={0}", fs.Length);
            }
            catch (Exception ex)
            {
                PrintException("Q57_URI_RAW_FILESTREAM_EX", ex);
            }
        }

        if (parsed != null)
        {
            Console.WriteLine("Q57_URI isAbsolute={0} scheme={1} isFile={2} host={3} localPath={4}",
                parsed.IsAbsoluteUri,
                parsed.IsAbsoluteUri ? parsed.Scheme : "",
                parsed.IsFile,
                parsed.IsAbsoluteUri ? parsed.Host : "",
                parsed.IsAbsoluteUri ? parsed.LocalPath : "");
            if (parsed.IsAbsoluteUri && parsed.IsFile)
            {
                try
                {
                    Console.WriteLine("Q57_URI_FILEEXISTS " + File.Exists(parsed.LocalPath));
                }
                catch (Exception ex)
                {
                    PrintException("Q57_URI_FILEEXISTS_EX", ex);
                }

                try
                {
                    using FileStream fs = new FileStream(parsed.LocalPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1);
                    Console.WriteLine("Q57_URI_FILESTREAM_OPEN ok length={0}", fs.Length);
                }
                catch (Exception ex)
                {
                    PrintException("Q57_URI_FILESTREAM_EX", ex);
                }

                try
                {
                    var resolver = new XmlUrlResolver();
                    using Stream stream = (Stream)resolver.GetEntity(parsed, null, typeof(Stream));
                    Console.WriteLine("Q57_URI_RESOLVER_GETENTITY ok");
                }
                catch (Exception ex)
                {
                    PrintException("Q57_URI_RESOLVER_EX", ex);
                }
            }
        }
        return 0;
    }
}
