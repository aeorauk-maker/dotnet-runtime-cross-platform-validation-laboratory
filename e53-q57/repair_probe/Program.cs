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
        if (args.Length < 3)
        {
            Console.WriteLine("Q57_REPAIR_USAGE mode xsl allowedDirectory");
            return 2;
        }

        string mode = args[0];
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
            Console.WriteLine("Q57_REPAIR_MESSAGE " + ex.Message.Replace('\n', ' '));
            return 1;
        }
    }
}
