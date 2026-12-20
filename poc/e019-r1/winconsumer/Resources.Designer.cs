namespace WinConsumer
{
    using System.Globalization;
    using System.Resources;

    internal class Resources
    {
        private static ResourceManager resourceMan;
        private static CultureInfo resourceCulture;

        internal Resources()
        {
        }

        internal static ResourceManager ResourceManager =>
            resourceMan ??= new ResourceManager("WinConsumer.Resources", typeof(Resources).Assembly);

        internal static CultureInfo Culture
        {
            get => resourceCulture;
            set => resourceCulture = value;
        }

        internal static object Logo => ResourceManager.GetObject("Logo", resourceCulture);
    }
}
