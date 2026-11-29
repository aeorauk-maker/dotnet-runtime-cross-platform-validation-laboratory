namespace T;
public class UnitTest1
{
    [Xunit.Fact]
    public void Slow()
    {
        System.Console.WriteLine("L35-CANARY-IN-TESTHOST");
        System.Threading.Thread.Sleep(20000);
    }
}
