using System.ComponentModel;

namespace WinEnum;

public class Form1 : Form
{
    public Form1()
    {
        // Mirror the WinForms designer-generated ComponentResourceManager + ApplyResources call.
        var resources = new ComponentResourceManager(typeof(Form1));
        resources.ApplyResources(this, "$this");
    }
}
