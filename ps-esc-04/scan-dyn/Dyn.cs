// Lane 36: which in-box code runs when a peer-chosen type name (plus value) goes through each entry point.
using System.Collections; using System.Collections.Concurrent; using System.Diagnostics.Tracing; using System.Management.Automation; using System.Management.Automation.Language; using System.Reflection;
public sealed class Ran : EventListener {
  public static readonly ConcurrentDictionary<string,int> M = new();
  protected override void OnEventSourceCreated(EventSource s){ if(s.Name=="Microsoft-Windows-DotNETRuntime") EnableEvents(s,EventLevel.Verbose,(EventKeywords)(0x10|0x2000000000)); }
  protected override void OnEventWritten(EventWrittenEventArgs e){ if(e.EventName==null) return; if(!e.EventName.StartsWith("MethodLoadVerbose")&&!e.EventName.StartsWith("R2RGetEntryPoint")||e.EventName.Contains("Start")) return; string ns=null,n=null; for(int i=0;i<e.PayloadNames.Count;i++){ if(e.PayloadNames[i]=="MethodNamespace") ns=e.Payload[i] as string; else if(e.PayloadNames[i]=="MethodName") n=e.Payload[i] as string; } M.TryAdd(ns+"::"+n,0); }
}
public static class Dyn36 {
  static readonly Assembly Sma = typeof(PSObject).Assembly;
  static readonly MethodInfo Dec = Sma.GetType("System.Management.Automation.Remoting.RemoteHostEncoder").GetMethod("DecodeObjectWithType",BindingFlags.NonPublic|BindingFlags.Static);
  static readonly MethodInfo Fld = Sma.GetType("System.Management.Automation.Internal.Host.InternalHostUserInterface").GetMethod("GetFieldType",BindingFlags.NonPublic|BindingFlags.Static);
  public static PSObject P(params object[] kv){ var p=new PSObject(); for(int i=0;i<kv.Length;i+=2) p.Properties.Add(new PSNoteProperty((string)kv[i],kv[i+1])); return p; }
  static readonly ConcurrentDictionary<string,int> Res=new();
  public static object Decode(string name, object v, string tag){ try{ var r=Dec.Invoke(null,new object[]{P("T",name,"V",v)}); Res.AddOrUpdate(tag+" returned",1,(k,o)=>o+1); return r; }catch(TargetInvocationException e){ Res.AddOrUpdate(tag+" "+e.InnerException.GetType().Name,1,(k,o)=>o+1); return null; } }
  public static string[] Results()=>Res.OrderBy(k=>k.Key).Select(k=>k.Value.ToString().PadLeft(8)+"  "+k.Key).ToArray();
  static object Arr(object el){ return P("mae",new PSObject(new ArrayList{el}),"mal",new PSObject(new ArrayList{1})); }
  // HostInfo: every shape DecodeObject can build around T
  public static void HostInfo(string fn, string asm){
    string a=fn+", "+asm, q="["+a+"]";
    object[] vals={0,"x",new PSObject(new ArrayList{0}),new PSObject(new ArrayList()),new PSObject(new Hashtable{{0,0}}),new PSObject(new Hashtable{{"a",P("T","System.String","V","x")}}),P("a",1)};
    string[] tags={"int","string","list","emptylist","table","objtable","bag"};
    for(int i=0;i<vals.Length;i++) Decode(a,vals[i],"T/"+tags[i]);
    Decode(fn+"[]",Arr(0),"T[]/int"); Decode(fn+"[]",Arr("x"),"T[]/string"); Decode(fn+"[,]",P("mae",new PSObject(new ArrayList()),"mal",new PSObject(new ArrayList{0,0})),"T[,]/empty");
    foreach(var (g,t) in new[]{("System.Collections.ObjectModel.Collection`1["+q+"]","Collection<T>")}) for(int i=0;i<4;i++) Decode(g,vals[i],t+"/"+tags[i]);
    string d="System.Collections.Generic.Dictionary`2["; string o="[System.Object]", s="[System.String]", n="[System.Int32]";
    Decode(d+q+","+o+"]",vals[5],"Dict<T,object>/objtable"); Decode(d+q+","+n+"]",vals[4],"Dict<T,int>/table"); Decode(d+s+","+q+"]",vals[5],"Dict<string,T>/objtable"); Decode(d+q+","+q+"]",vals[4],"Dict<T,T>/table");
    Decode(d+q+","+o+"]",new PSObject(new Hashtable{{0,P("T","System.String","V","x")}}),"Dict<T,object>/intkey");
  }
  // Prompt: resolution plus the IList test, no answer
  public static void Prompt(string fn, string asm){ var f=new System.Management.Automation.Host.FieldDescription("f"); var b=BindingFlags.NonPublic|BindingFlags.Instance; typeof(System.Management.Automation.Host.FieldDescription).GetMethod("SetParameterAssemblyFullName",b).Invoke(f,new object[]{fn+", "+asm}); typeof(System.Management.Automation.Host.FieldDescription).GetMethod("SetParameterTypeFullName",b).Invoke(f,new object[]{fn});
    var t=(Type)Fld.Invoke(null,new object[]{f}); if(t==null){ Res.AddOrUpdate("prompt null",1,(k,o)=>o+1); return;} t.GetInterface(typeof(IList).FullName); if(t.IsArray) t.GetElementType(); Res.AddOrUpdate("prompt resolved",1,(k,o)=>o+1); }
  // Prompt answered with one Enter
  public static bool Enter(string fn, string asm, string typed){ Type t; if(!LanguagePrimitives.TryConvertTo(fn+", "+asm,out t)||t==null) return false; object r; bool ok; try{ ok=LanguagePrimitives.TryConvertTo(typed,t,System.Globalization.CultureInfo.InvariantCulture,out r);}catch(Exception e){ Res.AddOrUpdate("enter threw "+e.GetType().Name,1,(k,o)=>o+1); return false;} Res.AddOrUpdate("enter "+(ok?"converted":"refused"),1,(k,o)=>o+1); return ok; }
  public static void All(string mode,string[] fn,string[] asm,string typed){ for(int i=0;i<fn.Length;i++){ if(mode=="hostinfo") HostInfo(fn[i],asm[i]); else if(mode=="prompt") Prompt(fn[i],asm[i]); else if(mode=="parse") Parse(fn[i],asm[i],LiteralMember(fn[i],asm[i])); else if(mode=="enter"){ if(Trace!=null) File.AppendAllText(Trace,fn[i]+", "+asm[i]+"\n"); Enter(fn[i],asm[i],typed);} } }
  public static string Trace;
  public static string LiteralMember(string fn,string asm){ Type t; if(!LanguagePrimitives.TryConvertTo(fn+", "+asm,out t)||t==null||t.ContainsGenericParameters) return null; return t.GetFields(BindingFlags.Public|BindingFlags.Static).FirstOrDefault(f=>f.IsLiteral)?.Name; }
  static readonly string[] Req={"#requires -Modules ({0})","#requires -Version (1 + {0})","#requires -Version ({0} -band 'x')","#requires -PSEdition ({0} + 'a')","#requires -Modules @{{ModuleName='a';ModuleVersion={0};Guid={0}}}","#requires -Modules ([{1}])","$x = [{1}]1; [{1}]::Foo(); function f([{1}]$a){{}}; try {{}} catch [{1}] {{}}","[{1}()]param()","class C36 : {2} {{}}","class D36 {{ [{1}]$p; [{1}]M([{1}]$a){{ return $a }} }}"};
  public static void Parse(string fn,string asm,string member){ string a=fn+", "+asm; for(int i=0;i<Req.Length;i++){ if(member==null&&i<5) continue; var s=string.Format(Req[i],"["+a+"]::"+member,a,"["+a+"]"); try{ Parser.ParseInput(s,out _,out var er); Res.AddOrUpdate("parse "+i+(er.Length==0?" ok":" errors"),1,(k,o)=>o+1);}catch(Exception e){ Res.AddOrUpdate("parse "+i+" threw "+e.GetType().Name,1,(k,o)=>o+1);} } }
}
