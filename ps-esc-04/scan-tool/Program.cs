// Read-only metadata scan: usage scan <outprefix> <dir>...
using System.Reflection; using System.Reflection.Metadata; using System.Reflection.Metadata.Ecma335; using System.Reflection.PortableExecutable; using System.Collections.Immutable;
var pre = args[0]; var w = new Dictionary<string, StreamWriter>();
void Out(string kind, params object[] f){ if(!w.TryGetValue(kind,out var s)) w[kind]=s=new StreamWriter(pre+"."+kind+".tsv"); s.WriteLine(string.Join('\t',f)); }
var tot = new SortedDictionary<string,int>(); void C(string k,int n=1){ tot[k]=tot.GetValueOrDefault(k)+n; }
foreach (var dir in args.Skip(1))
foreach (var file in Directory.EnumerateFiles(dir,"*",new EnumerationOptions{RecurseSubdirectories=true,IgnoreInaccessible=true,AttributesToSkip=FileAttributes.ReparsePoint}).Where(f=>f.EndsWith(".dll",StringComparison.OrdinalIgnoreCase)||f.EndsWith(".exe",StringComparison.OrdinalIgnoreCase)).OrderBy(x=>x,StringComparer.Ordinal)) {
  var rel = Path.GetRelativePath(dir,file); C("pe files");
  try {
  using var fs = File.OpenRead(file); PEReader pe; 
  try { pe = new PEReader(fs); if(!pe.HasMetadata){ Out("native",rel); C("native only"); continue; } } catch(Exception e){ Out("bad",rel,e.Message); C("unreadable"); continue; }
  var md = pe.GetMetadataReader(); var cf = pe.PEHeaders.CorHeader.Flags; bool il=(cf&CorFlags.ILOnly)!=0; bool r2r = pe.PEHeaders.CorHeader.ManagedNativeHeaderDirectory.Size!=0;
  if(!md.IsAssembly){ Out("bad",rel,"netmodule"); continue; }
  var an = md.GetString(md.GetAssemblyDefinition().Name); C("managed");
  bool isRef = md.GetAssemblyDefinition().GetCustomAttributes().Any(h=>AttrName(md,h)=="System.Runtime.CompilerServices.ReferenceAssemblyAttribute");
  if(isRef){ C("reference assemblies (skipped)"); continue; }
  C("implementation assemblies");
  if(!il && !r2r) { Out("mixed",rel,an,cf); C("mixed-mode"); }
  int fwd = md.ExportedTypes.Count(h=>md.GetExportedType(h).IsForwarder); int pub=0, en=0;
  var prov = new Prov();
  foreach(var th in md.TypeDefinitions){
    var t = md.GetTypeDefinition(th); var name = Full(md,th); C("types");
    if(name=="<Module>"){ foreach(var mh in t.GetMethods()) if(md.GetString(md.GetMethodDefinition(mh).Name)==".cctor"){ Out("modinit",rel,an,string.Join(",",Calls(pe,md,md.GetMethodDefinition(mh)))); C("module initialisers"); } continue; }
    bool p = IsPub(md,t); string bt = t.BaseType.IsNil? "" : TN(md,t.BaseType); bool isEnum = bt=="System.Enum";
    foreach(var ah in t.GetCustomAttributes()) if(AttrName(md,ah)=="System.ComponentModel.TypeConverterAttribute"){ string v; try{ v=string.Join("|",md.GetCustomAttribute(ah).DecodeValue(prov).FixedArguments.Select(a=>a.Value)); }catch(Exception e){v="?"+e.Message;} Out("converter",rel,an,name,p?"public":"internal",isEnum?"enum":"",v); if(p){C("public types with TypeConverter"); if(isEnum)C("public enums with TypeConverter");} }
    if(p){ pub++; C("public types"); if(isEnum){en++;C("public enums"); Out("enum",an,name);} Out("pub",an,name,isEnum?"enum":"",t.GetGenericParameters().Count, (t.Attributes&TypeAttributes.Interface)!=0?"iface":"",(t.Attributes&TypeAttributes.Abstract)!=0?"abstract":"");
      Out("pubfile",file,an,name,isEnum?"enum":"");
      if(name.IndexOf('.')<0){ Out("nonamespace",rel,an,name); C("public types without namespace"); }
      bool lit=false; foreach(var fh in t.GetFields()){ var fd=md.GetFieldDefinition(fh); if((fd.Attributes&(FieldAttributes.Literal|FieldAttributes.FieldAccessMask))==(FieldAttributes.Literal|FieldAttributes.Public)) lit=true; }
      if(lit) C("public types with literal static fields");
    }
    foreach(var mh in t.GetMethods()){ var m = md.GetMethodDefinition(mh); var mn = md.GetString(m.Name); bool mp=(m.Attributes&MethodAttributes.MemberAccessMask)==MethodAttributes.Public;
      if(mn==".cctor" && p){ C("public types with static constructor"); var c=Calls(pe,md,m); Out("cctor",rel,an,name,string.Join(",",c)); }
      if(!p||!mp) continue;
      MethodSignature<string> sig; try{ sig=m.DecodeSignature(prov,null);}catch{ continue; }
      bool one = sig.ParameterTypes.Length==1 && sig.ParameterTypes[0]=="System.String";
      if(mn==".ctor" && sig.ParameterTypes.Length==0) C("public parameterless constructors");
      if(mn==".ctor" && one){ Out("ctorstr",an,name); C("public single-string constructors"); }
      if(mn is "op_Implicit" or "op_Explicit"){ Out("op",an,name,mn,sig.ParameterTypes[0],sig.ReturnType); C("conversion operators"); if(one)C("conversion operators from string"); }
      if(mn=="Parse" && (m.Attributes&MethodAttributes.Static)!=0 && sig.ParameterTypes.Length>=1 && sig.ParameterTypes[0]=="System.String"){ Out("parse",an,name,string.Join(",",sig.ParameterTypes)); C("static Parse(string...)"); }
    }
  }
  Out("asm",rel,an,il?"il":"notil",r2r?"r2r":"",cf,pub,en,fwd);
  } catch (Exception e) { Out("bad",rel,"exception",e.GetType().Name,e.Message); C("scanner exceptions"); }
}
foreach(var s in w.Values) s.Dispose();
File.WriteAllLines(pre+".totals.txt",tot.Select(k=>k.Value.ToString().PadLeft(8)+"  "+k.Key)); Console.WriteLine(File.ReadAllText(pre+".totals.txt"));
static string Full(MetadataReader md, TypeDefinitionHandle h){ var t=md.GetTypeDefinition(h); var n=md.GetString(t.Name); var d=t.GetDeclaringType(); if(!d.IsNil) return Full(md,d)+"+"+n; var ns=md.GetString(t.Namespace); return ns==""?n:ns+"."+n; }
static bool IsPub(MetadataReader md, TypeDefinition t){ var v=t.Attributes&TypeAttributes.VisibilityMask; if(v==TypeAttributes.Public) return true; if(v!=TypeAttributes.NestedPublic) return false; return IsPub(md,md.GetTypeDefinition(t.GetDeclaringType())); }
static string TN(MetadataReader md, EntityHandle h){ if(h.Kind==HandleKind.TypeReference){ var r=md.GetTypeReference((TypeReferenceHandle)h); var ns=md.GetString(r.Namespace); return ns==""?md.GetString(r.Name):ns+"."+md.GetString(r.Name);} if(h.Kind==HandleKind.TypeDefinition) return Full(md,(TypeDefinitionHandle)h); if(h.Kind==HandleKind.TypeSpecification){ try{ return md.GetTypeSpecification((TypeSpecificationHandle)h).DecodeSignature(new Prov(),null);}catch{return "?";} } return "?"; }
static string AttrName(MetadataReader md, CustomAttributeHandle h){ var a=md.GetCustomAttribute(h); if(a.Constructor.Kind==HandleKind.MemberReference) return TN(md,md.GetMemberReference((MemberReferenceHandle)a.Constructor).Parent); if(a.Constructor.Kind==HandleKind.MethodDefinition) return Full(md,md.GetMethodDefinition((MethodDefinitionHandle)a.Constructor).GetDeclaringType()); return "?"; }
static List<string> Calls(PEReader pe, MetadataReader md, MethodDefinition m){ var l=new List<string>(); try { if(m.RelativeVirtualAddress==0) return l; var il=pe.GetMethodBody(m.RelativeVirtualAddress).GetILBytes(); 
  for(int i=0;i<il.Length;){ int op=il[i++]; if(op==0xFE) op=0xFE00|il[i++]; int sz = Il.Size(op); if(op==0x45){ int n=BitConverter.ToInt32(il,i); i+=4+4*n; continue; }
    if(op is 0x28 or 0x6F or 0x73){ var h=MetadataTokens.EntityHandle(BitConverter.ToInt32(il,i)); string s="?"; if(h.Kind==HandleKind.MethodSpecification) h=md.GetMethodSpecification((MethodSpecificationHandle)h).Method; if(h.Kind==HandleKind.MemberReference){ var r=md.GetMemberReference((MemberReferenceHandle)h); s=TN(md,r.Parent)+"::"+md.GetString(r.Name);} else if(h.Kind==HandleKind.MethodDefinition){ var d=md.GetMethodDefinition((MethodDefinitionHandle)h); s=Full(md,d.GetDeclaringType())+"::"+md.GetString(d.Name)+((d.Attributes&MethodAttributes.PinvokeImpl)!=0?"[PINVOKE]":""); } l.Add(s); }
    i+=sz; } return l.Distinct().ToList(); } catch { return l; } }
static class Il { public static int Size(int op)=> op switch { 0x0E or 0x0F or 0x10 or 0x11 or 0x12 or 0x13 or 0x1F or 0xDE =>1, >=0x2B and <=0x37 =>1, 0x20 or 0x22 or 0x27 or 0x28 or 0x29 or 0xDD =>4, 0x21 or 0x23 =>8, >=0x38 and <=0x44 =>4, 0x6F or 0x70 or 0x71 or 0x72 or 0x73 or 0x74 or 0x75 or 0x79 or 0x7B or 0x7C or 0x7D or 0x7E or 0x7F or 0x80 or 0x81 or 0x8C or 0x8D or 0x8F or 0xA3 or 0xA4 or 0xA5 or 0xC2 or 0xC6 or 0xD0 =>4, 0xFE06 or 0xFE07 or 0xFE15 or 0xFE16 or 0xFE1C =>4, 0xFE09 or 0xFE0A or 0xFE0B or 0xFE0C or 0xFE0D or 0xFE0E =>2, 0xFE12 or 0xFE19 =>1, _=>0 }; }
class Prov : ISignatureTypeProvider<string,object>, ICustomAttributeTypeProvider<string> {
  public string GetArrayType(string e, ArrayShape s)=>e+"[,]"; public string GetByReferenceType(string e)=>e+"&"; public string GetFunctionPointerType(MethodSignature<string> s)=>"fnptr"; public string GetGenericInstantiation(string g, ImmutableArray<string> a)=>g+"<"+string.Join(",",a)+">"; public string GetGenericMethodParameter(object c,int i)=>"!!"+i; public string GetGenericTypeParameter(object c,int i)=>"!"+i; public string GetModifiedType(string m,string u,bool r)=>u; public string GetPinnedType(string e)=>e; public string GetPointerType(string e)=>e+"*"; public string GetPrimitiveType(PrimitiveTypeCode c)=>"System."+c; public string GetSZArrayType(string e)=>e+"[]";
  public string GetTypeFromDefinition(MetadataReader r, TypeDefinitionHandle h, byte k){ var t=r.GetTypeDefinition(h); var ns=r.GetString(t.Namespace); return ns==""?r.GetString(t.Name):ns+"."+r.GetString(t.Name);} public string GetTypeFromReference(MetadataReader r, TypeReferenceHandle h, byte k){ var t=r.GetTypeReference(h); var ns=r.GetString(t.Namespace); return ns==""?r.GetString(t.Name):ns+"."+r.GetString(t.Name);} public string GetTypeFromSpecification(MetadataReader r, object c, TypeSpecificationHandle h, byte k)=>"spec";
  public string GetSystemType()=>"System.Type"; public string GetTypeFromSerializedName(string n)=>n; public PrimitiveTypeCode GetUnderlyingEnumType(string t)=>PrimitiveTypeCode.Int32; public bool IsSystemType(string t)=>t=="System.Type"; }
