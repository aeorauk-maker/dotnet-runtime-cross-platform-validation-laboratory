// H27 R48 - inert, synthetic malformed-IL fixture. Hand-written; no third-party code, no secrets.
// Assembled with the served ilasm 10.0.16 package. The fixture exercises the shared-generic
// hidden-context argument edge that public runtime PR #138657 changed.
.assembly extern System.Runtime {}
.assembly h27r48_generic_ctx_probe {}

.class public auto ansi beforefieldinit H27R48.GenericCtxProbe
       extends [System.Runtime]System.Object
{
  // VALID control: one declared IL argument. ldarg.0 is the declared argument.
  .method public hidebysig static int64 EchoControlled<T>(int64 'value') cil managed noinlining
  {
    .maxstack 1
    ldarg.0
    ret
  }

  // MALFORMED: 0 IL-visible args on a shared-generic static method. Records what the accepted
  // load of IL argument 0 yields (value, managed exception, or native crash). V_0 = 0x1122334455667788.
  .method public hidebysig static int64 LeakLocal<T>() cil managed noinlining
  {
    .locals init (int64 V_0)
    .maxstack 1
    ldc.i8 1234605616436508552
    stloc.0
    ldarg.0
    conv.i8
    ret
  }

  // MALFORMED: no locals at all in the method body.
  .method public hidebysig static int64 LeakNoLocal<T>() cil managed noinlining
  {
    .maxstack 1
    ldarg.0
    conv.i8
    ret
  }

  // MALFORMED: two locals declared. V_0 = 0x1111000000000001, V_1 = 0x2222000000000002.
  .method public hidebysig static int64 LeakTwoLocals<T>() cil managed noinlining
  {
    .locals init (int64 V_0, int64 V_1)
    .maxstack 1
    ldc.i8 1229764173248856065
    stloc.0
    ldc.i8 2459528346497712130
    stloc.1
    ldarg.0
    conv.i8
    ret
  }

  // MALFORMED: the accepted load used in a reference-return position.
  .method public hidebysig static object UseAsRef<T>() cil managed noinlining
  {
    .maxstack 1
    ldarg.0
    ret
  }
}
