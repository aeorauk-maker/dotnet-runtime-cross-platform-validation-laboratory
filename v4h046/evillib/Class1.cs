namespace H046EvilLib;
public static class Marker {
    public static string Value => "H046_SYNTHETIC_MARKER";
    public static long Spin(long iterations) { long x = 0; for (long i = 0; i < iterations; i++) x += (i & 7); return x; }
}
