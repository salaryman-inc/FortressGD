shader_type spatial;

uniform int steps : hint_range(1, 8) = 4;   // read back by the compile check

// Spacing that must stay: these read differently without it.
void fragment() {
    int a = steps;
    int b = a - -1;          // not a decrement
    int c = a + +b;          // not an increment
    int d = a++ + ++b;
    d <<= 2; d >>= 1;
    bool f = a <= b && !(c >= d) || c != 0;
    float g = 1e-5 - -2.0e+3 + .5 - 0.25f;
    uint h = 0x1Fu & 3u;
    float k = float(a) / float(-b);
    ALBEDO = vec3(g + k) * float(h) * (f ? 1.0 : 0.5);
}
