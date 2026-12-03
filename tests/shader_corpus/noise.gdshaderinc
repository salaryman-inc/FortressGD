/* Value noise helpers. */
#ifndef NOISE_INC
#define NOISE_INC

#define HASH_SCALE 43758.5453
#define LERP(a, b, t)   ((a) + ((b) - (a)) * (t))

float hash(vec2 p) {
    return fract(sin(dot(p, vec2(12.9898, 78.233))) * HASH_SCALE);
}

float noise(vec2 p) {
    vec2 i = floor(p);
    vec2 f = fract(p);
    vec2 u = f * f * (3.0 - 2.0 * f);   // smoothstep
    return LERP(LERP(hash(i), hash(i + vec2(1.0, 0.0)), u.x), LERP(hash(i + vec2(0.0, 1.0)), hash(i + vec2(1.0, 1.0)), u.x), u.y);
}

#endif // NOISE_INC
