// Tints the sprite and adds a little noise.
// Author notes: keep tint_color in sync with the HUD palette.
shader_type canvas_item;
render_mode blend_mix, unshaded;

#include "res://shaders/lib/noise.gdshaderinc"

uniform vec4 tint_color : source_color = vec4(1.0, 0.5, 0.25, 1.0); /* the HUD tint */
uniform float strength : hint_range(0.0, 1.0) = 0.5;
uniform sampler2D mask_texture : filter_nearest, repeat_disable;

varying vec2 world_position;

void vertex() {
	world_position = (MODEL_MATRIX * vec4(VERTEX, 0.0, 1.0)).xy;
}

/*
 * Mix the texture with the tint, weighted by the mask.
 */
void fragment() {
	vec4 base = texture(TEXTURE, UV);
	float m = texture(mask_texture, UV).r;   // red channel only
	COLOR = mix(base, base * tint_color, m * strength);
	COLOR.rgb += vec3(noise(world_position * 0.01)) * 0.05;
}
