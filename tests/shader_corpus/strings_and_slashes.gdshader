shader_type canvas_item;
#include "res://shaders//double//slash.gdshaderinc"
#include "res://a /* not a comment */ b.gdshaderinc"
uniform float speed = 1.0;/**/uniform float scale = 2.0;
void fragment() { COLOR = vec4(speed/scale); /* one */ /* two */ }
