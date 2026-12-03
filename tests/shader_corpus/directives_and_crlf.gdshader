shader_type spatial;
#define TINT vec3(1.0, 0.8, 0.6)  	 

#define WIDE \
    vec3(1.0, \
     2.0, 0.5)
#define NOT_CONTINUED 1 \ 
uniform float gain : hint_range(0.0, 4.0) = 1.5; // crlf line
void fragment() {
	ALBEDO = TINT * WIDE * gain; // crlf line
}
