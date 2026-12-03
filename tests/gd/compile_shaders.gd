extends SceneTree
## Compiles every res://cases/*.gdshader and prints one line per shader:
## "FGD_COMPILE " + JSON {case, uniforms}. Headless Godot's dummy renderer
## runs the real preprocessor and shader compiler and prints "Shader compilation
## failed." on an error; the uniform list (names, types, hints) is what a material
## sees. (The dummy renderer reports no uniform defaults.) tests/test_shader_minify.py compares a run over original shaders
## with a run over minified ones.
## Usage: godot --headless --path <project> --script res://compile_shaders.gd


func _init() -> void:
	var names := PackedStringArray()
	for file_name in DirAccess.get_files_at("res://cases"):
		if file_name.ends_with(".gdshader"):
			names.append(file_name)
	names.sort()
	for file_name in names:
		var shader: Shader = load("res://cases/" + file_name)
		print("FGD_COMPILE " + JSON.stringify({"case": file_name, "uniforms": shader.get_shader_uniform_list()}))
	quit(0)
