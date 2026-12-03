extends SceneTree
## Runs fortressgd/plugin/addons/fortressgd/shader_minify.gd on tests/shader_corpus and
## prints one line per input: "FGD_SHADER " + JSON {case, ok, text | error}.
## Usage (from tests/test_shader_minify.py):
##   godot --headless --path <project> --script res://run_shader_corpus.gd -- <corpus_dir>

const FGDShader := preload("res://addons/fortressgd/shader_minify.gd")


func _init() -> void:
	var args := OS.get_cmdline_user_args()
	if args.size() < 1:
		push_error("usage: -- <corpus_dir>")
		quit(2)
		return
	var corpus: String = args[0]
	var names := PackedStringArray()
	for file_name in DirAccess.get_files_at(corpus):
		if FGDShader.is_shader_path(file_name):
			names.append(file_name)
	names.sort()
	for file_name in names:
		var text := FileAccess.get_file_as_bytes(corpus.path_join(file_name)).get_string_from_utf8()
		var result: Dictionary = FGDShader.minify(text)
		result["case"] = file_name
		print("FGD_SHADER " + JSON.stringify(result))
	quit(0)
