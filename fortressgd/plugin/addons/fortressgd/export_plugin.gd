@tool
extends EditorExportPlugin
## Production export: skip DESIGN.md §6.3 excludes when feature tag fortressgd_production is set.
## When [production].mangle_scripts is true, run the mangler (core/mangle.py on CLI export
## via FORTRESSGD_CLI_EXPORT; otherwise mangle.gd in the editor) before bytecode remap.
## When [production].minify_shaders is true, pack shaders minified (shader_minify.gd;
## CLI export minifies them on disk with core/shader_minify.py instead).

const FGDConfig := preload("res://addons/fortressgd/config.gd")
const FGDFilters := preload("res://addons/fortressgd/filters.gd")
const FGDMangle := preload("res://addons/fortressgd/mangle.gd")
const FGDShader := preload("res://addons/fortressgd/shader_minify.gd")

# Godot sorts export plugins by name and stops at the first one that skips a file
# or remaps it. Its GDScript plugin ("GDScript") remaps every *.gd to bytecode, so
# a plugin sorted after it never sees a script at all.
# EARLY_NAME sorts before it: it drops excluded paths before bytecode is made, and
# owns the config, the mangler and the abort. LATE_NAME sorts after it and drops
# any *.gd text Godot left as text (Text export mode, or a script it could not
# tokenize).
const EARLY_NAME := "FortressGD"
const LATE_NAME := "GDScript.FortressGD"

var _late: bool = false
var _include: PackedStringArray = PackedStringArray()
var _exclude: PackedStringArray = PackedStringArray()
var _mangle_enabled: bool = false
var _mangle_applied: bool = false
var _mangle_abort: bool = false
var _mangle_backups: Dictionary = {}
var _mangle_mapping: Dictionary = {}
var _mangle_export_path: String = ""
var _mangle_secret_hash: String = ""
var _minify_shaders: bool = false


func _init(late := false) -> void:
	_late = late


func _get_name() -> String:
	# Mangling rewrites sources in _export_begin, before any _export_file, so the
	# GDScript plugin tokenizes mangled text.
	return LATE_NAME if _late else EARLY_NAME


func _export_begin(features: PackedStringArray, is_debug: bool, path: String, flags: int) -> void:
	_include = PackedStringArray()
	_exclude = PackedStringArray()
	_mangle_enabled = false
	_mangle_applied = false
	_mangle_abort = false
	_mangle_backups = {}
	_mangle_mapping = {}
	_mangle_export_path = path
	_mangle_secret_hash = ""
	_minify_shaders = false
	var result: Dictionary = FGDConfig.load_project_toml()
	if not result.get("ok", false):
		# Fail closed on production presets: exporting without the config would skip
		# mangling and [filters] with no error. Other presets export as before.
		if features.has(FGDFilters.production_feature_tag()) and not _late:
			push_error("FortressGD: %s. Run: %s" % [str(result.get("error", "cannot load .fortressgd.toml")), str(result.get("next_command", "fortressgd doctor"))])
			_mangle_abort = true
		return
	var data: Dictionary = result.get("data", {})
	var filters: Variant = data.get("filters", {})
	if typeof(filters) == TYPE_DICTIONARY:
		var inc: Variant = filters.get("include", [])
		if typeof(inc) == TYPE_ARRAY:
			for item in inc:
				_include.append(str(item))
		var exc: Variant = filters.get("exclude", [])
		if typeof(exc) == TYPE_ARRAY:
			for item in exc:
				_exclude.append(str(item))
	if _late or not features.has(FGDFilters.production_feature_tag()):
		return
	var production: Variant = data.get("production", {})
	if typeof(production) != TYPE_DICTIONARY:
		return
	# CLI export already applied core/mangle.py and core/shader_minify.py on disk.
	var cli_export := OS.get_environment("FORTRESSGD_CLI_EXPORT") == "1"
	_minify_shaders = bool(production.get("minify_shaders", false)) and not cli_export
	_mangle_enabled = bool(production.get("mangle_scripts", false))
	if not _mangle_enabled:
		return
	if cli_export:
		return
	if bool(production.get("rewrite_scenes", false)):
		# The scene rewrite (#34) renames names in scenes and resources too, which
		# only core/scene_rewrite.py does. Mangling scripts alone would leave the
		# scenes pointing at the old names, so refuse rather than ship a broken game.
		push_error("FortressGD: [production].rewrite_scenes needs a CLI export. Run: fortressgd export --preset <name>")
		_mangle_abort = true
		_mangle_enabled = false
		return
	var hex_secret := _load_secret_hex()
	if hex_secret == "":
		push_error("FortressGD: mangle_scripts is true but secret is missing. Run: fortressgd secret generate")
		_mangle_abort = true
		return
	_mangle_secret_hash = FGDMangle.secret_hash(hex_secret)
	# Keyed with a secret-derived key, never the public secret_hash (which only
	# labels the source map).
	var applied: Dictionary = FGDMangle.apply_project(FGDMangle.mangle_key(hex_secret))
	if not applied.get("ok", false):
		push_error("FortressGD: %s" % str(applied.get("error", "mangle failed")))
		_mangle_abort = true
		return
	_mangle_backups = applied.get("backups", {})
	_mangle_mapping = applied.get("mapping", {})
	_mangle_applied = true


func _export_file(path: String, type: String, features: PackedStringArray) -> void:
	if _mangle_abort:
		skip()
		return
	if not features.has(FGDFilters.production_feature_tag()):
		return
	if _late:
		# Only reached by a *.gd the GDScript plugin did not remap to bytecode.
		if FGDFilters.should_skip_forced(path, _include, _exclude):
			skip()
		return
	if FGDFilters.should_skip_before_bytecode(path, _include, _exclude):
		skip()
		return
	if _minify_shaders and FGDShader.is_shader_path(path):
		_export_minified_shader(path)


## Packs the minified text under the same path. With remap false Godot stores
## these bytes in place of the file and applies the preset's encryption filters
## to them (editor/export/editor_export_platform.cpp); the source is not touched.
func _export_minified_shader(path: String) -> void:
	var source := FileAccess.get_file_as_bytes(path)
	var text := source.get_string_from_utf8()
	var body := source
	if body.size() >= 3 and body[0] == 0xEF and body[1] == 0xBB and body[2] == 0xBF:
		body = body.slice(3)
	if FileAccess.get_open_error() != OK or text.trim_prefix(char(0xFEFF)).to_utf8_buffer() != body:
		push_error("FortressGD: cannot minify shader %s: not UTF-8" % path)
		_mangle_abort = true
		skip()
		return
	var result: Dictionary = FGDShader.minify(text)
	if not result.get("ok", false):
		push_error("FortressGD: cannot minify shader %s: %s" % [path, str(result.get("error", ""))])
		_mangle_abort = true
		skip()
		return
	add_file(path, str(result["text"]).to_utf8_buffer(), false)
	skip()


func _export_end() -> void:
	if _late:
		return
	if _mangle_abort:
		# Every file was skipped, but Godot still writes the pack. Refuse the
		# finished artifact (ExportNotifier destructor runs after save_pack).
		# Godot 4 has no way for a plugin to set the export's exit code, so
		# fortressgd export fails on the missing artifact instead.
		push_error("FortressGD: refusing export artifact after mangle abort")
		FGDMangle.refuse_export_artifact(_mangle_export_path)
		# An abort after mangling (a shader that cannot be minified) still puts
		# the scripts back.
		if _mangle_applied:
			FGDMangle.restore(_mangle_backups)
		_mangle_abort = false
		_mangle_applied = false
		_mangle_backups = {}
		_mangle_mapping = {}
		return
	if _mangle_applied:
		FGDMangle.restore(_mangle_backups)
		if _mangle_export_path != "":
			# Source map under <project>/.fortressgd/maps/, never next to the export.
			FGDMangle.write_map(_mangle_export_path, _mangle_secret_hash, _mangle_mapping)
	_mangle_applied = false
	_mangle_backups = {}
	_mangle_mapping = {}


func _load_secret_hex() -> String:
	# Same order as core/secret.py load_secret_hex: the project's
	# .fortressgd.secret first, then FORTRESSGD_SECRET. Keep the two aligned, or a
	# CLI export and an editor export of the same project use different secrets.
	var root := ProjectSettings.globalize_path("res://")
	if not (root.ends_with("/") or root.ends_with("\\")):
		root += "/"
	var path := root + ".fortressgd.secret"
	if FileAccess.file_exists(path):
		var file := FileAccess.open(path, FileAccess.READ)
		if file != null:
			var text := file.get_as_text().strip_edges()
			file.close()
			if text != "":
				return text
	return OS.get_environment("FORTRESSGD_SECRET").strip_edges()
