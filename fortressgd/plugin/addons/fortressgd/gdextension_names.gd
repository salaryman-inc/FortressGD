@tool
extends MainLoop
## The names the project's GDExtensions add to ClassDB (#85, DESIGN.md §9): the
## mangler reserves them for the export, as engine_members.json reserves the
## engine's. The rename map is global, so a script's `var probe_level` would
## otherwise also rename the bare `probe_level` another script reads from an
## extension class.
##
## `fortressgd export` runs this file, outside the project, with the editor that
## exports:
##   godot --headless --path <project> --script <this file> -- <out.json> res://a.gdextension ...
## As a MainLoop (not a SceneTree) it runs no autoload or scene of the project.
## Extensions the editor did not load at startup (a project never opened in the
## editor has no .godot/extension_list.cfg) are loaded here; an editor build has
## initialized every level, so each extension registers all its classes.
## mangle.gd calls collect() in the editor, where it loads nothing.

const FORMAT := 1
const NOT_A_MEMBER := PROPERTY_USAGE_GROUP | PROPERTY_USAGE_SUBGROUP | PROPERTY_USAGE_CATEGORY
const STATUS := {
	GDExtensionManager.LOAD_STATUS_OK: "loaded",
	GDExtensionManager.LOAD_STATUS_FAILED: "failed",
	GDExtensionManager.LOAD_STATUS_ALREADY_LOADED: "loaded",
	GDExtensionManager.LOAD_STATUS_NOT_LOADED: "not loaded",
	GDExtensionManager.LOAD_STATUS_NEEDS_RESTART: "needs a restart",
}


func _initialize() -> void:
	var args := OS.get_cmdline_user_args()
	if args.is_empty():
		printerr("FortressGD: usage: --script gdextension_names.gd -- <out.json> <res://x.gdextension>...")
		return
	var result := collect(args.slice(1), true)
	result["format"] = FORMAT
	var f := FileAccess.open(args[0], FileAccess.WRITE)
	if f == null:
		printerr("FortressGD: cannot write %s" % args[0])
		return
	f.store_string(JSON.stringify(result))
	f.close()


func _process(_delta: float) -> bool:
	return true


## paths: res:// paths of the project's .gdextension files. With load_missing,
## loads those not loaded yet. Returns
## { names: { name: [extension classes that have it] }, failed: { path: reason } }:
## class names, and the methods, properties, signals, constants, enums and enum
## values each extension class declares itself, plus singletons an extension
## registers. failed lists the extensions that are not loaded.
static func collect(paths: Array, load_missing: bool) -> Dictionary:
	var failed := {}
	var loaded := GDExtensionManager.get_loaded_extensions()
	for p in paths:
		var path := str(p)
		if path in loaded:
			continue
		if not load_missing:
			failed[path] = "not loaded"
			continue
		var status := GDExtensionManager.load_extension(path)
		if status != GDExtensionManager.LOAD_STATUS_OK and status != GDExtensionManager.LOAD_STATUS_ALREADY_LOADED:
			failed[path] = str(STATUS.get(status, "load status %d" % status))
	var names := {}
	for c in ClassDB.get_class_list():
		var api := ClassDB.class_get_api_type(c)
		if api != ClassDB.API_EXTENSION and api != ClassDB.API_EDITOR_EXTENSION:
			continue
		var cls := str(c)
		_add(names, cls, cls)
		for m in ClassDB.class_get_method_list(c, true):
			_add(names, str(m["name"]), cls)
		for prop in ClassDB.class_get_property_list(c, true):
			# Group, subgroup and category entries are not names a script uses.
			if int(prop["usage"]) & NOT_A_MEMBER:
				continue
			_add(names, str(prop["name"]), cls)
		for s in ClassDB.class_get_signal_list(c, true):
			_add(names, str(s["name"]), cls)
		for k in ClassDB.class_get_integer_constant_list(c, true):
			_add(names, str(k), cls)
		for e in ClassDB.class_get_enum_list(c, true):
			_add(names, str(e), cls)
	for s in Engine.get_singleton_list():
		var obj := Engine.get_singleton(s)
		if obj == null:
			continue
		var api := ClassDB.class_get_api_type(obj.get_class())
		if api == ClassDB.API_EXTENSION or api == ClassDB.API_EDITOR_EXTENSION:
			_add(names, str(s), obj.get_class())
	return {"names": names, "failed": failed}


static func _add(names: Dictionary, name: String, cls: String) -> void:
	if not names.has(name):
		names[name] = []
	var owners: Array = names[name]
	if not cls in owners:
		owners.append(cls)
