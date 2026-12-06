extends SceneTree
## Runs the editor plugin's mangler (mangle.gd apply_project) on the project in
## place, as an editor export does, for tests/test_gdextension_names.py (#85).
## The test copies it into addons/, which the mangler only scans. Prints
## FGD_MAPPING <json of the original names it renamed> and the collector's view
## of the loaded extensions as FGD_NAMES <json>.

const FGDMangle := preload("res://addons/fortressgd/mangle.gd")
const FGDExtensionNames := preload("res://addons/fortressgd/gdextension_names.gd")


func _init() -> void:
	var found: Dictionary = FGDExtensionNames.collect(Array(FGDMangle.gdextension_paths()), false)
	print("FGD_NAMES " + JSON.stringify(found))
	var result: Dictionary = FGDMangle.apply_project(FGDMangle.mangle_key("00".repeat(32)))
	if not result.get("ok", false):
		printerr("FGD_ERROR " + str(result.get("error", "")))
		quit(1)
		return
	var mapping: Dictionary = result["mapping"]
	var keys: Array = mapping.keys()
	keys.sort()
	print("FGD_MAPPING " + JSON.stringify(keys))
	quit()
