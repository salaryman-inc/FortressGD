extends SceneTree


func _init() -> void:
	print("player " + preload("res://player.gd").new().report())
	print("gadget " + preload("res://gadget.gd").new().describe())
	quit()
