extends Node
func _ready():
	var err := OK
	print("ok? ", err == OK, " ", smoothstep(0.0, 1.0, 0.5))
	get_tree().quit()
