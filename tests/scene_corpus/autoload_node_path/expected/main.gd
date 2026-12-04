extends Node


func _ready() -> void:
	print("direct ", GameState.score)
	var _f1f175f0232 = $"/root/GameState"
	print("via path ", _f1f175f0232 != null, " ", _f1f175f0232.score if _f1f175f0232 else -1)
	get_tree().quit()
