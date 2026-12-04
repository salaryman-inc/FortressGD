extends Node


func _ready() -> void:
	print("direct ", GameState.score)
	var gs = $"/root/GameState"
	print("via path ", gs != null, " ", gs.score if gs else -1)
	get_tree().quit()
