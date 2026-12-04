extends Node
func on_got_hit(amount: int, tag: String) -> void:
	print("on_got_hit ", amount, " ", tag)
	get_tree().quit()
