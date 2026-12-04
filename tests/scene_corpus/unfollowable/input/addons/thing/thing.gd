extends Node

func poke(target: Object) -> void:
	target.set_meta("addon_hook", 1)
