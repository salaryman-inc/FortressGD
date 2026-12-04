extends Node2D


@export var _f859d9553c4: float = 1.0

var autowrap_mode := 0

@export var glow: float = 0.0

func on_outside() -> void:
	pass

func ping() -> void:
	pass

var tint_level := 0.0

var addon_hook := 1

func _ready() -> void:
	print(_f859d9553c4, autowrap_mode, glow, tint_level, addon_hook, Scoreboard)
