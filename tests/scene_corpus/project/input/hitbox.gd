extends Node2D

signal poked(by: String)


func _ready() -> void:
	poked.emit.call_deferred(get_parent().name)
