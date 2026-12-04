extends Node2D

signal _f6116f9282a(_fabad071062: String)


func _ready() -> void:
	_f6116f9282a.emit.call_deferred(get_parent().name)
