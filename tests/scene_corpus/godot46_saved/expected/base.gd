extends Node2D
signal _f2b6a06b9dd(amount: int)
@export var _f47a3b99ebe: int = 10
@export var _f840d3c9243: Array[Node] = []
@export var _f8a998a2245: Dictionary[String, int] = {}
@export_range(0, 5) var _f5535ccfa17: int = 0
var _f77333c3a42 := 0
func _f11b06b7cd9(amount: int, _f017c53cb43: bool) -> void:
	_f77333c3a42 -= amount
	print("apply_hit ", amount, " ", _f017c53cb43, " max_hp=", _f47a3b99ebe, " tier=", _f5535ccfa17, " friends=", _f840d3c9243.size(), " kv=", _f8a998a2245)
	_f2b6a06b9dd.emit(amount)
