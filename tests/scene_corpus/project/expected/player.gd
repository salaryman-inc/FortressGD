extends Node2D

signal _fa257d809eb(_f7dfb7e8c57: int)

@export var _f1d4110a180: float = 10.0
@export_range(0, 100) var _f64d7bd242f: int = 5
@export var weapon: Weapon
@export var _f8b18b7b200: Node
var health: int = 0


func _ready() -> void:
	health = _f64d7bd242f
	var _f18805fb0a0 := weapon.describe() if weapon != null else "none"
	var _f0b5275aa8b := str(_f8b18b7b200.get_path()) if _f8b18b7b200 != null else "none"
	print("%s ready speed=%s health=%s weapon=%s buddy=%s" % [name, _f1d4110a180, health, _f18805fb0a0, _f0b5275aa8b])


func apply_damage(_f7dfb7e8c57: int) -> void:
	health -= _f7dfb7e8c57
	_fa257d809eb.emit(_f7dfb7e8c57)
	_f6104d072b3.record_hit(_f7dfb7e8c57)
