extends Node2D

signal took_damage(amount: int)

@export var move_speed: float = 10.0
@export_range(0, 100) var max_health: int = 5
@export var weapon: Weapon
@export var buddy: Node
var health: int = 0


func _ready() -> void:
	health = max_health
	var gear := weapon.describe() if weapon != null else "none"
	var pal := str(buddy.get_path()) if buddy != null else "none"
	print("%s ready speed=%s health=%s weapon=%s buddy=%s" % [name, move_speed, health, gear, pal])


func apply_damage(amount: int) -> void:
	health -= amount
	took_damage.emit(amount)
	GameState.record_hit(amount)
