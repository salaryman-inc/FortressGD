class_name Weapon
extends Resource

@export var damage_amount: int = 1
@export var weapon_title: String = "Stick"


func describe() -> String:
	return "%s:%d" % [weapon_title, damage_amount]
