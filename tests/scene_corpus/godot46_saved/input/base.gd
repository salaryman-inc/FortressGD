extends Node2D
signal got_hit(amount: int)
@export var max_hp: int = 10
@export var friends: Array[Node] = []
@export var kv: Dictionary[String, int] = {}
@export_range(0, 5) var tier: int = 0
var hp_now := 0
func apply_hit(amount: int, crit: bool) -> void:
	hp_now -= amount
	print("apply_hit ", amount, " ", crit, " max_hp=", max_hp, " tier=", tier, " friends=", friends.size(), " kv=", kv)
	got_hit.emit(amount)
