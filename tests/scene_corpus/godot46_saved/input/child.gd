extends "res://base.gd"
@export var armor: float = 1.0


func apply_hit(amount: int, crit: bool) -> void:
	print("armor=", armor)
	super(amount, crit)
