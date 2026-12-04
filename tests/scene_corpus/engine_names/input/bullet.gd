extends Area2D

@export var velocity: Vector2 = Vector2.ZERO
@export var spin: float = 0.0


func _ready() -> void:
	print("bullet velocity ", velocity, " spin ", spin)
