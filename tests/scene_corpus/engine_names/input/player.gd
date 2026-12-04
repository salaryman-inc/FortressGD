extends CharacterBody2D


func _physics_process(_delta: float) -> void:
	# The engine's own velocity: a user declaration named velocity elsewhere must
	# not rename it.
	velocity.x = 50.0
	move_and_slide()
	print("player velocity ", velocity)
	get_tree().quit()
