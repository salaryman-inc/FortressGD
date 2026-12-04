extends CharacterBody2D


func _physics_process(_f614a02e4b5: float) -> void:
	
	
	velocity.x = 50.0
	move_and_slide()
	print("player velocity ", velocity)
	get_tree().quit()
