extends Node

var damage_log: Array = []


func _on_player_took_damage(amount: int) -> void:
	damage_log.append(amount)
	print("main saw damage %s, total hits %s" % [amount, GameState.hits_taken])


func _on_hitbox_poked(by: String) -> void:
	print("hitbox poked by %s" % by)


func strike() -> void:
	$Player.apply_damage(3)


func wrap_up() -> void:
	print("finished log=%s" % [damage_log])
	get_tree().quit()
