extends Node

var hits_taken := 0


func record_hit(amount: int) -> void:
	hits_taken += amount
