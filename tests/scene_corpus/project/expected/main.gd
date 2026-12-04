extends Node

var _f5032e21b4c: Array = []


func _f66d7c2fe24(_f7dfb7e8c57: int) -> void:
	_f5032e21b4c.append(_f7dfb7e8c57)
	print("main saw damage %s, total hits %s" % [_f7dfb7e8c57, _f6104d072b3.hits_taken])


func _f0903801828(_fabad071062: String) -> void:
	print("hitbox poked by %s" % _fabad071062)


func _fab5e2ba47f() -> void:
	$Player.apply_damage(3)


func _f7ee07f9c92() -> void:
	print("finished log=%s" % [_f5032e21b4c])
	get_tree().quit()
