extends FgdProbe
## Uses the extension class's members by bare name.

var heard := 0


func describe() -> String:
	set_probe_level(5)
	probe_fired.connect(_count)
	probe_fired.emit()
	return "level=%d ping=%d limit=%d heard=%d" % [probe_level, probe_ping(), PROBE_LIMIT, heard]


func _count() -> void:
	heard += 1
