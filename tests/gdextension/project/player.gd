extends RefCounted
## Declares four names FgdProbe also has. The rename map is global: renaming
## them here renames gadget.gd's bare uses of FgdProbe's members too.

signal probe_fired
const PROBE_LIMIT := 99
var probe_level := 3
var heard := 0


func probe_ping() -> int:
	probe_fired.emit()
	return probe_level + PROBE_LIMIT


func report() -> String:
	probe_fired.connect(_count)
	return "ping=%d heard=%d" % [probe_ping(), heard]


func _count() -> void:
	heard += 1
