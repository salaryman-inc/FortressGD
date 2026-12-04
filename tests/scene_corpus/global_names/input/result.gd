extends RefCounted
enum Status { OK, FAILED }
func smoothstep(a: float, b: float, t: float) -> float:
	return a + (b - a) * t
