extends Node2D

# Followed: set in main.tscn on this node.
@export var spawn_rate: float = 1.0
# Not followed: a Label (no user script) in main.tscn sets a property of this name.
var autowrap_mode := 0
# Not followed: animated by a track in anims/blink.tres, which no mixer in a scene owns.
@export var glow: float = 0.0
# Not followed: the method of a connection to a node outside this scene.
func on_outside() -> void:
	pass
# Not followed: named in the source of a built-in script.
func ping() -> void:
	pass
# Not followed: a track whose mixer has an absolute root_node.
var tint_level := 0.0
# Not followed: named by an addon script.
var addon_hook := 1
# Not followed: Scoreboard is reached by path in main.tscn.
func _ready() -> void:
	print(spawn_rate, autowrap_mode, glow, tint_level, addon_hook, Scoreboard)
