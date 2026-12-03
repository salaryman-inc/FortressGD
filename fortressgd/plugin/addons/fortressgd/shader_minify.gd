@tool
extends RefCounted
## Shader minifier for editor exports (#32, DESIGN.md §9.1).
## Same algorithm and output as core/shader_minify.py, which explains the rules;
## tests/shader_corpus holds the two to the same output.

const SHADER_SUFFIXES := [".gdshader", ".gdshaderinc"]
const SPACE := " \t\r"
const OPS3 := ["<<=", ">>=", "@@>", "@@<"]
const OPS2 := [
	"//", "/*", "*/", "==", "!=", "<=", ">=", "<<", ">>", "&&", "||", "^^",
	"++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "##", "@@",
]


static func is_shader_path(path: String) -> bool:
	var lower := path.to_lower()
	for suffix in SHADER_SUFFIXES:
		if lower.ends_with(suffix):
			return true
	return false


## {ok: true, text} or {ok: false, error}.
static func minify(text: String) -> Dictionary:
	var bom := ""
	if text.begins_with(char(0xFEFF)):
		bom = char(0xFEFF)
		text = text.substr(1)
	var stripped := strip_comments(text)
	if not stripped.get("ok", false):
		return stripped
	var lines: PackedStringArray = str(stripped["text"]).split("\n")
	var out := PackedStringArray()
	var in_directive := false
	for raw in lines:
		var line: String = raw
		if in_directive or line.lstrip(" \t").begins_with("#"):
			var continued := in_directive
			if not continued:
				line = line.lstrip(" \t")
			in_directive = line.ends_with("\\")
			if not in_directive:
				line = _directive_line(line)
			# An empty line that ends a continuation stays: dropping it would
			# pull the next line into the directive.
			if line != "" or continued:
				out.append(line)
			continue
		var tokens := tokenize(line)
		if tokens.is_empty():
			continue
		var joined := _join(tokens)
		if not _same(tokenize(joined), tokens):
			return {"ok": false, "error": "internal error: minified line reads differently: " + joined}
		out.append(joined)
	var result := bom
	for part in out:
		result += part + "\n"
	return {"ok": true, "text": result}


## Godot's CommentRemover: comments removed, their newlines kept.
static func strip_comments(text: String) -> Dictionary:
	var out := PackedStringArray()
	var i := 0
	var n := text.length()
	var in_string := false
	while i < n:
		var c := text[i]
		var next: String = text[i + 1] if i + 1 < n else ""
		if c == "\"":
			in_string = not in_string
			out.append(c)
			i += 1
		elif not in_string and c == "/" and next == "/":
			var end := text.find("\n", i + 2)
			if end == -1:
				i = n
			else:
				out.append("\n")
				i = end + 1
		elif not in_string and c == "/" and next == "*":
			var end := text.find("*/", i + 2)
			if end == -1:
				return {"ok": false, "error": "line %d: unterminated /* comment" % (_count_newlines(text, 0, i) + 1)}
			out.append("\n".repeat(_count_newlines(text, i + 2, end)))
			i = end + 2
		elif not in_string and c == "*" and next == "/":
			return {"ok": false, "error": "line %d: */ without a matching /*" % (_count_newlines(text, 0, i) + 1)}
		else:
			out.append(c)
			i += 1
	return {"ok": true, "text": "".join(out)}


## Tokens of one line of shader code; spaces, tabs and CR separate them.
static func tokenize(line: String) -> PackedStringArray:
	var tokens := PackedStringArray()
	var i := 0
	var n := line.length()
	while i < n:
		var c := line[i]
		if SPACE.contains(c):
			i += 1
			continue
		var j := i + 1
		if c == "\"":
			while j < n and line[j] != "\"":
				if line[j] == "\\" and j + 1 < n and (line[j + 1] == "\"" or line[j + 1] == "\\"):
					j += 2
				else:
					j += 1
			j = j + 1 if j < n else i + 1
		elif _is_digit(c) or (c == "." and i + 1 < n and _is_digit(line[i + 1])):
			while j < n:
				if "eEpP".contains(line[j]) and j + 1 < n and (line[j + 1] == "+" or line[j + 1] == "-"):
					j += 2
				elif _is_word(line[j]) or line[j] == ".":
					j += 1
				else:
					break
		elif _is_word(c):
			while j < n and _is_word(line[j]):
				j += 1
		elif OPS3.has(line.substr(i, 3)):
			j = i + 3
		elif OPS2.has(line.substr(i, 2)):
			j = i + 2
		tokens.append(line.substr(i, j - i))
		i = j
	return tokens


static func _join(tokens: PackedStringArray) -> String:
	var out := ""
	var prev := ""
	for tok in tokens:
		if prev != "" and not _same(tokenize(prev + tok), PackedStringArray([prev, tok])):
			out += " "
		out += tok
		prev = tok
	return out


## Trailing spaces go unless that would leave a backslash at the end: Godot
## reads a continuation only where "\" is right before the newline.
static func _directive_line(line: String) -> String:
	var trimmed := line.rstrip(SPACE)
	if trimmed.ends_with("\\") and trimmed != line:
		return line
	return trimmed


static func _same(a: PackedStringArray, b: PackedStringArray) -> bool:
	if a.size() != b.size():
		return false
	for k in a.size():
		if a[k] != b[k]:
			return false
	return true


static func _count_newlines(text: String, from: int, to: int) -> int:
	var count := 0
	for k in range(from, to):
		if text[k] == "\n":
			count += 1
	return count


static func _is_digit(c: String) -> bool:
	return c >= "0" and c <= "9"


static func _is_word(c: String) -> bool:
	return (c >= "a" and c <= "z") or (c >= "A" and c <= "Z") or (c >= "0" and c <= "9") or c == "_"
