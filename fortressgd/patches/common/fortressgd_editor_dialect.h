/**************************************************************************/
/*  fortressgd_editor_dialect.h                                           */
/**************************************************************************/
/* The shared FortressGD export editor's dialect values (DESIGN.md §18.5). */
/**************************************************************************/

/* `fortressgd templates build --editor` installs this file as core/dialect.gen.h
 * in place of a generated header. The editor it builds is the same for every
 * project: nothing project-specific is compiled in.
 *
 * `fortressgd export` passes the project's pack magic and index-record field
 * order in FORTRESSGD_PACK_PARAMS for the length of one export:
 *
 *     FORTRESSGD_PACK_PARAMS=1:<magic, 8 lowercase hex digits>:<field order, 4 digits>
 *
 * for example 1:9f3c1a77:2013. The pack AES key arrives in
 * GODOT_SCRIPT_ENCRYPTION_KEY, as for a stock export. The editor needs no opcode
 * tables: a pack carries GDScript as tokens, and the template compiles them.
 *
 * Unset or empty: stock magic and field order, so the editor reads and writes
 * stock packs. Set but malformed: the editor exits with status 2 at startup,
 * before it opens a project, so it never writes a pack with the wrong values.
 *
 * With [production].nameless_bytecode = true, `fortressgd export` also sets
 *
 *     FORTRESSGD_NAMELESS=1
 *
 * for that export, and the editor writes GDScript bytecode without the stock
 * identifier and line tables (0003-nameless-bytecode.patch, compiled in with
 * FORTRESSGD_NAMELESS_EXPORT). Unset, empty or 0: stock bytecode, so a project
 * that did not opt in gets the stock tables from the same editor. Anything else:
 * exit with status 2 at startup, as above. */

#ifndef FORTRESSGD_DIALECT_GEN_H
#define FORTRESSGD_DIALECT_GEN_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FORTRESSGD_PACK_PARAMS_ENV "FORTRESSGD_PACK_PARAMS"
#define FORTRESSGD_STOCK_PACK_MAGIC 0x43504447u

struct FortressgdPackParams {
	uint32_t magic;
	uint8_t perm[4];
};

/* Parses FORTRESSGD_PACK_PARAMS. Returns 0 and fills r_params, or returns 1 and
 * leaves the stock values in r_params. Reads p_text one character at a time and
 * stops at the first one that does not fit, so it never reads past the end. */
inline int fortressgd_parse_pack_params(const char *p_text, FortressgdPackParams *r_params) {
	r_params->magic = FORTRESSGD_STOCK_PACK_MAGIC;
	for (int i = 0; i < 4; i++) {
		r_params->perm[i] = (uint8_t)i;
	}
	if (p_text == nullptr || p_text[0] == 0) {
		return 0;
	}
	if (p_text[0] != '1' || p_text[1] != ':') {
		return 1;
	}
	const char *p = p_text + 2;
	uint32_t magic = 0;
	for (int i = 0; i < 8; i++) {
		const char c = p[i];
		uint32_t digit;
		if (c >= '0' && c <= '9') {
			digit = (uint32_t)(c - '0');
		} else if (c >= 'a' && c <= 'f') {
			digit = (uint32_t)(c - 'a' + 10);
		} else {
			return 1;
		}
		magic = (magic << 4) | digit;
	}
	p += 8;
	if (*p != ':') {
		return 1;
	}
	p++;
	uint8_t perm[4];
	unsigned seen = 0;
	for (int i = 0; i < 4; i++) {
		const char c = p[i];
		if (c < '0' || c > '3') {
			return 1;
		}
		const unsigned field = (unsigned)(c - '0');
		if (seen & (1u << field)) {
			return 1;
		}
		seen |= 1u << field;
		perm[i] = (uint8_t)field;
	}
	if (p[4] != 0) {
		return 1;
	}
	/* A dialect magic is never 0 or stock GDPC (generator/dialect.py). */
	if (magic == 0 || magic == FORTRESSGD_STOCK_PACK_MAGIC) {
		return 1;
	}
	r_params->magic = magic;
	for (int i = 0; i < 4; i++) {
		r_params->perm[i] = perm[i];
	}
	return 0;
}

/* Parsed once. The first call is at startup (below). */
inline const FortressgdPackParams &fortressgd_pack_params() {
	static const FortressgdPackParams params = []() {
		FortressgdPackParams parsed;
		if (fortressgd_parse_pack_params(getenv(FORTRESSGD_PACK_PARAMS_ENV), &parsed) != 0) {
			fprintf(stderr, "FortressGD: " FORTRESSGD_PACK_PARAMS_ENV " is malformed; refusing to read or write packs.\n");
			fflush(stderr);
			_Exit(2);
		}
		return parsed;
	}();
	return params;
}

#define FORTRESSGD_NAMELESS_ENV "FORTRESSGD_NAMELESS"

/* Parses FORTRESSGD_NAMELESS. Returns 0 and sets r_on, or returns 1 and leaves
 * r_on false. */
inline int fortressgd_parse_nameless(const char *p_text, bool *r_on) {
	*r_on = false;
	if (p_text == nullptr || p_text[0] == 0) {
		return 0;
	}
	if ((p_text[0] != '0' && p_text[0] != '1') || p_text[1] != 0) {
		return 1;
	}
	*r_on = p_text[0] == '1';
	return 0;
}

/* Whether this export writes nameless bytecode. Parsed once, like the pack
 * parameters. */
inline bool fortressgd_nameless_export() {
	static const bool on = []() {
		bool parsed;
		if (fortressgd_parse_nameless(getenv(FORTRESSGD_NAMELESS_ENV), &parsed) != 0) {
			fprintf(stderr, "FortressGD: " FORTRESSGD_NAMELESS_ENV " is malformed; refusing to write bytecode.\n");
			fflush(stderr);
			_Exit(2);
		}
		return parsed;
	}();
	return on;
}

/* Every file that includes this header checks the variables during static
 * initialisation, so a malformed value stops the editor before main(). Each parse
 * itself runs once. FORTRESSGD_NAMELESS is read only in an editor built with
 * FORTRESSGD_NAMELESS_EXPORT, so its name is in the binary exactly when the
 * nameless save path is: the build checks for it (entrypoint.sh). */
#ifdef FORTRESSGD_NAMELESS_EXPORT
[[maybe_unused]] static const bool fortressgd_pack_params_checked = (fortressgd_pack_params(), fortressgd_nameless_export(), true);
#else
[[maybe_unused]] static const bool fortressgd_pack_params_checked = (fortressgd_pack_params(), true);
#endif

#define FGD_PACK_MAGIC (fortressgd_pack_params().magic)
#define FGD_INDEX_PERM (fortressgd_pack_params().perm)

/* No pack key is compiled in. The editor's own pack reader gets the zero key, as
 * a stock editor built without SCRIPT_AES256_ENCRYPTION_KEY does; exporting
 * never reads an encrypted pack. fortressgd_kdf.cpp (patch 0001) calls this in
 * both builds; the template build defines it in the generated fortressgd_gen.cpp
 * (generator v2, §18.3). */
inline void fgd_derive_key(uint8_t r_key[32]) {
	memset(r_key, 0, 32);
}

/* The messages a template decodes in fgd_message() (fortressgd_gen_api.h). The
 * editor never ships, so it keeps them as plain text. Ids and texts must match
 * fortressgd/generator/messages.py. */
#define FGD_MESSAGE_MAX 96
enum {
	FGD_MSG_ENC_DIR = 0,
	FGD_MSG_ENC_FILE = 1,
	FGD_MSG_ENC_FILE_ERR = 2,
	FGD_MSG_SIG_SPARSE = 3,
	FGD_MSG_SIG_NO_FIELD = 4,
	FGD_MSG_SIG_MISSING = 5,
	FGD_MSG_SIG_FAILED = 6,
	FGD_MSG_SIGNED_MD5 = 7,
};
inline void fgd_message(uint32_t p_id, char r_msg[FGD_MESSAGE_MAX]) {
	static const char *const messages[] = {
		"Can't open encrypted pack directory.",
		"Can't open encrypted pack-referenced file \"%s\" from pack \"%s\".",
		"Can't open encrypted pack-referenced file \"%s\" from pack \"%s\" due to error \"%s\".",
		"Pack signatures are not supported for encrypted sparse bundles.",
		"Pack signature required, but this pack format has no signature field.",
		"Pack signature missing.",
		"Pack signature check failed.",
		"File \"%s\" does not match the signed index of pack \"%s\".",
	};
	r_msg[0] = 0;
	if (p_id < sizeof(messages) / sizeof(messages[0])) {
		snprintf(r_msg, FGD_MESSAGE_MAX, "%s", messages[p_id]);
	}
}

/* The editor is built without FORTRESSGD_SIGN_PACKS; `fortressgd export` signs
 * packs itself. These only satisfy the patches that name them. */
static const uint8_t FGD_PACK_PUBKEY[32] = {};
#ifndef FGD_REQUIRE_PACK_SIGNATURE
#define FGD_REQUIRE_PACK_SIGNATURE 0
#endif

#endif /* FORTRESSGD_DIALECT_GEN_H */
