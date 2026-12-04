/**************************************************************************/
/*  fortressgd_gen_api.h                                                  */
/**************************************************************************/

#pragma once

#include <cstddef>
#include <cstdint>

// Fixed boundary between patched Godot and the per-build generated code
// (DESIGN.md §18.3). Patched Godot calls only the functions declared here;
// it never includes generated content, so a new project's generated files
// never invalidate Godot's object files (§18.4).
//
// The generator emits fortressgd_gen.cpp (one or more files) with definitions
// of these functions. Each definition stores its value encoded and decodes it
// through generated routines; none holds the project secret, the salt or the
// signing seed. See fortressgd/generator/ for the producing side and its
// interpreter, which the tests check against the compiled output and FGD-KDF-1.
//
// The security switches (FGD_REQUIRE_PACK_SIGNATURE, dialect on/off, opcode map
// on/off) stay compile-time flags passed to the build, never values returned
// from here: in data one flipped byte would turn a check off.

// Number of GDScript VM opcodes the opcode tables cover. A compile-time
// constant so callers can size the buffers passed to fgd_opcode_tables().
#ifndef FGD_OPCODE_COUNT
#define FGD_OPCODE_COUNT 158
#endif

// Reconstruct the 32-byte pack AES key, FGD-KDF-1(secret, salt), into r_key.
// The decoded key lives only in the caller's buffer; wipe it when done.
void fgd_derive_key(uint8_t r_key[32]);

// Reconstruct the 32-byte string key into r_key: HKDF-SHA256(secret, salt,
// "fortressgd.strings.aes.v1"), with the pack key's salt. The template decrypts
// the String, StringName and NodePath constants the shared export editor
// encrypted with it (0007-string-table.patch, #19). Wipe it when done.
void fgd_string_key(uint8_t r_key[32]);

// The dialect pack magic (never the stock "GDPC" value 0x43504447).
uint32_t fgd_pack_magic();

// Permutation of the pack index record fields (ofs, size, md5, flags) into
// r_perm[4]: r_perm[i] is the stored position of original field i.
void fgd_index_perm(uint8_t r_perm[4]);

// Fill the GDScript VM opcode map and its inverse. Both buffers hold
// FGD_OPCODE_COUNT entries. r_map[original] is the stored opcode;
// r_unmap[stored] is the original. Decode once at startup into a heap table so
// VM dispatch cost is unchanged.
void fgd_opcode_tables(uint16_t r_map[FGD_OPCODE_COUNT], uint16_t r_unmap[FGD_OPCODE_COUNT]);

// The 32-byte Ed25519 public key that signed packs are verified against.
void fgd_pack_pubkey(uint8_t r_pubkey[32]);

// FortressGD's own runtime messages, the ones the patches print when a pack does
// not open or a signature check fails. The generated code stores them encoded
// like every other value, so a template holds no fixed FortressGD string and none
// of the stock messages KeyDot-class scanners use as anchors (#20). The ids and
// texts are fortressgd/generator/messages.py; the editor's copy in
// fortressgd_editor_dialect.h must match.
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

// Write message p_id, NUL-terminated, into r_msg. An unknown id writes "".
void fgd_message(uint32_t p_id, char r_msg[FGD_MESSAGE_MAX]);
