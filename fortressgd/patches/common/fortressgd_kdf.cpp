/**************************************************************************/
/*  fortressgd_kdf.cpp                                                    */
/**************************************************************************/
/* FortressGD pack key: decoded by generator v2's fgd_derive_key (§18.3).   */
/**************************************************************************/

#include "fortressgd_kdf.h"

#include "dialect.gen.h"

void fortressgd_wipe(void *p, size_t n) {
	volatile uint8_t *v = static_cast<volatile uint8_t *>(p);
	for (size_t i = 0; i < n; i++) {
		v[i] = 0;
	}
}

/* The pack AES key, FGD-KDF-1(secret, salt), is decoded by fgd_derive_key() from
 * the per-build generated code in fortressgd_gen.cpp (generator v2). The project
 * secret is never compiled in, so nothing in the binary yields the secret or the
 * pack-signing seed. The editor build compiles in no key, so its fgd_derive_key()
 * returns zeros. */
void fortressgd_derive_key(uint8_t r_key[32]) {
	fgd_derive_key(r_key);
}

/* FortressGD's runtime messages, the stock key-load messages KeyDot-class scanners
 * use as anchors among them, are decoded by fgd_message() from the generated code
 * (fortressgd_gen_api.h), so none is stored as text. A fixed encoding here would be
 * the same in every template, and the optimizer folds it back into plain text. */
String fortressgd_msg(uint32_t p_id) {
	char buf[FGD_MESSAGE_MAX];
	fgd_message(p_id, buf);
	buf[FGD_MESSAGE_MAX - 1] = 0;
	return String::utf8(buf);
}
