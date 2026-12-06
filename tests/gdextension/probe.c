/* A minimal GDExtension for tests/test_gdextension_names.py (#85), written
 * against the raw C interface so it builds with a C compiler and nothing else.
 * It registers one class, FgdProbe (a RefCounted), with a method, a property and
 * its accessors, a signal, an enum and a constant: the names the export must keep.
 *
 * gdextension_interface.h is not in the repository: the test writes it with the
 * editor under test (godot --dump-gdextension-interface), then compiles:
 *   cc -std=c11 -O2 -fPIC -shared -fvisibility=hidden -o libfgdprobe.so probe.c */
#include <stdlib.h>
#include <string.h>
#include "gdextension_interface.h"

/* Godot's StringName and String are each one pointer. */
typedef struct { uint8_t data[sizeof(void *)]; } SN;
typedef struct { uint8_t data[sizeof(void *)]; } Str;

static GDExtensionClassLibraryPtr library;
static GDExtensionInterfaceStringNameNewWithLatin1Chars sn_new;
static GDExtensionInterfaceStringNewWithLatin1Chars str_new;
static Str empty_hint;
static GDExtensionInterfaceClassdbConstructObject2 construct_object;
static GDExtensionInterfaceObjectSetInstance set_instance;
static GDExtensionInterfaceClassdbRegisterExtensionClass5 register_class;
static GDExtensionInterfaceClassdbRegisterExtensionClassMethod register_method;
static GDExtensionInterfaceClassdbRegisterExtensionClassProperty register_property;
static GDExtensionInterfaceClassdbRegisterExtensionClassSignal register_signal;
static GDExtensionInterfaceClassdbRegisterExtensionClassIntegerConstant register_constant;
static GDExtensionInterfaceGetVariantFromTypeConstructor variant_from_type;
static GDExtensionInterfaceGetVariantToTypeConstructor type_from_variant;
static GDExtensionVariantFromTypeConstructorFunc int_to_variant;
static GDExtensionTypeFromVariantConstructorFunc variant_to_int;


static SN sn(const char *s) {
	SN r;
	memset(&r, 0, sizeof r);
	sn_new(&r, s, 1);
	return r;
}

typedef struct {
	GDExtensionObjectPtr owner;
	int64_t level;
} Probe;

static SN class_name, parent_name;

static GDExtensionObjectPtr create(void *userdata, GDExtensionBool notify) {
	(void)userdata;
	(void)notify;
	GDExtensionObjectPtr obj = construct_object(&parent_name);
	Probe *p = calloc(1, sizeof *p);
	p->owner = obj;
	set_instance(obj, &class_name, p);
	return obj;
}

static void destroy(void *userdata, GDExtensionClassInstancePtr instance) {
	(void)userdata;
	free(instance);
}

/* probe_ping() -> int, set_probe_level(int), get_probe_level() -> int */
static void ping_call(void *ud, GDExtensionClassInstancePtr inst, const GDExtensionConstVariantPtr *args, GDExtensionInt n, GDExtensionVariantPtr ret, GDExtensionCallError *err) {
	(void)ud; (void)inst; (void)args; (void)n;
	int64_t v = 42;
	int_to_variant(ret, &v);
	err->error = GDEXTENSION_CALL_OK;
}
static void ping_ptr(void *ud, GDExtensionClassInstancePtr inst, const GDExtensionConstTypePtr *args, GDExtensionTypePtr ret) {
	(void)ud; (void)inst; (void)args;
	*(int64_t *)ret = 42;
}
static void get_call(void *ud, GDExtensionClassInstancePtr inst, const GDExtensionConstVariantPtr *args, GDExtensionInt n, GDExtensionVariantPtr ret, GDExtensionCallError *err) {
	(void)ud; (void)args; (void)n;
	int_to_variant(ret, &((Probe *)inst)->level);
	err->error = GDEXTENSION_CALL_OK;
}
static void get_ptr(void *ud, GDExtensionClassInstancePtr inst, const GDExtensionConstTypePtr *args, GDExtensionTypePtr ret) {
	(void)ud; (void)args;
	*(int64_t *)ret = ((Probe *)inst)->level;
}
static void set_call(void *ud, GDExtensionClassInstancePtr inst, const GDExtensionConstVariantPtr *args, GDExtensionInt n, GDExtensionVariantPtr ret, GDExtensionCallError *err) {
	(void)ud; (void)ret;
	if (n < 1) {
		err->error = GDEXTENSION_CALL_ERROR_TOO_FEW_ARGUMENTS;
		err->expected = 1;
		return;
	}
	variant_to_int(&((Probe *)inst)->level, (GDExtensionVariantPtr)args[0]);
	err->error = GDEXTENSION_CALL_OK;
}
static void set_ptr(void *ud, GDExtensionClassInstancePtr inst, const GDExtensionConstTypePtr *args, GDExtensionTypePtr ret) {
	(void)ud; (void)ret;
	((Probe *)inst)->level = *(const int64_t *)args[0];
}

static void method(const char *name, GDExtensionClassMethodCall call, GDExtensionClassMethodPtrCall ptr, int returns, int takes_int) {
	SN m = sn(name), empty = sn(""), arg = sn("value");
	GDExtensionPropertyInfo rinfo = { GDEXTENSION_VARIANT_TYPE_INT, &empty, &empty, 0, &empty_hint, 6 };
	GDExtensionPropertyInfo ainfo = { GDEXTENSION_VARIANT_TYPE_INT, &arg, &empty, 0, &empty_hint, 6 };
	GDExtensionClassMethodArgumentMetadata meta = GDEXTENSION_METHOD_ARGUMENT_METADATA_INT_IS_INT64;
	GDExtensionClassMethodInfo info;
	memset(&info, 0, sizeof info);
	info.name = &m;
	info.call_func = call;
	info.ptrcall_func = ptr;
	info.method_flags = GDEXTENSION_METHOD_FLAGS_DEFAULT;
	info.has_return_value = returns;
	info.return_value_info = returns ? &rinfo : NULL;
	info.return_value_metadata = returns ? meta : GDEXTENSION_METHOD_ARGUMENT_METADATA_NONE;
	info.argument_count = takes_int ? 1 : 0;
	info.arguments_info = takes_int ? &ainfo : NULL;
	info.arguments_metadata = takes_int ? &meta : NULL;
	register_method(library, &class_name, &info);
}

static void initialize(void *userdata, GDExtensionInitializationLevel level) {
	(void)userdata;
	if (level != GDEXTENSION_INITIALIZATION_SCENE) {
		return;
	}
	class_name = sn("FgdProbe");
	parent_name = sn("RefCounted");
	GDExtensionClassCreationInfo5 info;
	memset(&info, 0, sizeof info);
	info.is_exposed = 1;
	info.create_instance_func = create;
	info.free_instance_func = destroy;
	register_class(library, &class_name, &parent_name, &info);

	method("probe_ping", ping_call, ping_ptr, 1, 0);
	method("get_probe_level", get_call, get_ptr, 1, 0);
	method("set_probe_level", set_call, set_ptr, 0, 1);

	SN pname = sn("probe_level"), empty = sn(""), setter = sn("set_probe_level"), getter = sn("get_probe_level");
	GDExtensionPropertyInfo prop = { GDEXTENSION_VARIANT_TYPE_INT, &pname, &empty, 0, &empty_hint, 6 };
	register_property(library, &class_name, &prop, &setter, &getter);

	SN sig = sn("probe_fired");
	register_signal(library, &class_name, &sig, NULL, 0);

	SN mode = sn("ProbeMode"), fast = sn("PROBE_FAST"), slow = sn("PROBE_SLOW"), limit = sn("PROBE_LIMIT");
	register_constant(library, &class_name, &mode, &fast, 0, 0);
	register_constant(library, &class_name, &mode, &slow, 1, 0);
	register_constant(library, &class_name, &empty, &limit, 8, 0);
}

static void deinitialize(void *userdata, GDExtensionInitializationLevel level) {
	(void)userdata;
	(void)level;
}

__attribute__((visibility("default")))
GDExtensionBool fgd_probe_init(GDExtensionInterfaceGetProcAddress get, GDExtensionClassLibraryPtr lib, GDExtensionInitialization *init) {
	library = lib;
	sn_new = (GDExtensionInterfaceStringNameNewWithLatin1Chars)get("string_name_new_with_latin1_chars");
	str_new = (GDExtensionInterfaceStringNewWithLatin1Chars)get("string_new_with_latin1_chars");
	str_new(&empty_hint, "");
	construct_object = (GDExtensionInterfaceClassdbConstructObject2)get("classdb_construct_object2");
	set_instance = (GDExtensionInterfaceObjectSetInstance)get("object_set_instance");
	register_class = (GDExtensionInterfaceClassdbRegisterExtensionClass5)get("classdb_register_extension_class5");
	register_method = (GDExtensionInterfaceClassdbRegisterExtensionClassMethod)get("classdb_register_extension_class_method");
	register_property = (GDExtensionInterfaceClassdbRegisterExtensionClassProperty)get("classdb_register_extension_class_property");
	register_signal = (GDExtensionInterfaceClassdbRegisterExtensionClassSignal)get("classdb_register_extension_class_signal");
	register_constant = (GDExtensionInterfaceClassdbRegisterExtensionClassIntegerConstant)get("classdb_register_extension_class_integer_constant");
	variant_from_type = (GDExtensionInterfaceGetVariantFromTypeConstructor)get("get_variant_from_type_constructor");
	type_from_variant = (GDExtensionInterfaceGetVariantToTypeConstructor)get("get_variant_to_type_constructor");
	int_to_variant = variant_from_type(GDEXTENSION_VARIANT_TYPE_INT);
	variant_to_int = type_from_variant(GDEXTENSION_VARIANT_TYPE_INT);
	init->minimum_initialization_level = GDEXTENSION_INITIALIZATION_SCENE;
	init->initialize = initialize;
	init->deinitialize = deinitialize;
	return 1;
}
