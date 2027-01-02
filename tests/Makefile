# Host test suite for the DFC core.
#
# The core is platform-neutral; port/host supplies the platform interface so a
# workstation can run the same engine the firmware runs.
#
#   make test           all unit suites with the selected crypto backend
#   make test-backends  all unit suites with mbedTLS, then tiny-crypto-c
#   make test SANITIZE=address,undefined       under ASan and UBSan (gcc or clang)
#   make test CC=clang SANITIZE=memory         under MSan (clang, Linux only)
#   make test RELEASE=1 optimised with NDEBUG, as a shipped library is built
#
# Every binary is rebuilt when a header, this file or the flags change.
#
CORE  := ../src
PORT  := ../port
HOST  := ../port/host

CFLAGS  += -std=c11 -Wall -Wextra -Wredundant-decls -I$(CORE) -I$(PORT) -I$(HOST) -Imunit
WERROR ?= 1
ifneq ($(filter 1 yes true,$(WERROR)),)
CFLAGS += -Werror
endif

# Clang source-based coverage. The public coverage entry point builds in an
# isolated copy, so these instrumented binaries never replace a developer's
# normal or sanitizer build.
COVERAGE ?=
ifneq ($(strip $(COVERAGE)),)
COVERAGE_FLAGS := -O0 -g -fprofile-instr-generate -fcoverage-mapping
CFLAGS  += $(COVERAGE_FLAGS)
LDFLAGS += -fprofile-instr-generate
endif

# A release build compiles assertions out. The suite must pass either way, so
# no assertion may carry an effect the engine depends on.
RELEASE ?=
ifneq ($(strip $(RELEASE)),)
CFLAGS  += -DNDEBUG -O2
endif

CRYPTO_BACKEND  ?= mbedtls
TINY_CRYPTO_DIR ?= ../dependencies/tiny-crypto-c
TINY_AES_SBOX_MODE ?= constant_time
TINY_DES_SBOX_MODE ?= constant_time

# The TLV reader comes from tiny-crypto-c whichever library does the crypto.
ifeq ($(wildcard $(TINY_CRYPTO_DIR)/src/common.c),)
$(error tiny-crypto-c not found at $(TINY_CRYPTO_DIR); set TINY_CRYPTO_DIR)
endif
ifeq ($(shell ../scripts/verify-tiny-crypto.sh $(TINY_CRYPTO_DIR) >/dev/null 2>&1 && echo yes),)
$(error tiny-crypto-c must match tiny-crypto-c.rev and have clean sources)
endif
CFLAGS += -I$(TINY_CRYPTO_DIR)/src -DTC_ENABLE_TLV=1 \
	-DTC_TLV_READ_PROFILES=1 -DTC_TLV_HEADER_PROFILES=1 -DTC_TLV_CURSOR_PROFILES=0 \
	-DTC_TLV_WALK_PROFILES=0 -DTC_TLV_TREE_PROFILES=0 -DTC_TLV_STREAM_PROFILES=0 \
	-DTC_TLV_ENCODE_PROFILES=0

ifeq ($(CRYPTO_BACKEND),mbedtls)
CRYPTO_SRC := $(TINY_CRYPTO_DIR)/src/tlv.c
CFLAGS  += -DTC_ENABLE_AES=0 -DTC_ENABLE_DES=0 -DTC_ENABLE_AN10922=0 -DTC_ENABLE_CRC=0 -DTC_ENABLE_SHA256=0
CFLAGS  += -DDFC_CRYPTO_BACKEND_MBEDTLS=1
LDFLAGS += -lmbedcrypto
MBEDTLS_PREFIX := $(firstword $(wildcard /opt/homebrew/opt/mbedtls@3 /usr/local/opt/mbedtls@3))
ifneq ($(MBEDTLS_PREFIX),)
CFLAGS  += -I$(MBEDTLS_PREFIX)/include
LDFLAGS += -L$(MBEDTLS_PREFIX)/lib
endif
else ifeq ($(CRYPTO_BACKEND),tiny)
CFLAGS += -DDFC_CRYPTO_BACKEND_TINY=1 \
	-DTC_ENABLE_AES=1 -DTC_AES_ENABLE_CBC=1 -DTC_AES_ENABLE_CTR=0 \
	-DTC_AES_ENABLE_CMAC=1 -DTC_AES_CMAC_GENERATE_STREAM_WIDTHS=1 -DTC_AES_SBOX_MODE=TC_AES_SBOX_MODE_$(shell echo $(TINY_AES_SBOX_MODE) | tr a-z A-Z) \
	-DTC_ENABLE_DES=1 -DTC_DES_ENABLE_ECB=1 -DTC_DES_ENABLE_CBC=1 -DTC_DES_ENABLE_CTR=0 \
	-DTC_DES_ENABLE_CMAC=1 -DTC_FOOTGUN_SINGLE_DES=1 -DTC_FOOTGUN_DES_WEAK_KEYS=1 \
	-DTC_DES_SBOX_MODE=TC_DES_SBOX_MODE_$(shell echo $(TINY_DES_SBOX_MODE) | tr a-z A-Z) -DTC_ENABLE_AN10922=1 \
	-DTC_AN10922_ENABLE_AES128=1 -DTC_AN10922_ENABLE_TDEA2=1 -DTC_AN10922_ENABLE_TDEA3=1 \
	-DTC_DES_ENABLE_TDES=1 -DTC_ENABLE_CRC=1 -DTC_CRC_ENABLE_16=1 -DTC_CRC_ENABLE_32=1 \
	-DTC_ENABLE_SHA256=0
CRYPTO_SRC := $(TINY_CRYPTO_DIR)/src/tlv.c $(TINY_CRYPTO_DIR)/src/common.c $(TINY_CRYPTO_DIR)/src/block_modes.c \
	$(TINY_CRYPTO_DIR)/src/mac_core.c \
	$(TINY_CRYPTO_DIR)/src/an10922.c \
	$(TINY_CRYPTO_DIR)/src/crc.c \
	$(TINY_CRYPTO_DIR)/src/aes.c $(TINY_CRYPTO_DIR)/src/aes_cmac.c $(TINY_CRYPTO_DIR)/src/aes_mac.c $(TINY_CRYPTO_DIR)/src/aes_modes.c \
	$(TINY_CRYPTO_DIR)/src/des.c $(TINY_CRYPTO_DIR)/src/des_mac.c $(TINY_CRYPTO_DIR)/src/des_modes.c
else
$(error CRYPTO_BACKEND must be 'mbedtls' or 'tiny')
endif

# Sanitizers: empty (off), "address,undefined" (gcc or clang), or "memory"
# (clang on Linux). munit forks each case, so a sanitizer abort fails that
# case and its report is printed with the failure.
SANITIZE ?=
ifneq ($(strip $(SANITIZE)),)
SAN_FLAGS := -fsanitize=$(SANITIZE) -fno-omit-frame-pointer -g -O1
ifneq ($(findstring undefined,$(SANITIZE)),)
SAN_FLAGS += -fno-sanitize-recover=all
endif
ifneq ($(findstring memory,$(SANITIZE)),)
SAN_FLAGS += -fsanitize-memory-track-origins
endif
CFLAGS  += $(SAN_FLAGS)
LDFLAGS += -fsanitize=$(SANITIZE)
endif

CORE_SRC := $(wildcard $(CORE)/*.c)
HOST_SRC := $(HOST)/dfc_port_host.c $(HOST)/dfc_bytebuf_host.c
COMMON   := $(CORE_SRC) $(HOST_SRC) $(CRYPTO_SRC) munit/munit.c

VECTOR_DIRS := $(wildcard vectors/desfire/v*/emulator vectors/desfire/v*/hardware \
	vectors/desfire/v*/synthetic)
DFC_VECTORS := $(sort $(foreach directory,$(VECTOR_DIRS),$(wildcard $(directory)/*.vec)))
CONFORMANCE_RUNNER := test_dfc_conformance_vectors
CONFORMANCE_COVERAGE_RUNNER := $(CONFORMANCE_RUNNER)_coverage
CONFORMANCE_PROFILES := minimal_ev1 full_ev1 full_ev2 minimal_ev3
CONFORMANCE_PROFILE_RUNNERS := $(addprefix $(CONFORMANCE_RUNNER)_,$(CONFORMANCE_PROFILES))
CONFORMANCE_FULL_CAPACITY_RUNNER := $(CONFORMANCE_RUNNER)_full_capacity
CONFORMANCE_COMMON := $(CORE_SRC) dfc_vector_replay_random.c dfc_vector_reader.c \
	$(HOST)/dfc_bytebuf_host.c $(CRYPTO_SRC)

TESTS := test_dfc_crypto test_cmac test_dfc_an10922 test_dfc_shared_session test_dfc_session test_dfc_secure_messaging test_dfc_desfire_protocol \
	test_dfc_virtual_picc_core test_dfc_virtual_picc_secure \
	test_dfc_transaction_selection \
	test_dfc_transaction_snapshot \
	test_dfc_transaction_mac_lifecycle \
	test_dfc_transaction_mac_verify \
	test_dfc_virtual_picc_mutation_vectors test_dfc_virtual_picc_multi_app_vectors \
	test_dfc_virtual_picc_value_vectors test_dfc_ev1_conformance \
	test_dfc_file_pool test_dfc_key_pool test_dfc_der test_dfc_file test_dfc_profile test_dfc_text \
	test_dfc_model \
	test_dfc_teardown \
	test_dfc_examples test_dfc_format_fixtures \
	test_dfc_blank_card test_dfc_picc_config test_dfc_format_picc \
	test_dfc_format_configuration test_dfc_d40_capture \
	test_dfc_command test_dfc_reader test_dfc_iso_chained_records \
	test_dfc_response \
	test_dfc_ev2_command_metadata \
	test_dfc_emulator_secured_envelope \
	test_dfc_sdm_verify \
	test_dfc_iso_file_access \
	test_dfc_ev1_response_policy \
	test_dfc_iso_chained_records_secure test_dfc_iso_response_lifetime \
	test_dfc_iso_dep_frame_properties \
	test_dfc_effective_comm test_dfc_get_file_counters \
	test_dfc_directory_access_gate test_dfc_set_configuration_options \
	test_dfc_reader_header_bounds test_dfc_decode_failure_atomicity test_dfc_reader_features \
	test_dfc_reader_end_to_end

READER_LINK_TESTS := test_dfc_reader test_dfc_reader_header_bounds test_dfc_format_configuration \
	test_dfc_reader_features test_dfc_reader_end_to_end

FAULT_TEST := test_cmac_failures
DES_CHAIN_FAULT_TEST := test_des_chain_failures
SECURE_MESSAGING_FAULT_TEST := test_secure_messaging_failures
AUTH_BACKEND_FAULT_TEST := test_dfc_auth_backend_failures
EV2_RESPONSE_FAULT_TEST := test_dfc_ev2_response_atomicity
SDM_FAULT_TEST := test_dfc_sdm_failures
KEY_SET_WIPE_TEST := test_dfc_roll_key_set_wipe
REDUCED_PROFILE_TEST := test_dfc_ffi_reduced_profile
REDUCED_READER_TEST := test_dfc_reader_reduced_command
REDUCED_FORMAT_TEST := test_dfc_format_picc_reduced
REDUCED_TEARDOWN_TEST := test_dfc_teardown_no_iso
LARGE_SNAPSHOT_TEST := test_dfc_transaction_snapshot_large
REDUCED_TESTS := $(REDUCED_PROFILE_TEST) $(REDUCED_READER_TEST) $(REDUCED_FORMAT_TEST) \
	$(REDUCED_TEARDOWN_TEST) $(LARGE_SNAPSHOT_TEST) test_dfc_ffi test_dfc_ffi_mifare \
	test_dfc_mifare_replay_nxp test_dfc_ffi_mifare_nxp

TESTS += test_dfc_ev2_capabilities test_dfc_static_signature test_dfc_command_refusals
TESTS += test_dfc_loopback

# MIFARE cards are off by default, so only their own suites turn them on.
MIFARE_TESTS := test_dfc_gen4 test_dfc_mfc test_dfc_mfp test_dfc_mfu test_dfc_mifare_file test_dfc_mifare_reader test_dfc_mifare_replay test_dfc_type_a
TESTS += $(MIFARE_TESTS)
NXP_MIFARE_FLAGS := -DDFC_ENABLE_MIFARE_CLASSIC=1 -DDFC_ENABLE_MIFARE_MINI=1 \
	-DDFC_ENABLE_MIFARE_ULTRALIGHT=1 -DDFC_ENABLE_MIFARE_ULTRALIGHT_C=1 \
	-DDFC_ENABLE_MIFARE_ULTRALIGHT_EV1=1 -DDFC_ENABLE_MIFARE_ULTRALIGHT_AES=1 \
	-DDFC_ENABLE_MIFARE_PLUS=1
# Clones and magic cards need switches of their own, and most recordings are of them.
MIFARE_FLAGS := $(NXP_MIFARE_FLAGS) -DDFC_ENABLE_MIFARE_CLASSIC_CLONES=1 \
	-DDFC_ENABLE_MIFARE_GEN1A=1 -DDFC_ENABLE_MIFARE_ULTRALIGHT_CLONES=1 \
	-DDFC_ENABLE_MIFARE_GEN4=1

# The loopback interface is off by default too. Its suite has every card, and the
# host program that stands in for a device takes workstation capacities.
LOOPBACK_FLAGS := -DDFC_ENABLE_LOOPBACK=1
LOOPBACK_HOST := dfc_loopback_host
LOOPBACK_HOST_FLAGS := $(MIFARE_FLAGS) $(LOOPBACK_FLAGS) -DDFC_MAX_APPS=254 -DDFC_MAX_FILES=512

# Keep alternate build profiles out of one merged profile. Compiling the same
# function under different feature macros gives LLVM incompatible mappings.
COVERAGE_TESTS := $(TESTS) $(FAULT_TEST) $(DES_CHAIN_FAULT_TEST) \
	$(SECURE_MESSAGING_FAULT_TEST) $(AUTH_BACKEND_FAULT_TEST) \
	$(EV2_RESPONSE_FAULT_TEST) $(SDM_FAULT_TEST) $(KEY_SET_WIPE_TEST)

# Debugging tools that drive the engine from a workstation.
TOOLS := dfc_probe_apdu dfc_virtual_picc_host

# Check that each reduced build profile compiles cleanly.
PROFILES := minimal_ev1 full_ev1 full_ev2 minimal_ev3

# Link each build role under every profile, then prove from the symbol table
# that a role carries none of the parts it omits.
ROLES := target host simulator
ROLE_PROFILES := $(PROFILES) full_ev3
ROLE_DIR := role-build
FFI_ROLE_DIR := role-build/ffi
FFI_SRC := ../ffi/dfc_ffi.c ../ffi/dfc_ffi_an10922.c ../ffi/dfc_ffi_credential.c \
	../ffi/dfc_ffi_model.c ../ffi/dfc_ffi_picc.c ../ffi/dfc_ffi_reader.c \
	../ffi/dfc_ffi_response.c ../ffi/dfc_ffi_sdm.c ../ffi/dfc_ffi_transaction_mac.c \
	../ffi/dfc_ffi_mifare.c ../ffi/dfc_ffi_mifare_reader.c
ROLE_FORBIDDEN_target := dfc_text_ dfc_reader_ dfc_command_ dfc_desfire_command_name dfc_iso_dep_control_frame_name
ROLE_FORBIDDEN_host := dfc_emulator_ dfc_virtual_picc_
ROLE_FORBIDDEN_simulator :=
# The same for each MIFARE technology without DESFire.
ROLE_CARDS := CLASSIC MINI ULTRALIGHT ULTRALIGHT_C ULTRALIGHT_EV1 ULTRALIGHT_AES PLUS GEN4
ROLE_FORBIDDEN_CARDS_target := dfc_[a-z0-9_]*_reader_ dfc_gen4_build_command
ROLE_FORBIDDEN_CARDS_host := dfc_mf[cup]_init dfc_mf[cup]_exchange dfc_gen4_init dfc_mifare_exchange \
	dfc_mifare_file_open dfc_iso_dep_card_ dfc_type_a_receive
CODECLESS_DIR := role-build/codecs-disabled

FUZZ_DIR  ?= ../build-fuzz
FUZZ_TIME ?= 300
FUZZ_FLAGS := -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -g -O1

.PHONY: test test-loopback loopback-builds fuzz-loopback test-backends coverage coverage-instrumented vectors replay-plans check-replay-plans check-mifare-vectors vector-parser-regressions vector-profiles test-ev2-profile test-auth-profile check-cipher-profile-matrix \
	profile-builds role-builds mifare-role-builds ffi-role-builds \
	codecs-disabled-link check-constant-time-auth check-command-modules check-command-registry check-teardown-wipes check-virtual-picc-staging check-iso-dep-block-numbers check-jni-wipes check-jni-result-buffers check-jni-export-inventory \
	check-credential-passes \
	check-decoder-registry check-model-layout check-random-failure-registry check-snapshot-secret-policy \
	check-secure-messaging-policy check-ffi-export-inventory \
	check-ffi-layout-registry fuzz fuzz-mifare fuzz-mifare-reader clean

# Headers and flags count as inputs. Without them a binary from another configuration,
# or from before a header changed, would pass for a current one.
BINARIES := $(LOOPBACK_HOST) $(TESTS) $(REDUCED_TESTS) $(TOOLS) $(FAULT_TEST) $(DES_CHAIN_FAULT_TEST) \
	$(SECURE_MESSAGING_FAULT_TEST) $(AUTH_BACKEND_FAULT_TEST) $(EV2_RESPONSE_FAULT_TEST) \
	$(SDM_FAULT_TEST) $(KEY_SET_WIPE_TEST) $(CONFORMANCE_RUNNER) \
	$(CONFORMANCE_COVERAGE_RUNNER) $(CONFORMANCE_FULL_CAPACITY_RUNNER) \
	$(CONFORMANCE_PROFILE_RUNNERS) $(CONFORMANCE_RUNNER)_full_ev2 \
	test_dfc_static_signature_ev2 test_dfc_der_no_iso \
	$(FUZZ_DIR)/fuzz_dfc_codecs $(FUZZ_DIR)/fuzz_dfc_mifare \
	$(FUZZ_DIR)/fuzz_dfc_mifare_reader $(FUZZ_DIR)/fuzz_dfc_plus_reader \
	$(FUZZ_DIR)/fuzz_dfc_loopback
HEADERS := $(wildcard *.h munit/*.h $(CORE)/*.h $(CORE)/*.inc $(PORT)/*.h $(HOST)/*.h \
	../ffi/*.h ../ffi/*.inc ../port/ffi/*.h $(TINY_CRYPTO_DIR)/src/*.h \
	$(TINY_CRYPTO_DIR)/src/tiny_crypto/*.h)
BUILD_FLAGS := $(CC) $(CFLAGS) $(LDFLAGS)
$(shell printf '%s\n' '$(BUILD_FLAGS)' | cmp -s - .build-flags || printf '%s\n' '$(BUILD_FLAGS)' > .build-flags)
$(BINARIES): $(HEADERS) Makefile .build-flags

# Compile the shared core, host port, and crypto translation units once per
# flag set and link every object file unconditionally into each suite so a
# suite still cannot pass by omitting a core translation unit.
OBJ_DIR := $(ROLE_DIR)/obj
MIFARE_OBJ_DIR := $(ROLE_DIR)/obj-mifare
CORE_OBJS := $(patsubst $(CORE)/%.c,$(OBJ_DIR)/core/%.o,$(CORE_SRC))
HOST_OBJS := $(patsubst $(HOST)/%.c,$(OBJ_DIR)/host/%.o,$(HOST_SRC))
CRYPTO_OBJS := $(patsubst $(TINY_CRYPTO_DIR)/src/%.c,$(OBJ_DIR)/crypto/%.o,$(CRYPTO_SRC))
COMMON_OBJS := $(CORE_OBJS) $(HOST_OBJS) $(CRYPTO_OBJS) $(OBJ_DIR)/munit/munit.o
TEST_HELPERS_OBJ := $(OBJ_DIR)/local/dfc_virtual_picc_test_helpers.o
READER_LINK_OBJ := $(OBJ_DIR)/local/dfc_reader_test_link.o
MIFARE_COMMON_OBJS := $(patsubst $(CORE)/%.c,$(MIFARE_OBJ_DIR)/core/%.o,$(CORE_SRC)) \
	$(patsubst $(HOST)/%.c,$(MIFARE_OBJ_DIR)/host/%.o,$(HOST_SRC)) \
	$(patsubst $(TINY_CRYPTO_DIR)/src/%.c,$(MIFARE_OBJ_DIR)/crypto/%.o,$(CRYPTO_SRC)) \
	$(MIFARE_OBJ_DIR)/munit/munit.o $(MIFARE_OBJ_DIR)/local/dfc_virtual_picc_test_helpers.o

$(OBJ_DIR)/core/%.o: $(CORE)/%.c $(HEADERS) Makefile .build-flags
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@
$(OBJ_DIR)/host/%.o: $(HOST)/%.c $(HEADERS) Makefile .build-flags
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@
$(OBJ_DIR)/crypto/%.o: $(TINY_CRYPTO_DIR)/src/%.c $(HEADERS) Makefile .build-flags
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@
$(OBJ_DIR)/munit/%.o: munit/%.c $(HEADERS) Makefile .build-flags
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@
$(OBJ_DIR)/local/%.o: %.c $(HEADERS) Makefile .build-flags
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(MIFARE_OBJ_DIR)/core/%.o: $(CORE)/%.c $(HEADERS) Makefile .build-flags
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(MIFARE_FLAGS) -c $< -o $@
$(MIFARE_OBJ_DIR)/host/%.o: $(HOST)/%.c $(HEADERS) Makefile .build-flags
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(MIFARE_FLAGS) -c $< -o $@
$(MIFARE_OBJ_DIR)/crypto/%.o: $(TINY_CRYPTO_DIR)/src/%.c $(HEADERS) Makefile .build-flags
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(MIFARE_FLAGS) -c $< -o $@
$(MIFARE_OBJ_DIR)/munit/%.o: munit/%.c $(HEADERS) Makefile .build-flags
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(MIFARE_FLAGS) -c $< -o $@
$(MIFARE_OBJ_DIR)/local/%.o: %.c $(HEADERS) Makefile .build-flags
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(MIFARE_FLAGS) -c $< -o $@

STANDARD_SUITES := $(filter-out $(MIFARE_TESTS) test_dfc_loopback test_dfc_decode_failure_atomicity,$(TESTS))

$(STANDARD_SUITES): %: %.c $(TEST_HELPERS_OBJ) $(COMMON_OBJS)
	$(CC) $(CFLAGS) -o $@ $(filter %.c %.o,$^) $(LDFLAGS)

$(MIFARE_TESTS): %: %.c $(MIFARE_COMMON_OBJS)
	$(CC) $(CFLAGS) $(MIFARE_FLAGS) -o $@ $(filter %.c %.o,$^) $(LDFLAGS)

test_dfc_loopback: test_dfc_loopback.c dfc_virtual_picc_test_helpers.c $(COMMON)
	$(CC) $(CFLAGS) $(MIFARE_FLAGS) $(LOOPBACK_FLAGS) -o $@ $(filter %.c,$^) $(LDFLAGS)

# Suites that drive the reader against the virtual card share one fixture.
$(READER_LINK_TESTS): $(READER_LINK_OBJ)

# The decoder failure contract covers the target bridge's entry point too.
test_dfc_decode_failure_atomicity: test_dfc_decode_failure_atomicity.c ../ffi/dfc_target_ffi.c \
		$(TEST_HELPERS_OBJ) $(COMMON_OBJS)
	$(CC) $(CFLAGS) -I../ffi -o $@ $(filter %.c %.o,$^) $(LDFLAGS)

test_cmac_failures: test_cmac_failures.c $(CORE)/aes_cmac.c $(CORE)/des_cmac.c \
		$(CORE)/dfc_an10922.c $(CRYPTO_SRC) munit/munit.c
	$(CC) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDFLAGS)

test_des_chain_failures: test_des_chain_failures.c $(CORE)/dfc_crypto_des_chain.c munit/munit.c
	$(CC) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDFLAGS)

FAULT_CORE_SRC := $(filter-out $(CORE)/dfc_crypto.c,$(CORE_SRC))

# These suites inject failures through DFC's block cipher hooks. Production tiny
# CMAC calls tiny-crypto-c directly, so keep the hook path only in these binaries.
test_secure_messaging_failures: CFLAGS += -DDFC_CMAC_TEST_BLOCK_HOOKS=1
test_secure_messaging_failures: test_secure_messaging_failures.c \
		dfc_virtual_picc_test_helpers.c $(FAULT_CORE_SRC) $(CRYPTO_SRC) \
		$(HOST)/dfc_bytebuf_host.c munit/munit.c
	$(CC) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDFLAGS)

test_dfc_auth_backend_failures: CFLAGS += -DDFC_CMAC_TEST_BLOCK_HOOKS=1
test_dfc_auth_backend_failures: test_dfc_auth_backend_failures.c auth_fault_test_support.c \
		dfc_virtual_picc_test_helpers.c $(FAULT_CORE_SRC) $(CRYPTO_SRC) \
		$(HOST)/dfc_bytebuf_host.c munit/munit.c
	$(CC) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDFLAGS)

test_dfc_sdm_failures: CFLAGS += -DDFC_CMAC_TEST_BLOCK_HOOKS=1
test_dfc_sdm_failures: test_dfc_sdm_failures.c auth_fault_test_support.c \
		dfc_virtual_picc_test_helpers.c $(FAULT_CORE_SRC) $(CRYPTO_SRC) \
		$(HOST)/dfc_bytebuf_host.c munit/munit.c
	$(CC) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDFLAGS)

test_dfc_ev2_response_atomicity: test_dfc_ev2_response_atomicity.c \
		$(CORE)/dfc_ev2.c $(CORE)/dfc_ev2_command.c $(CORE)/dfc_emulator_access.c munit/munit.c
	$(CC) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDFLAGS)

test_dfc_roll_key_set_wipe: test_dfc_roll_key_set_wipe.c $(CORE)/dfc_credential.c \
		$(CORE)/dfc_base.c $(CORE)/dfc_common.c $(CORE)/aes_cmac.c $(CORE)/dfc_crypto.c \
		$(HOST)/dfc_port_host.c $(CRYPTO_SRC) munit/munit.c
	$(CC) $(CFLAGS) -o $@ test_dfc_roll_key_set_wipe.c $(CORE)/dfc_base.c $(CORE)/dfc_common.c \
		$(CORE)/aes_cmac.c $(CORE)/dfc_crypto.c $(HOST)/dfc_port_host.c $(CRYPTO_SRC) munit/munit.c $(LDFLAGS)

test_dfc_ffi_reduced_profile: test_dfc_ffi_reduced_profile.c $(CORE_SRC) \
		../ffi/dfc_ffi.c ../ffi/dfc_ffi_an10922.c ../ffi/dfc_ffi_credential.c \
		../ffi/dfc_ffi_model.c ../ffi/dfc_ffi_picc.c ../ffi/dfc_ffi_reader.c \
		../ffi/dfc_ffi_response.c \
		../ffi/dfc_ffi_sdm.c ../ffi/dfc_ffi_transaction_mac.c \
		../port/ffi/dfc_port_ffi.c ../port/host/dfc_bytebuf_host.c $(CRYPTO_SRC)
	$(CC) $(CFLAGS) -I../ffi -I../port/ffi \
		-DDFC_BUILD_ROLE=DFC_ROLE_TARGET \
		-DDFC_BUILD_PROFILE=DFC_PROFILE_MINIMAL_EV1 -DDFC_ENABLE_FFI=1 \
		-o $@ $(filter %.c,$^) $(LDFLAGS)

# CMake builds this one against the shared library as well.
test_dfc_ffi: test_dfc_ffi.c $(CORE_SRC) $(FFI_SRC) \
		../port/ffi/dfc_port_ffi.c ../port/host/dfc_bytebuf_host.c $(CRYPTO_SRC)
	$(CC) $(CFLAGS) -DDFC_ENABLE_FFI=1 -DDFC_FFI_TEST_SYSTEM_RANDOM=1 -I../ffi -I../port/ffi \
		-o $@ $(filter %.c,$^) $(LDFLAGS)

test_dfc_ffi_mifare: test_dfc_ffi_mifare.c $(CORE_SRC) $(FFI_SRC) \
		../port/ffi/dfc_port_ffi.c ../port/host/dfc_bytebuf_host.c $(CRYPTO_SRC) munit/munit.c
	$(CC) $(CFLAGS) $(MIFARE_FLAGS) -DDFC_ENABLE_FFI=1 -I../ffi -I../port/ffi \
		-o $@ $(filter %.c,$^) $(LDFLAGS)

test_dfc_ffi_mifare_nxp: test_dfc_ffi_mifare.c $(CORE_SRC) $(FFI_SRC) \
		../port/ffi/dfc_port_ffi.c ../port/host/dfc_bytebuf_host.c $(CRYPTO_SRC) munit/munit.c
	$(CC) $(CFLAGS) $(NXP_MIFARE_FLAGS) -DDFC_ENABLE_FFI=1 -I../ffi -I../port/ffi \
		-o $@ $(filter %.c,$^) $(LDFLAGS)

# The same recordings for a build of NXP's cards alone. It replays those and must turn
# every other card away.
test_dfc_mifare_replay: dfc_mifare_follower.c

test_dfc_mifare_replay_nxp: test_dfc_mifare_replay.c dfc_mifare_follower.c $(COMMON)
	$(CC) $(CFLAGS) $(NXP_MIFARE_FLAGS) -o $@ $(filter %.c,$^) $(LDFLAGS)

test_dfc_reader_reduced_command: test_dfc_reader_reduced_command.c $(COMMON)
	$(CC) $(CFLAGS) -DDFC_READER_MAX_COMMAND=16 -o $@ $(filter %.c,$^) $(LDFLAGS)

test_dfc_format_picc_reduced: test_dfc_format_picc.c dfc_virtual_picc_test_helpers.c $(COMMON)
	$(CC) $(CFLAGS) -DDFC_BUILD_PROFILE=DFC_PROFILE_FULL_EV1 -o $@ $(filter %.c,$^) $(LDFLAGS)

test_dfc_teardown_no_iso: test_dfc_teardown.c dfc_virtual_picc_test_helpers.c $(COMMON)
	$(CC) $(CFLAGS) -DDFC_ENABLE_ISO7816_AUTH=0 -o $@ $(filter %.c,$^) $(LDFLAGS)

test_dfc_transaction_snapshot_large: test_dfc_transaction_snapshot.c \
		dfc_virtual_picc_test_helpers.c $(COMMON)
	$(CC) $(CFLAGS) -DDFC_FILE_POOL_SIZE=65536 -DDFC_MAX_FILE_DATA=8192 \
		-DDFC_EMULATOR_CHAIN_BUFFER_SIZE=2080 -o $@ $(filter %.c,$^) $(LDFLAGS)

$(TOOLS): %: %.c $(COMMON_OBJS)
	$(CC) $(CFLAGS) -o $@ $(filter %.c %.o,$^) $(LDFLAGS)

# It includes the host port to put the script in front of its random source.
$(LOOPBACK_HOST): dfc_loopback_host.c $(filter-out $(HOST)/dfc_port_host.c,$(COMMON))
	$(CC) $(CFLAGS) $(LOOPBACK_HOST_FLAGS) -o $@ $(filter %.c,$^) $(LDFLAGS)

# The client against the host program.
test-loopback: test_dfc_loopback $(LOOPBACK_HOST) loopback-builds
	./test_dfc_loopback
	python3 -B test_loopback_client.py

# Every single-card build takes the interface, in either role that has a card.
loopback-builds:
	@echo "=== loopback compiles for each card ==="
	@for c in DESFIRE $(ROLE_CARDS); do for r in target simulator; do \
		printf "  %-10s %-14s " "$$r" "$$c"; \
		flags="-DDFC_ENABLE_LOOPBACK=1 -DDFC_BUILD_ROLE=DFC_ROLE_$$(echo $$r | tr a-z A-Z)"; \
		[ $$c = DESFIRE ] || flags="$$flags -DDFC_ENABLE_DESFIRE=0 -DDFC_ENABLE_MIFARE_$$c=1"; \
		$(CC) $(CFLAGS) $$flags -fsyntax-only $(CORE)/dfc_loopback_line.c $(CORE)/dfc_loopback_card.c || exit 1; \
		echo ok; \
	done; done

test: test-loopback check-common-runtime check-constant-time-auth check-command-modules check-command-registry check-teardown-wipes check-virtual-picc-staging check-iso-dep-block-numbers check-jni-wipes check-jni-result-buffers check-jni-export-inventory check-virtual-picc-auth-cleanup check-credential-passes check-snapshot-secret-policy check-decoder-registry check-model-layout check-random-failure-registry check-secure-messaging-policy check-ffi-export-inventory check-ffi-layout-registry check-cipher-profile-matrix vectors check-replay-plans check-mifare-vectors vector-parser-regressions vector-profiles $(TESTS) $(FAULT_TEST) $(DES_CHAIN_FAULT_TEST) $(SECURE_MESSAGING_FAULT_TEST) $(AUTH_BACKEND_FAULT_TEST) $(EV2_RESPONSE_FAULT_TEST) $(SDM_FAULT_TEST) $(KEY_SET_WIPE_TEST) $(REDUCED_TESTS) $(TOOLS) profile-builds role-builds mifare-role-builds ffi-role-builds codecs-disabled-link test-ev2-profile test-auth-profile
	@for t in $(TESTS); do echo "=== $$t ==="; ./$$t || exit 1; done
	./$(FAULT_TEST)
	./$(DES_CHAIN_FAULT_TEST)
	./$(SECURE_MESSAGING_FAULT_TEST)
	./$(AUTH_BACKEND_FAULT_TEST)
	./$(EV2_RESPONSE_FAULT_TEST)
	./$(SDM_FAULT_TEST)
	./$(KEY_SET_WIPE_TEST)
	@for test in $(REDUCED_TESTS); do ./$$test || exit 1; done

check-cipher-profile-matrix:
	@if [ "$(CRYPTO_BACKEND)" = "tiny" ]; then \
		DFC_TINY_CRYPTO_DIR=$(abspath $(TINY_CRYPTO_DIR)) ../scripts/check-cipher-profile-matrix.sh; \
	fi

$(CONFORMANCE_RUNNER): test_dfc_conformance_vectors.c dfc_vector_replay_random.c \
		dfc_vector_reader.c $(CORE_OBJS) $(OBJ_DIR)/host/dfc_bytebuf_host.o $(CRYPTO_OBJS)
	$(CC) $(CFLAGS) -o $@ $(filter %.c %.o,$^) $(LDFLAGS)

# Coverage uses the full feature and capacity profile, including proximity
# checking and the physical 4 KB boundary captures.
$(CONFORMANCE_COVERAGE_RUNNER): test_dfc_conformance_vectors.c $(CONFORMANCE_COMMON)
	$(CC) $(CFLAGS) -DDFC_BUILD_PROFILE=DFC_PROFILE_FULL_EV3 \
		-DDFC_MAX_APPS=254 -DDFC_MAX_FILES=512 \
		-DDFC_FILE_POOL_SIZE=65536 -DDFC_MAX_FILE_DATA=8192 \
		-DDFC_KEY_POOL_SIZE=16384 -o $@ $(filter %.c,$^) $(LDFLAGS)

# The limits of the host library (DFC_HOST_* in CMakeLists.txt): recordings fill an 8K card.
$(CONFORMANCE_FULL_CAPACITY_RUNNER): test_dfc_conformance_vectors.c $(CONFORMANCE_COMMON)
	$(CC) $(CFLAGS) -DDFC_BUILD_PROFILE=DFC_PROFILE_FULL_EV3 \
		-DDFC_MAX_APPS=254 -DDFC_MAX_FILES=512 \
		-DDFC_FILE_POOL_SIZE=65536 -DDFC_MAX_FILE_DATA=8192 \
		-DDFC_KEY_POOL_SIZE=16384 \
		-o $@ $(filter %.c,$^) $(LDFLAGS)

$(CONFORMANCE_RUNNER)_%: test_dfc_conformance_vectors.c $(CONFORMANCE_COMMON)
	$(CC) $(CFLAGS) -DDFC_BUILD_PROFILE=DFC_PROFILE_$(shell echo $* | tr a-z A-Z) \
		-o $@ $(filter %.c,$^) $(LDFLAGS)

DFC_EXTENDED_CAPACITY_VECTORS := \
	vectors/desfire/v7/hardware/hardware_physical_ev2_4k_application_memory_boundary.vec \
	vectors/desfire/v7/hardware/hardware_physical_ev2_4k_ev2_memory.vec \
	vectors/desfire/v7/hardware/hardware_physical_ev2_4k_three_apps_32_files_each.vec
DFC_COMPILE_CAPACITY_VECTORS := vectors/desfire/v4/emulator/vecb-ev1-create-file-full-pool.vec
DFC_FULL_CAPACITY_VECTORS := $(filter-out $(DFC_COMPILE_CAPACITY_VECTORS),$(DFC_VECTORS))
DFC_EV2_PHYSICAL_VECTORS := $(wildcard vectors/desfire/v7/hardware/hardware_physical_ev2_4k_*.vec)
# Value-file vectors need a feature disabled in reduced profiles, and filling an 8K card
# more files than they hold. The full-capacity replay above still exercises these
# vectors in full_ev3.
DFC_FEATURE_GATED_VECTORS := $(wildcard vectors/desfire/v*/emulator/value_*.vec) \
	vectors/desfire/v5/emulator/hardware_genuine_ev1_4k.vec \
	vectors/desfire/v6/hardware/hardware_physical_ev3_2k_value_comm_modes.vec \
	vectors/desfire/v6/hardware/hardware_physical_ev3_2k_value_rights.vec \
	vectors/desfire/v6/synthetic/get-file-settings-limited-credit-limit.vec \
	vectors/desfire/v6/synthetic/limited-credit-transaction-semantics.vec \
	vectors/desfire/v6/synthetic/prfy-limited-credit-debit-accumulates.vec \
	vectors/desfire/v7/hardware/hardware_physical_ev3_8k_ev2_memory.vec \
	vectors/desfire/v7/hardware/hardware_physical_ev3_8k_free_memory.vec \
	vectors/desfire/v7/hardware/hardware_physical_ev3_8k_free_memory_original_session.vec \
	$(wildcard vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pcsc_*value*.vec)
DFC_PROFILE_VECTORS := $(filter-out $(DFC_EV2_PHYSICAL_VECTORS) $(DFC_FEATURE_GATED_VECTORS),$(DFC_VECTORS))

# What the client side (dfc_vector_reader.c) must at least have followed in the vectors:
# commands, those in a session, logins, SDM messages, transaction MACs, altered replies refused.
READER_MINIMUM := 111500,31000,20200,100,102,13800
# The state of used cards, and the lines where our card is known to answer otherwise.
REPLAY_NOTES := vectors/desfire/replay-notes.txt
vectors: $(CONFORMANCE_FULL_CAPACITY_RUNNER) $(CONFORMANCE_RUNNER)
	@test -n "$(DFC_VECTORS)" || (echo "no DESFire conformance vectors found"; exit 1)
	./$(CONFORMANCE_FULL_CAPACITY_RUNNER) --include-nonreplayable --notes $(REPLAY_NOTES) \
		--reader-minimum $(READER_MINIMUM) $(DFC_FULL_CAPACITY_VECTORS)
	./$(CONFORMANCE_RUNNER) $(DFC_COMPILE_CAPACITY_VECTORS)

# Replay plans are what the language bindings run (see docs/conformance-vector-format.md).
# They are committed so no binding job needs this C runner; check-replay-plans fails
# when a vector changed without `make -C tests replay-plans`.
PLAN_DIR := replay-plans
CUT_POINTS := vectors/desfire/cut-points.txt

replay-plans: $(CONFORMANCE_FULL_CAPACITY_RUNNER) $(CONFORMANCE_RUNNER)
	rm -rf $(PLAN_DIR)
	mkdir -p $(PLAN_DIR)
	./$(CONFORMANCE_FULL_CAPACITY_RUNNER) --export-plans $(PLAN_DIR) --cuts $(CUT_POINTS) --notes $(REPLAY_NOTES) $(DFC_FULL_CAPACITY_VECTORS)
	./$(CONFORMANCE_RUNNER) --export-plans $(PLAN_DIR) --cuts $(CUT_POINTS) --notes $(REPLAY_NOTES) $(DFC_COMPILE_CAPACITY_VECTORS)

check-mifare-vectors:
	python3 -B check_classic_vectors.py
	python3 -B test_classic_vectors.py
	python3 -B check_ultralight_captures.py
	python3 -B check_ultralight_c_captures.py
	python3 -B check_ultralight_ev1_captures.py
	python3 -B check_ultralight_aes_captures.py
	python3 -B check_ultralight_aes_originality.py
	python3 -B check_gen4_captures.py

check-replay-plans: $(CONFORMANCE_FULL_CAPACITY_RUNNER) $(CONFORMANCE_RUNNER)
	@rm -rf $(PLAN_DIR).check && mkdir -p $(PLAN_DIR).check
	@./$(CONFORMANCE_FULL_CAPACITY_RUNNER) --export-plans $(PLAN_DIR).check --cuts $(CUT_POINTS) --notes $(REPLAY_NOTES) $(DFC_FULL_CAPACITY_VECTORS) > /dev/null \
		|| { rm -rf $(PLAN_DIR).check; exit 1; }
	@./$(CONFORMANCE_RUNNER) --export-plans $(PLAN_DIR).check --cuts $(CUT_POINTS) --notes $(REPLAY_NOTES) $(DFC_COMPILE_CAPACITY_VECTORS) > /dev/null \
		|| { rm -rf $(PLAN_DIR).check; exit 1; }
	@diff -r $(PLAN_DIR) $(PLAN_DIR).check > /dev/null \
		|| { rm -rf $(PLAN_DIR).check; \
		echo "tests/$(PLAN_DIR) is stale: run make -C tests replay-plans"; exit 1; }
	@rm -rf $(PLAN_DIR).check

vector-parser-regressions: $(CONFORMANCE_RUNNER)
	python3 check_vector_parser.py ./$(CONFORMANCE_RUNNER)

vector-profiles: $(CONFORMANCE_PROFILE_RUNNERS) $(CONFORMANCE_RUNNER)_full_ev2 $(CONFORMANCE_FULL_CAPACITY_RUNNER)
	@for runner in $(CONFORMANCE_PROFILE_RUNNERS); do \
		./$$runner $(DFC_PROFILE_VECTORS) || exit 1; \
	done
	./$(CONFORMANCE_RUNNER)_full_ev2 $(filter-out $(DFC_EXTENDED_CAPACITY_VECTORS),$(DFC_EV2_PHYSICAL_VECTORS))
	./$(CONFORMANCE_FULL_CAPACITY_RUNNER) $(DFC_EXTENDED_CAPACITY_VECTORS)

check-common-runtime:
	python3 check_common_runtime.py

check-constant-time-auth:
	python3 check_constant_time_auth.py

check-command-modules:
	python3 check_command_modules.py

check-command-registry:
	python3 check_command_registry.py

check-teardown-wipes:
	python3 check_teardown_wipes.py

check-virtual-picc-staging:
	python3 check_virtual_picc_staging.py

check-iso-dep-block-numbers:
	python3 check_iso_dep_block_numbers.py

check-jni-wipes:
	python3 check_jni_wipes.py

check-jni-result-buffers:
	python3 check_jni_result_buffers.py

check-jni-export-inventory:
	python3 check_jni_export_inventory.py

check-virtual-picc-auth-cleanup:
	python3 check_virtual_picc_auth_cleanup.py

check-credential-passes:
	python3 check_credential_passes.py

check-snapshot-secret-policy:
	python3 check_snapshot_secret_policy.py

check-decoder-registry:
	python3 check_decoder_registry.py

check-model-layout:
	TINY_CRYPTO_DIR="$(abspath $(TINY_CRYPTO_DIR))" CC="$(CC)" python3 check_model_layout.py

check-random-failure-registry:
	python3 check_random_failure_registry.py

check-secure-messaging-policy:
	python3 check_secure_messaging_policy.py

check-ffi-export-inventory:
	python3 check_ffi_export_inventory.py

check-ffi-layout-registry:
	python3 ../scripts/generate-ffi-layout.py --check
	python3 test_ffi_generator.py

test_dfc_static_signature_ev2: test_dfc_static_signature.c dfc_virtual_picc_test_helpers.c $(COMMON)
	$(CC) $(CFLAGS) -DDFC_BUILD_PROFILE=DFC_PROFILE_FULL_EV2 -o $@ $(filter %.c,$^) $(LDFLAGS)

test-ev2-profile: test_dfc_static_signature_ev2
	./test_dfc_static_signature_ev2

test_dfc_der_no_iso: test_dfc_der.c dfc_virtual_picc_test_helpers.c $(COMMON)
	$(CC) $(CFLAGS) -DDFC_ENABLE_ISO7816_AUTH=0 -o $@ $(filter %.c,$^) $(LDFLAGS)

test-auth-profile: test_dfc_der_no_iso
	./test_dfc_der_no_iso /dfc_der/model-validation

test-backends:
	@$(MAKE) clean
	@$(MAKE) test CRYPTO_BACKEND=mbedtls
	@$(MAKE) clean
	@$(MAKE) test CRYPTO_BACKEND=tiny

COVERAGE_DIR ?= ../build-native-coverage
coverage:
	$(MAKE) coverage-instrumented COVERAGE=1 CC=clang \
		COVERAGE_DIR="$(abspath $(COVERAGE_DIR))"

coverage-instrumented: $(COVERAGE_TESTS) $(CONFORMANCE_COVERAGE_RUNNER) $(CONFORMANCE_RUNNER)
	python3 run_native_coverage.py \
		--output-dir "$(abspath $(COVERAGE_DIR))" \
		--runner "$(abspath $(CONFORMANCE_COVERAGE_RUNNER))" \
		--base-runner "$(abspath $(CONFORMANCE_RUNNER))" \
		$(foreach test,$(COVERAGE_TESTS),--test "$(abspath $(test))")

$(FUZZ_DIR)/fuzz_dfc_codecs: fuzz_dfc_codecs.c $(CORE_SRC) $(HOST_SRC) $(CRYPTO_SRC)
	mkdir -p $(FUZZ_DIR)
	$(CC) $(CFLAGS) $(MIFARE_FLAGS) $(FUZZ_FLAGS) -o $@ $(filter %.c,$^) $(LDFLAGS) \
		-fsanitize=fuzzer,address,undefined

$(FUZZ_DIR)/fuzz_dfc_mifare: fuzz_dfc_mifare.c $(CORE_SRC) $(HOST_SRC) $(CRYPTO_SRC)
	mkdir -p $(FUZZ_DIR)
	$(CC) $(CFLAGS) $(MIFARE_FLAGS) $(FUZZ_FLAGS) -o $@ $(filter %.c,$^) $(LDFLAGS) \
		-fsanitize=fuzzer,address,undefined

# A second build has nothing but the Plus, whose frames are shorter than its messages.
$(FUZZ_DIR)/fuzz_dfc_plus_reader: MIFARE_FLAGS := -DDFC_ENABLE_DESFIRE=0 -DDFC_ENABLE_MIFARE_PLUS=1
$(FUZZ_DIR)/fuzz_dfc_mifare_reader $(FUZZ_DIR)/fuzz_dfc_plus_reader: fuzz_dfc_mifare_reader.c \
		../ffi/dfc_ffi_mifare_reader.c $(CORE_SRC) $(HOST_SRC) $(CRYPTO_SRC)
	mkdir -p $(FUZZ_DIR)
	$(CC) $(CFLAGS) -I../ffi $(MIFARE_FLAGS) $(FUZZ_FLAGS) -o $@ $(filter %.c,$^) $(LDFLAGS) \
		-fsanitize=fuzzer,address,undefined

fuzz-mifare-reader: $(FUZZ_DIR)/fuzz_dfc_mifare_reader $(FUZZ_DIR)/fuzz_dfc_plus_reader
	mkdir -p $(FUZZ_DIR)/reader-corpus $(FUZZ_DIR)/plus-corpus $(FUZZ_DIR)/artifacts
	$(FUZZ_DIR)/fuzz_dfc_mifare_reader $(FUZZ_DIR)/reader-corpus -max_len=2048 \
		-max_total_time=$(FUZZ_TIME) -timeout=5 -artifact_prefix=$(FUZZ_DIR)/artifacts/
	$(FUZZ_DIR)/fuzz_dfc_plus_reader $(FUZZ_DIR)/plus-corpus -max_len=2048 \
		-max_total_time=$(FUZZ_TIME) -timeout=5 -artifact_prefix=$(FUZZ_DIR)/artifacts/

fuzz-mifare: $(FUZZ_DIR)/fuzz_dfc_mifare
	mkdir -p $(FUZZ_DIR)/mifare-corpus $(FUZZ_DIR)/artifacts
	python3 make_mifare_fuzz_corpus.py $(FUZZ_DIR)/mifare-corpus
	$(FUZZ_DIR)/fuzz_dfc_mifare $(FUZZ_DIR)/mifare-corpus \
		-max_total_time=$(FUZZ_TIME) -timeout=5 -artifact_prefix=$(FUZZ_DIR)/artifacts/

$(FUZZ_DIR)/fuzz_dfc_loopback: fuzz_dfc_loopback.c $(CORE_SRC) $(HOST_SRC) $(CRYPTO_SRC)
	mkdir -p $(FUZZ_DIR)
	$(CC) $(CFLAGS) $(MIFARE_FLAGS) $(LOOPBACK_FLAGS) $(FUZZ_FLAGS) -o $@ $(filter %.c,$^) \
		$(LDFLAGS) -fsanitize=fuzzer,address,undefined

fuzz-loopback: $(FUZZ_DIR)/fuzz_dfc_loopback
	mkdir -p $(FUZZ_DIR)/loopback-corpus $(FUZZ_DIR)/artifacts
	$(FUZZ_DIR)/fuzz_dfc_loopback $(FUZZ_DIR)/loopback-corpus -max_len=1024 \
		-max_total_time=$(FUZZ_TIME) -timeout=5 -artifact_prefix=$(FUZZ_DIR)/artifacts/

fuzz: $(FUZZ_DIR)/fuzz_dfc_codecs
	mkdir -p $(FUZZ_DIR)/corpus $(FUZZ_DIR)/artifacts
	cp ../examples/credentials/*.dfc ../examples/credentials/*.dfcb $(FUZZ_DIR)/corpus/
	$(FUZZ_DIR)/fuzz_dfc_codecs $(FUZZ_DIR)/corpus \
		-max_total_time=$(FUZZ_TIME) -timeout=5 -artifact_prefix=$(FUZZ_DIR)/artifacts/

profile-builds:
	@echo "=== reduced profiles compile ==="
	@for p in $(PROFILES); do \
		printf "  %-14s " "$$p"; \
		$(CC) $(CFLAGS) -fsyntax-only \
			-DDFC_BUILD_PROFILE=DFC_PROFILE_$$(echo $$p | tr a-z A-Z) $(CORE_SRC) || exit 1; \
		echo ok; \
	done

role-builds:
	@echo "=== build roles link ==="
	@for r in $(ROLES); do for p in $(ROLE_PROFILES); do \
		printf "  %-10s %-14s " "$$r" "$$p"; \
		d=$(ROLE_DIR)/$$r-$$p; rm -rf $$d; mkdir -p $$d; \
		flags="-DDFC_BUILD_ROLE=DFC_ROLE_$$(echo $$r | tr a-z A-Z) -DDFC_BUILD_PROFILE=DFC_PROFILE_$$(echo $$p | tr a-z A-Z)"; \
		for src in $(CORE_SRC); do \
			$(CC) $(CFLAGS) $$flags -c $$src -o $$d/$$(basename $$src .c).o || exit 1; \
		done; \
		$(CC) $(CFLAGS) $$flags -o $$d/smoke dfc_role_smoke.c $$d/*.o $(HOST_SRC) $(CRYPTO_SRC) $(LDFLAGS) || exit 1; \
		case $$r in target) forbidden="$(ROLE_FORBIDDEN_target)";; host) forbidden="$(ROLE_FORBIDDEN_host)";; *) forbidden="$(ROLE_FORBIDDEN_simulator)";; esac; \
		for sym in $$forbidden; do \
			if nm -g $$d/*.o | grep -E " T _?$$sym" >/dev/null; then \
				echo "carries $$sym"; exit 1; \
			fi; \
		done; \
		./$$d/smoke || exit 1; \
		echo "ok ($$(cat $$d/*.o | wc -c | tr -d ' ') object bytes)"; \
	done; done

# Every object is built anew, by name, so nothing needs to be cleared first.
mifare-role-builds:
	@echo "=== build roles of each MIFARE card ==="
	@for r in $(ROLES); do for c in $(ROLE_CARDS); do \
		printf "  %-10s %-14s " "$$r" "$$c"; \
		d=$(ROLE_DIR)/$$r-$$c; mkdir -p $$d; objects=; \
		flags="-DDFC_BUILD_ROLE=DFC_ROLE_$$(echo $$r | tr a-z A-Z) -DDFC_ENABLE_DESFIRE=0 -DDFC_ENABLE_MIFARE_$$c=1"; \
		for src in $(CORE_SRC); do \
			object=$$d/$$(basename $$src .c).o; objects="$$objects $$object"; \
			$(CC) $(CFLAGS) $$flags -c $$src -o $$object || exit 1; \
		done; \
		$(CC) $(CFLAGS) $$flags -o $$d/smoke dfc_role_smoke.c $$objects $(HOST_SRC) $(CRYPTO_SRC) $(LDFLAGS) || exit 1; \
		case $$r in target) forbidden="$(ROLE_FORBIDDEN_CARDS_target)";; host) forbidden="$(ROLE_FORBIDDEN_CARDS_host)";; *) forbidden="";; esac; \
		for sym in $$forbidden; do \
			if nm -g $$objects | grep -E " T _?$$sym" >/dev/null; then \
				echo "carries $$sym"; exit 1; \
			fi; \
		done; \
		./$$d/smoke || exit 1; \
		echo "ok ($$(cat $$objects | wc -c | tr -d ' ') object bytes)"; \
	done; done

ffi-role-builds:
	@echo "=== linked FFI exports by role ==="
	@for r in $(ROLES); do \
		printf "  %-10s " "$$r"; \
		d=$(FFI_ROLE_DIR)/$$r; rm -rf $$d; mkdir -p $$d; \
		flags="-DDFC_BUILD_ROLE=DFC_ROLE_$$(echo $$r | tr a-z A-Z) -DDFC_BUILD_PROFILE=DFC_PROFILE_FULL_EV3 -DDFC_ENABLE_FFI=1"; \
		$(CC) $(CFLAGS) $$flags -I../ffi -I../port/ffi -o $$d/exports \
			test_ffi_role_exports.c $(CORE_SRC) $(FFI_SRC) ../port/ffi/dfc_port_ffi.c \
			../port/host/dfc_bytebuf_host.c $(CRYPTO_SRC) $(LDFLAGS) || exit 1; \
		./$$d/exports || exit 1; \
		python3 check_ffi_export_inventory.py --linked-image $$d/exports || exit 1; \
		echo ok; \
	done

# The model API remains linkable when both serialization formats are omitted.
# Referencing it from dfc_role_smoke makes declaration/definition guard drift a
# link failure in every test run.
codecs-disabled-link:
	@echo "=== codecs-disabled link ==="
	@rm -rf $(CODECLESS_DIR); mkdir -p $(CODECLESS_DIR); \
	flags="-DDFC_BUILD_ROLE=DFC_ROLE_TARGET -DDFC_ENABLE_DER_DECODER=0 -DDFC_ENABLE_DER_ENCODER=0 -DDFC_ENABLE_TEXT_CODEC=0"; \
	for src in $(CORE_SRC); do \
		$(CC) $(CFLAGS) $$flags -c $$src -o $(CODECLESS_DIR)/$$(basename $$src .c).o || exit 1; \
	done; \
	$(CC) $(CFLAGS) $$flags -o $(CODECLESS_DIR)/smoke dfc_role_smoke.c \
		$(CODECLESS_DIR)/*.o $(HOST_SRC) $(CRYPTO_SRC) $(LDFLAGS) || exit 1; \
	./$(CODECLESS_DIR)/smoke || exit 1; \
	echo "  target, no codecs ok"

clean:
	rm -rf .build-flags $(TESTS) $(FAULT_TEST) $(DES_CHAIN_FAULT_TEST) $(SECURE_MESSAGING_FAULT_TEST) $(AUTH_BACKEND_FAULT_TEST) $(EV2_RESPONSE_FAULT_TEST) $(SDM_FAULT_TEST) $(KEY_SET_WIPE_TEST) $(REDUCED_TESTS) $(TOOLS) $(LOOPBACK_HOST) $(CONFORMANCE_RUNNER) $(CONFORMANCE_COVERAGE_RUNNER) $(CONFORMANCE_PROFILE_RUNNERS) $(CONFORMANCE_FULL_CAPACITY_RUNNER) test_dfc_static_signature_ev2 test_dfc_der_no_iso *.dSYM $(ROLE_DIR)
