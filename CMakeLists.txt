# Library build for DFC core.
#
# The Makefile under tests/ runs the unit suites. This build produces the
# library a product links: a static archive of the core for C projects, and
# the shared library with the flat interface in ffi/ that foreign runtimes
# load.
#
#   cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
#   cmake --build build
#   ctest --test-dir build  # CMake integration smoke tests

cmake_minimum_required(VERSION 3.24)
project(dfc-core VERSION 2.3.0 LANGUAGES C)

file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/tiny-crypto-c.rev" DFC_TINY_CRYPTO_REVISION LIMIT_COUNT 1)
string(LENGTH "${DFC_TINY_CRYPTO_REVISION}" DFC_TINY_CRYPTO_REVISION_LENGTH)
if(NOT DFC_TINY_CRYPTO_REVISION MATCHES "^[0-9a-f]+$" OR
   NOT DFC_TINY_CRYPTO_REVISION_LENGTH EQUAL 40)
    message(FATAL_ERROR "tiny-crypto-c.rev must contain one full commit revision")
endif()

include(CMakePackageConfigHelpers)
include(GNUInstallDirs)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# Keep Windows packages self-contained. Callers can still select another MSVC
# runtime explicitly when they control deployment of the matching redistributable.
if(MSVC AND NOT DEFINED CMAKE_MSVC_RUNTIME_LIBRARY)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

set(DFC_ROLE "simulator" CACHE STRING "Build role: target, host or simulator")
set_property(CACHE DFC_ROLE PROPERTY STRINGS target host simulator)
set(DFC_PROFILE "full_ev3" CACHE STRING
    "Feature profile: minimal_ev1, full_ev1, full_ev2, full_ev3 or minimal_ev3")
set_property(CACHE DFC_PROFILE PROPERTY STRINGS minimal_ev1 full_ev1 full_ev2 full_ev3 minimal_ev3)
set(DFC_CRYPTO "tiny" CACHE STRING "Crypto backend: tiny (tiny-crypto-c) or mbedtls (mbedTLS 3.x)")
set_property(CACHE DFC_CRYPTO PROPERTY STRINGS tiny mbedtls)
set(DFC_TINY_CRYPTO_DIR "" CACHE PATH
    "A tiny-crypto-c checkout to build from; empty fetches the pinned release")
if(DFC_ROLE STREQUAL "target")
    set(DFC_DEFAULT_BUILD_SHARED OFF)
else()
    set(DFC_DEFAULT_BUILD_SHARED ON)
endif()
set(DFC_FEATURE_DEFINITIONS "" CACHE STRING
    "Semicolon-separated DFC_ENABLE_* overrides, each ending in =0 or =1")

function(dfc_resolve_feature name default_value output)
    set(value "${default_value}")
    foreach(definition IN LISTS DFC_FEATURE_DEFINITIONS)
        if(definition MATCHES "^${name}=([01])$")
            set(value "${CMAKE_MATCH_1}")
        endif()
    endforeach()
    set(${output} "${value}" PARENT_SCOPE)
endfunction()

# The flat interface, its smoke tests and the JNI library speak DESFire only.
dfc_resolve_feature(DFC_ENABLE_DESFIRE 1 DFC_FEATURE_DESFIRE)
if(NOT DFC_FEATURE_DESFIRE)
    set(DFC_DEFAULT_BUILD_SHARED OFF)
endif()
option(DFC_BUILD_SHARED "Build the shared library with the flat interface" ${DFC_DEFAULT_BUILD_SHARED})
option(DFC_BUILD_STATIC_FFI "Build a static library with the flat interface" OFF)
option(DFC_BUILD_RUST_TARGET_BRIDGE "Build the allocation-neutral Rust target bridge" OFF)
option(DFC_BUILD_TESTS "Build the smoke test for the shared library" ${DFC_BUILD_SHARED})
option(DFC_BUILD_JNI "Build the self-contained Java/Android JNI library" OFF)
option(DFC_BUILD_FOOTPRINT_PROBE "Build the embedded footprint metadata probe" OFF)
set(DFC_TINY_AES_SBOX_MODE "constant_time" CACHE STRING "Tiny-Crypto AES S-box mode: constant_time, runtime, fast, packed, runtime_words")
set_property(CACHE DFC_TINY_AES_SBOX_MODE PROPERTY STRINGS constant_time runtime fast packed runtime_words)
if(DFC_ROLE STREQUAL "target")
    set(_DFC_TINY_DES_SBOX_DEFAULT fast)
else()
    set(_DFC_TINY_DES_SBOX_DEFAULT constant_time)
endif()
set(DFC_TINY_DES_SBOX_MODE "${_DFC_TINY_DES_SBOX_DEFAULT}" CACHE STRING "Tiny-Crypto DES S-box mode: constant_time or fast")
set_property(CACHE DFC_TINY_DES_SBOX_MODE PROPERTY STRINGS constant_time fast)
# Workstation sizes for the credential model. A device build keeps the small
# defaults in dfc_common.h.
if(DFC_ROLE STREQUAL "target")
    set(DFC_DEFAULT_HOST_CAPACITY OFF)
else()
    set(DFC_DEFAULT_HOST_CAPACITY ON)
endif()

option(DFC_HOST_CAPACITY "Size the credential model for a workstation" ${DFC_DEFAULT_HOST_CAPACITY})
if(NOT DFC_FEATURE_DESFIRE AND (DFC_BUILD_SHARED OR DFC_BUILD_STATIC_FFI OR DFC_BUILD_JNI OR
        DFC_BUILD_RUST_TARGET_BRIDGE OR DFC_BUILD_FOOTPRINT_PROBE))
    message(FATAL_ERROR "The flat interface, JNI, Rust bridge and footprint probe require DFC_ENABLE_DESFIRE")
endif()

string(TOUPPER "${DFC_ROLE}" DFC_ROLE_UPPER)
string(TOUPPER "${DFC_PROFILE}" DFC_PROFILE_UPPER)

set(DFC_CORE_SOURCES
    src/dfc_aes_session.c
    src/dfc_an10922.c
    src/dfc_base.c
    src/dfc_challenge.c
    src/dfc_command.c
    src/dfc_common.c
    src/dfc_credential.c
    src/dfc_crypto.c
    src/dfc_crypto_disabled.c
    src/dfc_der.c
    src/dfc_emulator.c
    src/dfc_emulator_access.c
    src/dfc_emulator_commands.c
    src/dfc_emulator_commands_auth.c
    src/dfc_emulator_commands_data.c
    src/dfc_emulator_commands_keys.c
    src/dfc_emulator_commands_lifecycle.c
    src/dfc_emulator_commands_metadata.c
    src/dfc_emulator_commands_proximity.c
    src/dfc_emulator_commands_records.c
    src/dfc_emulator_commands_transactions.c
    src/dfc_emulator_crypto.c
    src/dfc_emulator_iso7816.c
    src/dfc_ev2.c
    src/dfc_ev2_command.c
    src/dfc_ev2_crypto.c
    src/dfc_file.c
    src/dfc_iso_dep_reader.c
    src/dfc_model.c
    src/dfc_profile.c
    src/dfc_reader.c
    src/dfc_response.c
    src/dfc_sdm.c
    src/dfc_secure_messaging.c
    src/dfc_text.c
    src/dfc_text_lines.c
    src/dfc_tlv.c
    src/dfc_transaction_mac.c
    src/dfc_type_a.c
    src/dfc_type_a_reader.c
    src/dfc_virtual_picc.c)

set(DFC_DEFINITIONS
    DFC_BUILD_ROLE=DFC_ROLE_${DFC_ROLE_UPPER}
    DFC_BUILD_PROFILE=DFC_PROFILE_${DFC_PROFILE_UPPER})
foreach(DFC_FEATURE_DEFINITION IN LISTS DFC_FEATURE_DEFINITIONS)
    if(NOT DFC_FEATURE_DEFINITION MATCHES "^DFC_ENABLE_[A-Z0-9_]+=[01]$")
        message(FATAL_ERROR "Invalid feature override: ${DFC_FEATURE_DEFINITION}")
    endif()
    list(APPEND DFC_DEFINITIONS ${DFC_FEATURE_DEFINITION})
endforeach()

# Resolve the feature values that decide which cipher families are reachable.
# Keep this beside DFC_DEFINITIONS so profile defaults and explicit overrides
# cannot select different source sets.
set(DFC_PROFILE_FULL_EV1 OFF)
set(DFC_PROFILE_EV2 OFF)
set(DFC_PROFILE_EV3 OFF)
if(DFC_PROFILE STREQUAL "full_ev1" OR DFC_PROFILE STREQUAL "full_ev2" OR
   DFC_PROFILE STREQUAL "full_ev3")
    set(DFC_PROFILE_FULL_EV1 ON)
endif()
if(DFC_PROFILE STREQUAL "full_ev2" OR DFC_PROFILE STREQUAL "full_ev3")
    set(DFC_PROFILE_EV2 ON)
endif()
if(DFC_PROFILE STREQUAL "full_ev3" OR DFC_PROFILE STREQUAL "minimal_ev3")
    set(DFC_PROFILE_EV3 ON)
endif()

if(NOT DFC_FEATURE_DESFIRE)
    set(DFC_PROFILE_FULL_EV1 OFF)
    set(DFC_PROFILE_EV2 OFF)
    set(DFC_PROFILE_EV3 OFF)
    # What remains when no DESFire source is reachable.
    set(DFC_CORE_SOURCES
        src/dfc_aes_session.c
        src/dfc_base.c
        src/dfc_challenge.c
        src/dfc_crypto.c
        src/dfc_crypto_disabled.c
        src/dfc_iso_dep_reader.c
        src/dfc_type_a.c
        src/dfc_type_a_reader.c)
endif()

# MIFARE sources join the build only with a card that needs them.
dfc_resolve_feature(DFC_ENABLE_MIFARE_CLASSIC 0 DFC_FEATURE_MIFARE_CLASSIC)
dfc_resolve_feature(DFC_ENABLE_MIFARE_MINI 0 DFC_FEATURE_MIFARE_MINI)
dfc_resolve_feature(DFC_ENABLE_MIFARE_ULTRALIGHT 0 DFC_FEATURE_MIFARE_ULTRALIGHT)
dfc_resolve_feature(DFC_ENABLE_MIFARE_ULTRALIGHT_C 0 DFC_FEATURE_MIFARE_ULTRALIGHT_C)
dfc_resolve_feature(DFC_ENABLE_MIFARE_ULTRALIGHT_EV1 0 DFC_FEATURE_MIFARE_ULTRALIGHT_EV1)
dfc_resolve_feature(DFC_ENABLE_MIFARE_ULTRALIGHT_AES 0 DFC_FEATURE_MIFARE_ULTRALIGHT_AES)
dfc_resolve_feature(DFC_ENABLE_MIFARE_PLUS 0 DFC_FEATURE_MIFARE_PLUS)
dfc_resolve_feature(DFC_ENABLE_MIFARE_GEN4 0 DFC_FEATURE_MIFARE_GEN4)
set(DFC_NEEDS_TYPE_A OFF)
if(DFC_FEATURE_MIFARE_PLUS)
    list(APPEND DFC_CORE_SOURCES src/dfc_iso_dep_card.c src/dfc_mfp.c src/dfc_mfp_reader.c
        src/dfc_mfp_session.c)
endif()
if(DFC_FEATURE_MIFARE_GEN4)
    list(APPEND DFC_CORE_SOURCES src/dfc_gen4.c src/dfc_gen4_reader.c)
endif()
if(DFC_FEATURE_MIFARE_CLASSIC OR DFC_FEATURE_MIFARE_MINI OR DFC_FEATURE_MIFARE_PLUS OR
   DFC_FEATURE_MIFARE_GEN4)
    list(APPEND DFC_CORE_SOURCES src/dfc_crypto1.c src/dfc_mfc.c src/dfc_mfc_reader.c)
    set(DFC_NEEDS_TYPE_A ON)
endif()
if(DFC_FEATURE_MIFARE_ULTRALIGHT OR DFC_FEATURE_MIFARE_ULTRALIGHT_C OR
   DFC_FEATURE_MIFARE_ULTRALIGHT_EV1 OR DFC_FEATURE_MIFARE_ULTRALIGHT_AES)
    list(APPEND DFC_CORE_SOURCES src/dfc_mfu.c src/dfc_mfu_reader.c)
    set(DFC_NEEDS_TYPE_A ON)
endif()
if(DFC_NEEDS_TYPE_A)
    list(APPEND DFC_CORE_SOURCES src/dfc_mifare.c)
endif()
dfc_resolve_feature(DFC_ENABLE_MIFARE_FILES ${DFC_NEEDS_TYPE_A} DFC_FEATURE_MIFARE_FILES)
if(DFC_NEEDS_TYPE_A OR DFC_FEATURE_MIFARE_FILES)
    list(APPEND DFC_CORE_SOURCES
        src/dfc_file.c src/dfc_mifare_file.c src/dfc_mifare_text.c src/dfc_text_lines.c
        src/dfc_tlv.c)
    list(REMOVE_DUPLICATES DFC_CORE_SOURCES)
endif()

dfc_resolve_feature(DFC_ENABLE_AUTH_D40 ${DFC_FEATURE_DESFIRE} DFC_FEATURE_AUTH_D40)
dfc_resolve_feature(DFC_ENABLE_AUTH_ISO ${DFC_PROFILE_FULL_EV1} DFC_FEATURE_AUTH_ISO)
dfc_resolve_feature(DFC_ENABLE_AUTH_AES ${DFC_PROFILE_FULL_EV1} DFC_FEATURE_AUTH_AES)
dfc_resolve_feature(DFC_ENABLE_ISO7816 ${DFC_PROFILE_FULL_EV1} DFC_FEATURE_ISO7816)
dfc_resolve_feature(DFC_ENABLE_ISO7816_AUTH ${DFC_FEATURE_ISO7816} DFC_FEATURE_ISO7816_AUTH)
dfc_resolve_feature(DFC_ENABLE_EV2_SECURE_MESSAGING ${DFC_PROFILE_EV2} DFC_FEATURE_EV2_SM)
dfc_resolve_feature(DFC_ENABLE_TRANSACTION_MAC ${DFC_PROFILE_EV2} DFC_FEATURE_TRANSACTION_MAC)
dfc_resolve_feature(DFC_ENABLE_SDM 0 DFC_FEATURE_SDM)
if(DFC_FEATURE_DESFIRE AND DFC_PROFILE STREQUAL "full_ev3")
    dfc_resolve_feature(DFC_ENABLE_SDM 1 DFC_FEATURE_SDM)
endif()
if(DFC_PROFILE_EV2 OR DFC_PROFILE_EV3)
    set(DFC_PROFILE_PROXIMITY ON)
else()
    set(DFC_PROFILE_PROXIMITY OFF)
endif()
dfc_resolve_feature(DFC_ENABLE_PROXIMITY_CHECK ${DFC_PROFILE_PROXIMITY} DFC_FEATURE_PROXIMITY)
dfc_resolve_feature(DFC_ENABLE_VIRTUAL_CARD ${DFC_PROFILE_EV2} DFC_FEATURE_VIRTUAL_CARD)
dfc_resolve_feature(DFC_ENABLE_KEY_SETS ${DFC_PROFILE_EV2} DFC_FEATURE_KEY_SETS)
dfc_resolve_feature(DFC_ENABLE_DELEGATED_APPLICATIONS ${DFC_PROFILE_EV2} DFC_FEATURE_DELEGATED)

set(DFC_NEEDS_AES OFF)
foreach(feature IN ITEMS DFC_FEATURE_AUTH_AES DFC_FEATURE_ISO7816_AUTH DFC_FEATURE_EV2_SM
        DFC_FEATURE_TRANSACTION_MAC DFC_FEATURE_SDM DFC_FEATURE_PROXIMITY
        DFC_FEATURE_VIRTUAL_CARD DFC_FEATURE_KEY_SETS DFC_FEATURE_DELEGATED
        DFC_FEATURE_MIFARE_ULTRALIGHT_AES DFC_FEATURE_MIFARE_PLUS)
    if(${feature})
        set(DFC_NEEDS_AES ON)
    endif()
endforeach()
if(DFC_FEATURE_AUTH_D40 OR DFC_FEATURE_AUTH_ISO OR DFC_FEATURE_ISO7816_AUTH OR
   DFC_FEATURE_MIFARE_ULTRALIGHT_C OR DFC_FEATURE_MIFARE_GEN4)
    set(DFC_NEEDS_DES ON)
else()
    set(DFC_NEEDS_DES OFF)
endif()

if(DFC_NEEDS_AES)
    list(APPEND DFC_CORE_SOURCES src/aes_cmac.c)
endif()
if(DFC_NEEDS_DES)
    list(APPEND DFC_CORE_SOURCES src/des_cmac.c src/dfc_crypto_des_chain.c)
endif()
dfc_resolve_feature(DFC_ENABLE_LOOPBACK 0 DFC_FEATURE_LOOPBACK)
if(DFC_FEATURE_LOOPBACK)
    list(APPEND DFC_CORE_SOURCES
        src/dfc_loopback_line.c src/dfc_loopback_card.c src/dfc_file.c src/dfc_tlv.c)
    list(REMOVE_DUPLICATES DFC_CORE_SOURCES)
endif()
set(DFC_HOST_MAX_APPS 254)
set(DFC_HOST_MAX_FILES 512)
set(DFC_HOST_FILE_POOL_SIZE 65536)
set(DFC_HOST_KEY_POOL_SIZE 16384)
set(DFC_HOST_MAX_FILE_DATA 8192)
foreach(DFC_CAPACITY IN ITEMS
        DFC_MAX_APPS DFC_MAX_FILES DFC_MAX_KEYS DFC_FILE_POOL_SIZE
        DFC_KEY_POOL_SIZE DFC_MAX_FILE_DATA)
    string(REGEX REPLACE "^DFC_" "" DFC_CAPACITY_SUFFIX "${DFC_CAPACITY}")
    set(${DFC_CAPACITY} "" CACHE STRING "Override ${DFC_CAPACITY} for this build")
    if(NOT "${${DFC_CAPACITY}}" STREQUAL "")
        if(NOT "${${DFC_CAPACITY}}" MATCHES "^[1-9][0-9]*$")
            message(FATAL_ERROR "${DFC_CAPACITY} must be a positive integer")
        endif()
        list(APPEND DFC_DEFINITIONS ${DFC_CAPACITY}=${${DFC_CAPACITY}})
    elseif(DFC_HOST_CAPACITY AND DEFINED DFC_HOST_${DFC_CAPACITY_SUFFIX})
        list(APPEND DFC_DEFINITIONS ${DFC_CAPACITY}=${DFC_HOST_${DFC_CAPACITY_SUFFIX}})
    endif()
endforeach()

# ------------------------------------------------------------------ crypto ---

# The TLV reader comes from tiny-crypto-c whichever library does the crypto.
if(DFC_TINY_CRYPTO_DIR)
    set(tiny_crypto_SOURCE_DIR "${DFC_TINY_CRYPTO_DIR}")
    # A bundle without its history cannot be checked. A checkout can.
    if(EXISTS "${DFC_TINY_CRYPTO_DIR}/.git")
        find_package(Git QUIET)
    endif()
    if(GIT_FOUND)
        execute_process(
            COMMAND ${GIT_EXECUTABLE} -C "${DFC_TINY_CRYPTO_DIR}" rev-parse HEAD
            OUTPUT_VARIABLE DFC_TINY_CRYPTO_HEAD
            OUTPUT_STRIP_TRAILING_WHITESPACE
            ERROR_QUIET)
        if(DFC_TINY_CRYPTO_HEAD AND
           NOT DFC_TINY_CRYPTO_HEAD STREQUAL DFC_TINY_CRYPTO_REVISION)
            message(FATAL_ERROR
                "DFC_TINY_CRYPTO_DIR is at ${DFC_TINY_CRYPTO_HEAD}, not the revision "
                "${DFC_TINY_CRYPTO_REVISION} that tiny-crypto-c.rev names")
        endif()
    endif()
else()
    include(FetchContent)
    FetchContent_Declare(tiny_crypto
        GIT_REPOSITORY https://github.com/mistial-dev/tiny-crypto-c.git
        GIT_TAG ${DFC_TINY_CRYPTO_REVISION})
    # The Flipper v5.0.0 package is a source bundle without a top-level
    # CMakeLists.txt. FetchContent populates it without adding another
    # crypto target; this project compiles only the selected files below.
    FetchContent_MakeAvailable(tiny_crypto)
endif()
# Profile bit 1 is DER.
list(APPEND DFC_DEFINITIONS
    TC_ENABLE_TLV=1 TC_TLV_READ_PROFILES=1 TC_TLV_HEADER_PROFILES=1
    TC_TLV_CURSOR_PROFILES=0 TC_TLV_WALK_PROFILES=0 TC_TLV_TREE_PROFILES=0
    TC_TLV_STREAM_PROFILES=0 TC_TLV_ENCODE_PROFILES=0)

if(DFC_CRYPTO STREQUAL "tiny")
    set(_DFC_AES_SBOX_MODES constant_time runtime fast packed runtime_words)
    set(_DFC_DES_SBOX_MODES constant_time fast)
    if(NOT DFC_TINY_AES_SBOX_MODE IN_LIST _DFC_AES_SBOX_MODES)
        message(FATAL_ERROR "Unsupported DFC_TINY_AES_SBOX_MODE: ${DFC_TINY_AES_SBOX_MODE}")
    endif()
    if(NOT DFC_TINY_DES_SBOX_MODE IN_LIST _DFC_DES_SBOX_MODES)
        message(FATAL_ERROR "Unsupported DFC_TINY_DES_SBOX_MODE: ${DFC_TINY_DES_SBOX_MODE}")
    endif()
    string(TOUPPER "${DFC_TINY_AES_SBOX_MODE}" _DFC_AES_SBOX_SUFFIX)
    string(TOUPPER "${DFC_TINY_DES_SBOX_MODE}" _DFC_DES_SBOX_SUFFIX)
    if(DFC_ROLE STREQUAL "target")
        message(NOTICE "Tiny-Crypto target S-box modes: AES=${DFC_TINY_AES_SBOX_MODE}, DES=${DFC_TINY_DES_SBOX_MODE}; fast mode is variable-time and is required to keep secured EV2 responses within the default ~77 ms frame-wait budget")
    endif()
    set(DFC_CRYPTO_SOURCES
        ${tiny_crypto_SOURCE_DIR}/src/tlv.c
        ${tiny_crypto_SOURCE_DIR}/src/common.c
        ${tiny_crypto_SOURCE_DIR}/src/block_modes.c
        ${tiny_crypto_SOURCE_DIR}/src/mac_core.c
        ${tiny_crypto_SOURCE_DIR}/src/an10922.c
        ${tiny_crypto_SOURCE_DIR}/src/crc.c)
    if(DFC_NEEDS_AES)
        list(APPEND DFC_CRYPTO_SOURCES
            ${tiny_crypto_SOURCE_DIR}/src/aes.c
            ${tiny_crypto_SOURCE_DIR}/src/aes_cmac.c
            ${tiny_crypto_SOURCE_DIR}/src/aes_mac.c
            ${tiny_crypto_SOURCE_DIR}/src/aes_modes.c)
    endif()
    if(DFC_NEEDS_DES)
        list(APPEND DFC_CRYPTO_SOURCES
            ${tiny_crypto_SOURCE_DIR}/src/des.c
            ${tiny_crypto_SOURCE_DIR}/src/des_mac.c
            ${tiny_crypto_SOURCE_DIR}/src/des_modes.c)
    endif()
    set(DFC_CRYPTO_INCLUDES ${tiny_crypto_SOURCE_DIR}/src)
    list(APPEND DFC_DEFINITIONS
        DFC_CRYPTO_BACKEND_TINY=1
        TC_ENABLE_AES=$<BOOL:${DFC_NEEDS_AES}> TC_AES_ENABLE_CBC=$<BOOL:${DFC_NEEDS_AES}> TC_AES_ENABLE_CTR=0
        TC_AES_ENABLE_CMAC=$<BOOL:${DFC_NEEDS_AES}>
        TC_AES_CMAC_GENERATE_STREAM_WIDTHS=$<IF:$<BOOL:${DFC_NEEDS_AES}>,1,0>
        TC_ENABLE_DES=$<BOOL:${DFC_NEEDS_DES}> TC_DES_ENABLE_ECB=$<BOOL:${DFC_NEEDS_DES}> TC_DES_ENABLE_CBC=$<BOOL:${DFC_NEEDS_DES}> TC_DES_ENABLE_CTR=0
        TC_DES_ENABLE_CMAC=$<BOOL:${DFC_NEEDS_DES}>
        TC_FOOTGUN_SINGLE_DES=$<BOOL:${DFC_NEEDS_DES}>
        TC_FOOTGUN_DES_WEAK_KEYS=$<BOOL:${DFC_NEEDS_DES}>
        TC_AES_SBOX_MODE=TC_AES_SBOX_MODE_${_DFC_AES_SBOX_SUFFIX}
        TC_AES_WIDE_OPS=$<STREQUAL:${DFC_TINY_AES_SBOX_MODE},fast>
        TC_DES_SBOX_MODE=TC_DES_SBOX_MODE_${_DFC_DES_SBOX_SUFFIX}
        TC_ENABLE_AN10922=$<OR:$<BOOL:${DFC_NEEDS_AES}>,$<BOOL:${DFC_NEEDS_DES}>>
        TC_AN10922_ENABLE_AES128=$<BOOL:${DFC_NEEDS_AES}>
        TC_AN10922_ENABLE_TDEA2=$<BOOL:${DFC_NEEDS_DES}>
        TC_AN10922_ENABLE_TDEA3=$<BOOL:${DFC_NEEDS_DES}>
        TC_DES_ENABLE_TDES=1 TC_ENABLE_CRC=1 TC_CRC_ENABLE_16=1 TC_CRC_ENABLE_32=1
        TC_ENABLE_SHA256=0)
elseif(DFC_CRYPTO STREQUAL "mbedtls")
    find_path(DFC_MBEDTLS_INCLUDE mbedtls/des.h
        HINTS /opt/homebrew/opt/mbedtls@3/include /usr/local/opt/mbedtls@3/include)
    find_library(DFC_MBEDCRYPTO mbedcrypto
        HINTS /opt/homebrew/opt/mbedtls@3/lib /usr/local/opt/mbedtls@3/lib)
    if(NOT DFC_MBEDTLS_INCLUDE OR NOT DFC_MBEDCRYPTO)
        message(FATAL_ERROR "mbedTLS 3.x not found; set DFC_MBEDTLS_INCLUDE and DFC_MBEDCRYPTO")
    endif()
    set(DFC_CRYPTO_SOURCES ${tiny_crypto_SOURCE_DIR}/src/tlv.c)
    set(DFC_CRYPTO_INCLUDES ${DFC_MBEDTLS_INCLUDE} ${tiny_crypto_SOURCE_DIR}/src)
    set(DFC_CRYPTO_LIBRARIES ${DFC_MBEDCRYPTO})
    list(APPEND DFC_DEFINITIONS DFC_CRYPTO_BACKEND_MBEDTLS=1
        TC_ENABLE_AES=0 TC_ENABLE_DES=0 TC_ENABLE_AN10922=0 TC_ENABLE_CRC=0 TC_ENABLE_SHA256=0)
else()
    message(FATAL_ERROR "DFC_CRYPTO must be tiny or mbedtls")
endif()

option(DFC_WARNINGS_AS_ERRORS "Treat dfc-core warnings as errors" OFF)
if(MSVC)
    set(DFC_WARNINGS /W4 /wd4100 /wd4127 /wd4200 /wd4204 /wd4221 /wd4389)
    if(DFC_WARNINGS_AS_ERRORS)
        list(APPEND DFC_WARNINGS /WX)
    endif()
else()
    set(DFC_WARNINGS -Wall -Wextra -Wredundant-decls)
    if(DFC_WARNINGS_AS_ERRORS)
        list(APPEND DFC_WARNINGS -Werror)
    endif()
    if(DFC_WARNINGS_AS_ERRORS AND CMAKE_C_COMPILER_ID STREQUAL "GNU")
        list(APPEND DFC_WARNINGS -Werror=maybe-uninitialized)
    endif()
endif()

# -------------------------------------------------------------- libraries ---

# Compiled once, then archived for C projects that bring their own platform
# port and linked whole into the shared library.
add_library(dfc_objects OBJECT ${DFC_CORE_SOURCES} ${DFC_CRYPTO_SOURCES})
target_include_directories(dfc_objects PUBLIC src port PRIVATE ${DFC_CRYPTO_INCLUDES})
target_compile_definitions(dfc_objects PUBLIC ${DFC_DEFINITIONS})
target_compile_options(dfc_objects PRIVATE ${DFC_WARNINGS})
if(NOT DFC_ROLE STREQUAL "target")
    if(MSVC)
        target_compile_options(dfc_objects PRIVATE /GS)
    elseif(CMAKE_C_COMPILER_ID MATCHES "^(AppleClang|Clang|GNU)$")
        target_compile_options(dfc_objects PRIVATE -fstack-protector-strong)
        target_compile_definitions(dfc_objects PRIVATE $<$<CONFIG:Release>:_FORTIFY_SOURCE=2>)
    endif()
endif()
if(DFC_ROLE STREQUAL "target" AND
   CMAKE_C_COMPILER_ID MATCHES "^(AppleClang|Clang|GNU)$")
    # Firmware linkers can discard unused entry points only when each function
    # and object has its own section. The integrating firmware still decides
    # whether to enable linker garbage collection.
    target_compile_options(dfc_objects PRIVATE -ffunction-sections -fdata-sections)
endif()
set_target_properties(dfc_objects PROPERTIES C_VISIBILITY_PRESET default)
if(DFC_BUILD_SHARED OR DFC_BUILD_JNI)
    set_property(TARGET dfc_objects PROPERTY POSITION_INDEPENDENT_CODE ON)
endif()

add_library(dfc_core STATIC $<TARGET_OBJECTS:dfc_objects>)
target_include_directories(dfc_core PUBLIC src port)
target_compile_definitions(dfc_core PUBLIC ${DFC_DEFINITIONS})
target_link_libraries(dfc_core PUBLIC ${DFC_CRYPTO_LIBRARIES})

if(DFC_BUILD_TESTS)
    enable_testing()
    # Every object goes into this link, so a call into a part that this build leaves out
    # fails here. A static library would hide it.
    add_executable(dfc_role_smoke tests/dfc_role_smoke.c $<TARGET_OBJECTS:dfc_objects>
        port/host/dfc_port_host.c port/host/dfc_bytebuf_host.c)
    target_include_directories(dfc_role_smoke PRIVATE src port port/host)
    target_compile_definitions(dfc_role_smoke PRIVATE ${DFC_DEFINITIONS})
    target_compile_options(dfc_role_smoke PRIVATE ${DFC_WARNINGS})
    target_link_libraries(dfc_role_smoke PRIVATE ${DFC_CRYPTO_LIBRARIES})
    add_test(NAME role-smoke COMMAND dfc_role_smoke)
    # This test checks the ciphers through DESFire key diversification.
    if(DFC_FEATURE_DESFIRE)
        add_executable(test_cipher_profile tests/test_cipher_profile.c)
        if(DFC_CRYPTO STREQUAL "tiny")
            target_include_directories(test_cipher_profile PRIVATE ${DFC_CRYPTO_INCLUDES})
        endif()
        target_compile_options(test_cipher_profile PRIVATE ${DFC_WARNINGS})
        target_link_libraries(test_cipher_profile PRIVATE dfc_core)
        add_test(NAME cipher-profile COMMAND test_cipher_profile)
    endif()
endif()

if(DFC_BUILD_FOOTPRINT_PROBE)
    add_library(dfc_footprint_probe OBJECT tests/embedded_footprint_probe.c)
    target_include_directories(dfc_footprint_probe PRIVATE src port)
    target_compile_definitions(dfc_footprint_probe PRIVATE ${DFC_DEFINITIONS})
    target_compile_options(dfc_footprint_probe PRIVATE ${DFC_WARNINGS})
endif()

set(DFC_FFI_IMPLEMENTATION_SOURCES
        ffi/dfc_ffi.c
        ffi/dfc_ffi_an10922.c
        ffi/dfc_ffi_credential.c
        ffi/dfc_ffi_mifare.c
        ffi/dfc_ffi_mifare_reader.c
        ffi/dfc_ffi_model.c
        ffi/dfc_ffi_picc.c
        ffi/dfc_ffi_reader.c
        ffi/dfc_ffi_response.c
        ffi/dfc_ffi_sdm.c
        ffi/dfc_ffi_transaction_mac.c)

set(DFC_FFI_SOURCES
        $<TARGET_OBJECTS:dfc_objects>
        ${DFC_FFI_IMPLEMENTATION_SOURCES}
        port/ffi/dfc_port_ffi.c
        port/host/dfc_bytebuf_host.c)

function(dfc_configure_host_library_hardening target)
    target_compile_options(${target} PRIVATE ${DFC_WARNINGS})
    if(MSVC)
        target_compile_options(${target} PRIVATE /GS)
        target_link_options(${target} PRIVATE /DYNAMICBASE /NXCOMPAT /guard:cf)
    elseif(CMAKE_C_COMPILER_ID MATCHES "^(AppleClang|Clang|GNU)$")
        target_compile_options(${target} PRIVATE -fstack-protector-strong)
        target_compile_definitions(${target} PRIVATE $<$<CONFIG:Release>:_FORTIFY_SOURCE=2>)
        if(UNIX AND NOT APPLE)
            target_link_options(${target} PRIVATE -Wl,-z,relro,-z,now)
        endif()
    endif()
endfunction()

function(dfc_configure_ffi_target target)
    target_include_directories(${target}
        PUBLIC
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/ffi>
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src>
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/port>
            $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/dfc>
        PRIVATE port/ffi port/host)
    target_compile_definitions(
        ${target} PUBLIC ${DFC_DEFINITIONS} DFC_ENABLE_FFI=1 PRIVATE DFC_FFI_BUILD=1)
    dfc_configure_host_library_hardening(${target})
    target_link_libraries(${target} PRIVATE ${DFC_CRYPTO_LIBRARIES})
    if(WIN32)
        target_link_libraries(${target} PRIVATE bcrypt)
        # Export every function, so a binding can call the plain encoders
        # (dfc_command_*) as well as the flat interface.
        set_target_properties(${target} PROPERTIES WINDOWS_EXPORT_ALL_SYMBOLS ON)
    endif()
endfunction()

if(DFC_BUILD_SHARED)
    add_library(dfc SHARED ${DFC_FFI_SOURCES})
    dfc_configure_ffi_target(dfc)
    # libdfc on every platform. On Windows a plain dfc.dll collides with the
    # managed Dfc.dll beside it: file names ignore case there, and the loader
    # hands back the already-loaded assembly instead of the native library.
    set_target_properties(dfc PROPERTIES
        PREFIX "lib"
        C_VISIBILITY_PRESET default
        VERSION ${PROJECT_VERSION}
        SOVERSION ${PROJECT_VERSION_MAJOR})
    install(TARGETS dfc EXPORT dfc-core-targets
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
    install(FILES ffi/dfc_ffi.h ffi/dfc_ffi_mifare.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/dfc)
    set(DFC_HAS_INSTALLABLE_FFI ON)

    if(DFC_BUILD_TESTS)
        target_compile_definitions(dfc PRIVATE DFC_FFI_TEST_SYSTEM_RANDOM=1)
        add_executable(test_dfc_ffi tests/test_dfc_ffi.c)
        target_compile_definitions(test_dfc_ffi PRIVATE DFC_FFI_TEST_SYSTEM_RANDOM=1)
        target_include_directories(test_dfc_ffi PRIVATE port/ffi)
        target_compile_options(test_dfc_ffi PRIVATE ${DFC_WARNINGS})
        target_link_libraries(test_dfc_ffi PRIVATE dfc)
        add_test(NAME ffi COMMAND test_dfc_ffi)
    endif()
endif()

if(DFC_BUILD_STATIC_FFI)
    add_library(dfc_ffi_static STATIC ${DFC_FFI_SOURCES})
    dfc_configure_ffi_target(dfc_ffi_static)
    set_target_properties(dfc_ffi_static PROPERTIES OUTPUT_NAME dfc)
    if(NOT DFC_BUILD_SHARED)
        set_target_properties(dfc_ffi_static PROPERTIES EXPORT_NAME dfc)
    endif()
    install(TARGETS dfc_ffi_static EXPORT dfc-core-targets
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
    install(FILES ffi/dfc_ffi.h ffi/dfc_ffi_mifare.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/dfc)
    set(DFC_HAS_INSTALLABLE_FFI ON)
endif()

if(DFC_HAS_INSTALLABLE_FFI)
    configure_package_config_file(
        cmake/dfc-core-config.cmake.in
        ${CMAKE_CURRENT_BINARY_DIR}/dfc-core-config.cmake
        INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/dfc-core)
    write_basic_package_version_file(
        ${CMAKE_CURRENT_BINARY_DIR}/dfc-core-config-version.cmake
        VERSION ${PROJECT_VERSION}
        COMPATIBILITY SameMajorVersion)
    install(EXPORT dfc-core-targets
        FILE dfc-core-targets.cmake
        NAMESPACE dfc::
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/dfc-core)
    install(FILES
        ${CMAKE_CURRENT_BINARY_DIR}/dfc-core-config.cmake
        ${CMAKE_CURRENT_BINARY_DIR}/dfc-core-config-version.cmake
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/dfc-core)
endif()

if(DFC_BUILD_RUST_TARGET_BRIDGE)
    if(NOT DFC_ROLE STREQUAL "target")
        message(FATAL_ERROR "DFC_BUILD_RUST_TARGET_BRIDGE requires DFC_ROLE=target")
    endif()
    add_library(dfc_rust_target STATIC ffi/dfc_target_ffi.c)
    target_include_directories(dfc_rust_target PUBLIC ffi src port)
    target_compile_definitions(dfc_rust_target PUBLIC ${DFC_DEFINITIONS})
    target_compile_options(dfc_rust_target PRIVATE ${DFC_WARNINGS})
    target_link_libraries(dfc_rust_target PUBLIC dfc_core)
    install(TARGETS dfc_core dfc_rust_target ARCHIVE DESTINATION lib)
    install(FILES ffi/dfc_target_ffi.h DESTINATION include)
endif()

if(DFC_BUILD_JNI)
    if(NOT ANDROID)
        find_package(JNI REQUIRED)
    endif()
    add_library(dfc_jni SHARED
        $<TARGET_OBJECTS:dfc_objects>
        ${DFC_FFI_IMPLEMENTATION_SOURCES}
        port/ffi/dfc_port_ffi.c
        port/host/dfc_bytebuf_host.c
        bindings/jni/dfc_jni.c
        bindings/jni/dfc_jni_credential.c
        bindings/jni/dfc_jni_mifare.c
        bindings/jni/dfc_jni_model.c
        bindings/jni/dfc_jni_picc.c
        bindings/jni/dfc_jni_reader.c)
    target_include_directories(dfc_jni PRIVATE
        ffi src port port/ffi port/host ${JNI_INCLUDE_DIRS})
    target_compile_definitions(dfc_jni PUBLIC ${DFC_DEFINITIONS} DFC_ENABLE_FFI=1
        PRIVATE DFC_FFI_BUILD=1)
    dfc_configure_host_library_hardening(dfc_jni)
    # JNI calls arrive through the VM-provided function table; linking a host
    # JVM library would also prevent cross-compiling platform classifier jars.
    target_link_libraries(dfc_jni PRIVATE ${DFC_CRYPTO_LIBRARIES})
    if(WIN32)
        target_link_libraries(dfc_jni PRIVATE bcrypt)
    endif()
    # Family modules share internal helpers, but only JNIEXPORT entry points
    # belong in the dynamic symbol table.
    set_target_properties(dfc_jni PROPERTIES C_VISIBILITY_PRESET hidden)
    install(TARGETS dfc_jni LIBRARY DESTINATION lib RUNTIME DESTINATION bin)

    if(DFC_BUILD_TESTS)
        enable_testing()
        add_executable(test_dfc_jni_queue tests/java/test_dfc_jni_queue.c)
        target_include_directories(test_dfc_jni_queue PRIVATE bindings/jni)
        target_compile_options(test_dfc_jni_queue PRIVATE ${DFC_WARNINGS})
        add_test(NAME jni_replay_queue COMMAND test_dfc_jni_queue)
    endif()
endif()
