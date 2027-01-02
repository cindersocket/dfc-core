// Credential files other implementations share: valid ones in both encodings, and
// broken ones, which must be refused for the fault they were given and for no other.
#include <dirent.h>
#include <stdio.h>
#include <string.h>

#include "dfc_der.h"
#include "dfc_text.h"
#include "munit.h"

#define ROOT "vectors/desfire/"

static DfcCredential credential;
static uint8_t content[128 * 1024];
static uint8_t encoded[2][32 * 1024];

static size_t read_whole(const char* path) {
    FILE* file = fopen(path, "rb");
    if(!file) munit_errorf("cannot open %s", path);
    size_t length = fread(content, 1, sizeof(content) - 1, file);
    munit_assert_int(fgetc(file), ==, EOF);
    fclose(file);
    return length;
}

static bool ends_with(const char* text, const char* ending) {
    size_t length = strlen(text), tail = strlen(ending);
    return length > tail && strcmp(text + length - tail, ending) == 0;
}

static DfcTextStatus load(const char* path) {
    size_t length = read_whole(path);
    return dfc_credential_load(&credential, content, length, NULL);
}

// Calls `check` with the path of every fixture that has this ending, less the ending.
static unsigned for_each(const char* folder, const char* ending, void (*check)(const char*)) {
    static const char* const versions[] = {"v4", "v5", "v6"};
    unsigned count = 0;
    for(size_t i = 0; i < sizeof(versions) / sizeof(versions[0]); i++) {
        char path[512];
        snprintf(path, sizeof(path), ROOT "%s/%s", versions[i], folder);
        DIR* directory = opendir(path);
        if(!directory) munit_errorf("cannot open %s", path);
        for(struct dirent* entry; (entry = readdir(directory));) {
            if(!ends_with(entry->d_name, ending)) continue;
            char stem[1024];
            snprintf(
                stem,
                sizeof(stem),
                "%s/%.*s",
                path,
                (int)(strlen(entry->d_name) - strlen(ending)),
                entry->d_name);
            check(stem);
            count++;
        }
        closedir(directory);
    }
    return count;
}

static void check_pair(const char* stem) {
    static const char* const endings[] = {".dfc", ".dfcb"};
    size_t length[2];
    for(unsigned i = 0; i < 2; i++) {
        char path[1100];
        snprintf(path, sizeof(path), "%s%s", stem, endings[i]);
        DfcTextStatus status = load(path);
        if(status != DfcTextOk) munit_errorf("%s: status %d", path, (int)status);
        munit_assert_int(
            dfc_der_encode(&credential, encoded[i], sizeof(encoded[i]), &length[i]), ==, DfcDerOk);
        dfc_credential_clear(&credential);
    }
    munit_assert_size(length[0], ==, length[1]);
    munit_assert_memory_equal(length[0], encoded[0], encoded[1]);
}

// How to mend the one fault of a broken file. It must then load, so the fault was the only one.
typedef struct {
    const char* name; // The file, from its version on
    const char* says; // How the message for a text begins
    const char* broken; // Text, or octets in hex
    const char* mended;
    size_t at; // Where the octets of a binary file are
} Fault;

#define V4             "v4/format/reject/"
#define V5             "v5/format/reject/"
#define V6             "v6/format/reject/"
#define MODEL          "the model breaks a DFC format rule"
#define NO_KEY         "missing required key "
#define APP            "Application 00 "
#define FIXED_BY(line) line "\n", ""

static const Fault faults[] = {
    {V4 "text-bad-enumeration-token", "UID Provenance: unknown token", "Nope", "Random", 0},
    {V4 "text-capability-data-length",
     APP "Capability Data: expected 10",
     "Capability Data: 01 02 03",
     "Capability Data: 01 02 03 04 05 06 07 08 09 0A",
     0},
    {V4 "text-dam-key-length",
     "PICC DAM Authentication Key: expected 16",
     "Authentication Key: 40 41 42 43",
     "Authentication Key: 40 41 42 43 44 45 46 47 48 49 4A 4B 4C 4D 4E 4F",
     0},
    {V4 "text-delegated-free-blocks-above-quota",
     APP "Delegated Free Blocks: exceeds the quota",
     "Free Blocks: 100",
     "Free Blocks: 40",
     0},
    {V4 "text-duplicate-key",
     "duplicate key Card Storage",
     "Card Storage: 4096\nCard Storage: 4096",
     "Card Storage: 4096",
     0},
    {V4 "text-empty-value", "expected 'Key: Value'", "SM Disable:\n", "SM Disable: 00\n", 0},
    {V4 "text-ev2-capabilities-length",
     "PICC EV2 Card Capabilities: expected 6",
     "Capabilities: 01 02 03",
     "Capabilities: 01 02 03 04 05 06",
     0},
    {V4 "text-ev3-feature-on-ev2-credential", MODEL, "Generation: EV2", "Generation: EV3", 0},
    {V4 "text-key-count-above-limit",
     APP "Key Count: 15 outside 0..14",
     "Key Count: 15",
     "Key Count: 3",
     0},
    {V4 "text-key-set-count-below-minimum",
     APP "Key Set Count: 1 outside 2..16",
     "Key Set Count: 1",
     "Key Set Count: 2",
     0},
    {V4 "text-key-set-maximum-key-size",
     APP "Key Set Maximum Key Size: maximum key size shall be",
     "Maximum Key Size: 20",
     "Maximum Key Size: 16",
     0},
    {V4 "text-key-set-type-exceeds-maximum",
     APP "Key Set 00 Type: key type exceeds the maximum",
     "Key Set 00 Type: ISO",
     "Key Set 00 Type: AES",
     0},
    {V4 "text-key-set-zero-not-initialized",
     APP "Key Set 00: set zero shall be initialized",
     "Key Set 00 Initialized: 0",
     "Key Set 00 Initialized: 1",
     0},
    {V4 "text-lowercase-hex", "UID: not uppercase hex", "66 7f", "66 7F", 0},
    {V4 "text-proximity-published-time-above-limit",
     "PICC Proximity Published Response Time: 65536 outside",
     "Time: 65536",
     "Time: 65535",
     0},
    {V4 "text-sdm-missing-read-counter",
     NO_KEY APP "File 00 SDM Read Counter",
     APP "File 01 Number",
     APP "File 00 SDM Read Counter: 7\n" APP "File 01 Number",
     0},
    {V4 "text-static-signature-length",
     "Card Static Signature: expected 56 octets, found 55",
     "Signature: 10 12",
     "Signature: 10 11 12",
     0},
    {V4 "text-trailing-whitespace", "trailing whitespace", "Random \n", "Random\n", 0},
    {V4 "text-unrecognised-key",
     "unrecognised or out of order key Card Colour",
     FIXED_BY("Card Colour: Blue"),
     0},
    {V4 "text-v4-version-override",
     NO_KEY "Card Storage",
     FIXED_BY("Card Hardware Version: 04 01 01 12 00 18 05"),
     0},
    {V4 "text-virtual-card-uid-length",
     "PICC Virtual Card UID: length shall be",
     "Virtual Card UID: 04 82 6A 32 91",
     "Virtual Card UID: 04 82 6A 32 91 10 80",
     0},
    {V4 "text-wrong-filetype", "Filetype shall be", "Something Else", "DFC Credential", 0},
    {V5 "text-short-card-hardware-version",
     "Card Hardware Version: expected 7",
     "Hardware Version: 04 01 01 12 00 18",
     "Hardware Version: 04 01 01 12 00 18 05",
     0},
    {V6 "text-aes-native-iso-key-mismatch", MODEL, "ISO, AES,", "AES,", 0},
    {V6 "text-invalid-access-key-reference", MODEL, "Rights: 1E EE", "Rights: 0E EE", 0},
    {V6 "text-invalid-limited-credit", MODEL, "Limited Credit: 04", "Limited Credit: 03", 0},
    {V6 "text-invalid-sdm-access-rights",
     MODEL,
     "SDM Access Rights: E1 21",
     "SDM Access Rights: E0 F0",
     0},
    {V6 "text-invalid-sdm-options", MODEL, "SDM Options: 02", "SDM Options: 01", 0},
    {V6 "text-invalid-transaction-mac-access-rights", MODEL, "Rights: EE EE", "Rights: EF EE", 0},
    {V6 "text-invalid-transaction-mac-key-type", MODEL, "Key Type: 1", "Key Type: 2", 0},
    {V6 "text-out-of-order",
     NO_KEY "Card Generation",
     "Card Storage: 4096\nCard Generation: EV3",
     "Card Generation: EV3\nCard Storage: 4096",
     0},
    {V6 "text-preferred-multiple",
     "PICC Preferred Authentication Command: expected one",
     "Command: D40, ISO7816",
     "Command: ISO7816",
     0},
    {V6 "text-preferred-not-supported", MODEL, "Command: AES", "Command: ISO7816", 0},
    {V4 "binary-duplicate-aid", NULL, "000001", "F14947", 440},
    {V4 "binary-encoded-default", NULL, "830100", "8301FF", 39},
    {V4 "binary-key-set-not-contiguous", NULL, "800105", "800101", 557},
    {V4 "binary-key-slot-out-of-order", NULL, "800105", "800100", 183},
    {V4 "binary-sdm-offset-outside-file", NULL, "820140", "82013F", 372},
    {V4 "binary-trailing-octet", NULL, "A70000", "A700", 480},
    {V4 "binary-transaction-mac", NULL, "810105", "810102", 333},
    {V4 "binary-truncated", NULL, "A7", "A700", 480},
    {V4 "binary-type-contents-mismatch", NULL, "810100", "810102", 333},
    {V4 "binary-unnamed-enumeration", NULL, "800109", "800101", 9},
    {V4 "binary-wrong-root-tag", NULL, "30", "60", 0},
    // This one also ends too soon. test_long_length has the rule on its own.
    {V4 "binary-non-minimal-length", NULL, NULL, NULL, 0},
    // All zeros, and no card of the test build fills a file of this size.
    {V4 "binary-oversize", NULL, NULL, NULL, 0},
};

#define FAULTS (sizeof(faults) / sizeof(faults[0]))

// Puts `octets` in place of the `cut` ones at `at`. Returns the new length.
static size_t
    splice(size_t length, size_t at, size_t cut, const uint8_t* octets, size_t octets_length) {
    munit_assert_size(at + cut, <=, length);
    munit_assert_size(length - cut + octets_length, <, sizeof(content));
    memmove(content + at + octets_length, content + at + cut, length - at - cut);
    memcpy(content + at, octets, octets_length);
    return length - cut + octets_length;
}

static size_t from_hex(const char* hex, uint8_t* octets) {
    size_t length = strlen(hex) / 2;
    for(size_t i = 0; i < length; i++) {
        unsigned value;
        munit_assert_int(sscanf(hex + 2 * i, "%2x", &value), ==, 1);
        octets[i] = (uint8_t)value;
    }
    return length;
}

static size_t mend(const Fault* fault, size_t length, bool binary) {
    if(binary) {
        uint8_t broken[8], mended[8];
        size_t cut = from_hex(fault->broken, broken), put = from_hex(fault->mended, mended);
        munit_assert_size(fault->at + cut, <=, length);
        munit_assert_memory_equal(cut, content + fault->at, broken);
        return splice(length, fault->at, cut, mended, put);
    }
    content[length] = '\0';
    char* found = strstr((char*)content, fault->broken);
    if(!found) munit_errorf("%s: the fault is not there", fault->name);
    if(strstr(found + 1, fault->broken)) munit_errorf("%s: the fault is there twice", fault->name);
    return splice(
        length,
        (size_t)(found - (char*)content),
        strlen(fault->broken),
        (const uint8_t*)fault->mended,
        strlen(fault->mended));
}

static void check_refused(const char* stem) {
    char path[1100];
    snprintf(path, sizeof(path), "%s.expect", stem);
    size_t length = read_whole(path);
    munit_assert_size(length, >=, 10);
    munit_assert_memory_equal(10, content, "malformed ");
    munit_assert_size(length, >, 12); // The rule
    const Fault* fault = NULL;
    for(size_t i = 0; i < FAULTS; i++)
        if(strcmp(stem + strlen(ROOT), faults[i].name) == 0) fault = &faults[i];
    if(!fault) munit_errorf("%s: say how to mend it", stem);

    bool binary = strstr(stem, "/binary-") != NULL;
    snprintf(path, sizeof(path), "%s%s", stem, binary ? ".dfcb" : ".dfc");
    length = read_whole(path);
    DfcTextError error;
    DfcTextStatus status = dfc_credential_load(&credential, content, length, &error);
    if(status != DfcTextMalformed) munit_errorf("%s: status %d", path, (int)status);
    if(fault->says && strncmp(error.message, fault->says, strlen(fault->says)) != 0)
        munit_errorf("%s: %s", path, error.message);
    if(!fault->broken) return;
    length = mend(fault, length, binary);
    status = dfc_credential_load(&credential, content, length, &error);
    if(status != DfcTextOk) munit_errorf("%s, mended: %s", path, error.message);
    dfc_credential_clear(&credential);
}

static MunitResult test_valid(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    munit_assert_uint(for_each("format", ".dfcb", check_pair), ==, 7);
    return MUNIT_OK;
}

static MunitResult test_refused(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    munit_assert_uint(for_each("format/reject", ".expect", check_refused), ==, FAULTS);
    munit_assert_size(FAULTS, ==, 46);
    return MUNIT_OK;
}

// A length in the long form that fits the short one, in a file that is otherwise sound.
static MunitResult test_long_length(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    const char* path = ROOT "v4/format/worked-example.dfcb";
    munit_assert_int(load(path), ==, DfcTextOk);
    // The card's fields, 13 octets of them, with their length in the long form.
    size_t length = read_whole(path);
    munit_assert_memory_equal(9, content, "\x60\x82\x01\xDE\x80\x01\x04\xA1\x13");
    content[3]++;
    length = splice(length, 8, 0, (const uint8_t*)"\x81", 1);
    munit_assert_int(dfc_der_decode(&credential, content, length), ==, DfcDerMalformed);
    dfc_credential_clear(&credential);
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/long-length", test_long_length, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/valid", test_valid, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/refused", test_refused, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
};

static const MunitSuite suite = {"/format-fixtures", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[]) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
