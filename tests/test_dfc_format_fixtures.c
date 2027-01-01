// Credential files other implementations share: valid ones in both encodings, and
// broken ones with the refusal each must get.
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
    size_t length = fread(content, 1, sizeof(content), file);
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

static void check_refused(const char* stem) {
    char path[1100];
    snprintf(path, sizeof(path), "%s.expect", stem);
    size_t length = read_whole(path);
    munit_assert_size(length, >=, 9);
    munit_assert_memory_equal(9, content, "malformed");
    bool binary = strstr(stem, "/binary-") != NULL;
    snprintf(path, sizeof(path), "%s%s", stem, binary ? ".dfcb" : ".dfc");
    DfcTextStatus status = load(path);
    if(status != DfcTextMalformed) munit_errorf("%s: status %d", path, (int)status);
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
    munit_assert_uint(for_each("format/reject", ".expect", check_refused), ==, 46);
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/valid", test_valid, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/refused", test_refused, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
};

static const MunitSuite suite = {"/format-fixtures", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[]) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
