/*
 * Host tests for main/block_log.c — the persistent blocked-domain log (#159).
 *
 * Build + run (writes blocked.bin / blocked.tmp in the current directory):
 *   gcc -O2 -fsanitize=address,undefined -I main -o block_log_test \
 *       tests/block_log_test.c main/murmur3.c && ./block_log_test
 *
 * Includes the .c so a test can drop the table and "reboot".
 */
#include "../main/block_log.c"

static int g_fail = 0;
#define CHECK(cond, ...) do { if (!(cond)) { \
    printf("  FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); g_fail++; } } while (0)

#define BIN "./blocked.bin"
#define TMP "./blocked.tmp"

static BlockLogEntry g_out[BLOCK_LOG_ENTRIES];

static void reboot(void)
{
    free(s_tab);
    s_tab = NULL;
    s_attached = false;
    atomic_store(&s_dirty, false);
    atomic_store(&s_save_requested, false);
    CHECK(block_log_init(), "init");
}

static void fresh(void)
{
    remove(BIN);
    remove(TMP);
    reboot();
}

static void hit(const char *name, uint32_t times, uint32_t epoch)
{
    for (uint32_t i = 0; i < times; i++) block_log_record(name, epoch);
}

static void flip_byte(const char *path, long at)
{
    FILE *f = fopen(path, "r+b");
    CHECK(f != NULL, "open %s", path);
    if (!f) return;
    fseek(f, at, SEEK_SET);
    int c = fgetc(f);
    fseek(f, at, SEEK_SET);
    fputc(c ^ 1, f);
    fclose(f);
}

static void test_count_and_order(void)
{
    printf("counting and order\n");
    fresh();
    hit("b.example.com", 2, 100);
    hit("a.example.com", 5, 0);
    hit("a.example.com", 1, 200);
    hit("a.example.com", 1, 300);
    hit("c.example.com", 1, 100);
    uint32_t n = block_log_top(g_out, 10);
    CHECK(n == 3, "3 domains, got %u", (unsigned)n);
    CHECK(!strcmp(g_out[0].name, "a.example.com") && g_out[0].hits == 7, "a first with 7");
    CHECK(g_out[0].first_s == 200 && g_out[0].last_s == 300, "times ignore the unsynced hits");
    CHECK(!strcmp(g_out[1].name, "b.example.com") && g_out[1].hits == 2, "b second");
    n = block_log_top(g_out, 2);
    CHECK(n == 2 && !strcmp(g_out[0].name, "a.example.com") &&
          !strcmp(g_out[1].name, "b.example.com"), "cap keeps the highest");
    CHECK(block_log_top(g_out, 0) == 0, "cap 0");
}

static void test_names(void)
{
    printf("names that must not be recorded\n");
    fresh();
    char n62[63], n63[64];
    memset(n62, 'a', 62); n62[30] = '.'; n62[62] = '\0';
    memset(n63, 'a', 63); n63[30] = '.'; n63[63] = '\0';
    hit(n63, 1, 1);                       /* may be a truncated longer name */
    hit("", 1, 1);
    hit("localhost", 1, 1);
    hit("a'><script>.com", 1, 1);
    hit("a\x80.com", 1, 1);
    block_log_record(NULL, 1);
    CHECK(block_log_count() == 0, "none stored, got %u", (unsigned)block_log_count());
    hit(n62, 1, 1);
    CHECK(block_log_count() == 1, "62 characters fit");
    CHECK(block_log_top(g_out, 1) == 1 && !strcmp(g_out[0].name, n62), "62 characters intact");
}

static void test_eviction(void)
{
    printf("a full table keeps the frequent domains\n");
    fresh();
    hit("top.example.com", 1000, 1);
    char name[32];
    for (int i = 0; i < 20000; i++) {
        snprintf(name, sizeof name, "n%d.example.net", i);
        hit(name, 1, 2);
    }
    CHECK(block_log_count() == BLOCK_LOG_ENTRIES, "table full, got %u", (unsigned)block_log_count());
    uint32_t n = block_log_top(g_out, BLOCK_LOG_ENTRIES);
    CHECK(n == BLOCK_LOG_ENTRIES, "all listed");
    CHECK(!strcmp(g_out[0].name, "top.example.com") && g_out[0].hits == 1000, "frequent one kept");
    CHECK(g_out[1].hits == 1, "a reused slot starts from 1, got %u", (unsigned)g_out[1].hits);
}

static void test_persistence(void)
{
    printf("save and restore\n");
    fresh();
    hit("early.example.com", 1, 1);
    CHECK(!block_log_persistent() && !block_log_save(), "no card: nothing saved");
    CHECK(block_log_attach(".") == 0, "no file yet");
    CHECK(block_log_persistent(), "attached");
    hit("a.example.com", 3, 111);
    hit("b.example.com", 9, 222);
    CHECK(block_log_save(), "first save");
    hit("b.example.com", 1, 333);
    CHECK(block_log_save(), "second save replaces the first");
    reboot();
    CHECK(block_log_attach(".") == 3, "3 restored");
    CHECK(block_log_top(g_out, 10) == 3, "3 listed");
    CHECK(!strcmp(g_out[0].name, "b.example.com") && g_out[0].hits == 10 &&
          g_out[0].first_s == 222 && g_out[0].last_s == 333, "b restored exactly");
    hit("a.example.com", 1, 444);
    block_log_top(g_out, 10);
    CHECK(!strcmp(g_out[1].name, "a.example.com") && g_out[1].hits == 4, "counting continues");

    remove(BIN);
    reboot();
    block_log_attach(".");
    CHECK(block_log_save(), "nothing new is a success");
    FILE *f = fopen(BIN, "rb");
    CHECK(f == NULL, "and does not touch the card");
    if (f) fclose(f);
}

static void test_full_table_round_trip(void)
{
    printf("a full table survives a round trip\n");
    fresh();
    block_log_attach(".");
    char name[32];
    for (int i = 0; i < 20000; i++) {
        snprintf(name, sizeof name, "n%d.example.net", i);
        hit(name, 1, 2);
    }
    CHECK(block_log_save(), "save");
    reboot();
    CHECK(block_log_attach(".") == BLOCK_LOG_ENTRIES, "every entry back");
}

static void test_damage(void)
{
    printf("damaged and interrupted files\n");
    fresh();
    block_log_attach(".");
    hit("a.example.com", 3, 1);
    CHECK(block_log_save(), "save");
    CHECK(rename(BIN, TMP) == 0, "power cut before the rename");
    reboot();
    CHECK(block_log_attach(".") == 1, "finished temporary file is used");

    flip_byte(TMP, HDR_SZ + BLOCK_LOG_NAME_CAP);
    reboot();
    CHECK(block_log_attach(".") == 0, "bad checksum refused");
    CHECK(block_log_count() == 0, "and leaves the table empty");

    hit("a.example.com", 3, 1);
    CHECK(block_log_save(), "save over the damaged leftover");
    FILE *f = fopen(BIN, "rb");
    uint8_t buf[HDR_SZ + REC_SZ];
    CHECK(f && fread(buf, 1, sizeof buf, f) == sizeof buf, "read back");
    if (f) fclose(f);
    f = fopen(BIN, "wb");
    CHECK(f && fwrite(buf, 1, sizeof buf - 1, f) == sizeof buf - 1, "truncate");
    if (f) fclose(f);
    reboot();
    CHECK(block_log_attach(".") == 0, "truncated file refused");
}

static void test_clear(void)
{
    printf("clear\n");
    fresh();
    block_log_attach(".");
    hit("a.example.com", 3, 1);
    CHECK(block_log_save(), "save");
    CHECK(!block_log_save_requested(), "no save pending");
    block_log_clear();
    CHECK(block_log_count() == 0, "empty");
    CHECK(block_log_save_requested(), "asks for a save");
    CHECK(block_log_save() && !block_log_save_requested(), "saved once");
    reboot();
    CHECK(block_log_attach(".") == 0, "nothing comes back after a reboot");
}

int main(void)
{
    test_count_and_order();
    test_names();
    test_eviction();
    test_persistence();
    test_full_table_round_trip();
    test_damage();
    test_clear();
    remove(BIN);
    remove(TMP);
    if (g_fail) printf("%d FAILED\n", g_fail);
    else        printf("all block_log tests passed\n");
    return g_fail ? 1 : 0;
}
