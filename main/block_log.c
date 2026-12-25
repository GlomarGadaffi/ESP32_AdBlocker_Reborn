#include "block_log.h"
#include "murmur3.h"
#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#ifdef ESP_PLATFORM
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <unistd.h>
static const char *TAG = "blocklog";
/* Held for one set scan or one entry copy at a time, never across file I/O. */
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
#define LOCK()        taskENTER_CRITICAL(&s_mux)
#define UNLOCK()      taskEXIT_CRITICAL(&s_mux)
#define ALLOC(n, sz)  heap_caps_calloc((n), (sz), MALLOC_CAP_SPIRAM)
#define SYNC(f)       (fsync(fileno(f)) == 0)
#define RETRY_WAIT()  vTaskDelay(pdMS_TO_TICKS(100))
#else
#include <stdlib.h>
#define LOCK()        ((void)0)
#define UNLOCK()      ((void)0)
#define ALLOC(n, sz)  calloc((n), (sz))
#define SYNC(f)       (true)
#define RETRY_WAIT()  ((void)0)
#define ESP_LOGI(...) ((void)0)
#define ESP_LOGW(...) ((void)0)
#endif

#define HASH_SEED 0x159B10C5u

/* File: header, then count records. All integers little-endian.
 *   header  magic u32 | record size u32 | count u32 | FNV-1a of the records u32
 *   record  name[64], NUL-padded | hits u32 | first u32 | last u32 */
#define FILE_MAGIC 0x31474C42u   /* "BLG1" */
#define HDR_SZ     16
#define REC_SZ     (BLOCK_LOG_NAME_CAP + 12)
#define FNV_INIT   2166136261u
#define PATH_CAP   48

static BlockLogEntry *s_tab = NULL;
static char           s_path[PATH_CAP];
static char           s_tmp[PATH_CAP];
static char           s_bad[PATH_CAP];
static bool           s_attached = false;
static atomic_bool    s_dirty;
static atomic_bool    s_save_requested;
static atomic_bool    s_save_failed;

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;         p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static uint32_t get_u32(const uint8_t *p)
{
    return (uint32_t)p[0]         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint32_t fnv1a(uint32_t h, const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++) h = (h ^ p[i]) * 16777619u;
    return h;
}

/* Length of a name that can be stored and later whitelisted from the web page,
 * or 0. A label may hold any byte on the wire; only host-name characters
 * survive the round trip through an HTML form. Single labels are never blocked
 * (domain_is_bare_tld), so a name without a dot is not genuine. */
static size_t name_len_ok(const char *name)
{
    bool dot = false;
    size_t n = 0;
    for (; n <= BLOCK_LOG_NAME_MAX && name[n] != '\0'; n++) {
        char c = name[n];
        if (c == '.') dot = true;
        else if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'))
            return 0;
    }
    return (dot && n <= BLOCK_LOG_NAME_MAX) ? n : 0;
}

static BlockLogEntry *set_of(const char *name, size_t len)
{
    return &s_tab[(murmur3_32(name, len, HASH_SEED) % BLOCK_LOG_SETS) * BLOCK_LOG_WAYS];
}

bool block_log_init(void)
{
    if (!s_tab) s_tab = ALLOC(BLOCK_LOG_ENTRIES, sizeof(BlockLogEntry));
    if (!s_tab) ESP_LOGW(TAG, "PSRAM alloc failed: blocked-domain log off");
    return s_tab != NULL;
}

void block_log_record(const char *name, uint32_t epoch_s)
{
    if (!s_tab || !name) return;
    size_t len = name_len_ok(name);
    if (len == 0) return;
    BlockLogEntry *set = set_of(name, len);

    LOCK();
    /* Without a match, reuse the way with the fewest hits (an empty one has
     * none), oldest first on a tie. */
    BlockLogEntry *e = &set[0];
    bool found = false;
    for (int w = 0; w < BLOCK_LOG_WAYS && !found; w++) {
        BlockLogEntry *c = &set[w];
        if (c->hits != 0 && strcmp(c->name, name) == 0) {
            e = c;
            found = true;
        } else if (c->hits < e->hits || (c->hits == e->hits && c->last_s < e->last_s)) {
            e = c;
        }
    }
    if (!found) {
        memset(e, 0, sizeof(*e));
        memcpy(e->name, name, len);
    }
    if (e->hits != UINT32_MAX) e->hits++;
    if (epoch_s != 0) {
        if (e->first_s == 0) e->first_s = epoch_s;
        e->last_s = epoch_s;
    }
    UNLOCK();
    atomic_store(&s_dirty, true);
}

uint32_t block_log_count(void)
{
    if (!s_tab) return 0;
    uint32_t n = 0;
    for (uint32_t i = 0; i < BLOCK_LOG_ENTRIES; i++)
        if (s_tab[i].hits != 0) n++;
    return n;
}

uint32_t block_log_top(BlockLogEntry *out, uint32_t cap)
{
    if (!s_tab || !out) return 0;
    uint32_t n = 0;
    for (uint32_t i = 0; i < BLOCK_LOG_ENTRIES; i++) {
        /* Unlocked peek: skips the copy for entries that cannot place. */
        uint32_t peek = s_tab[i].hits;
        if (peek == 0 || cap == 0 || (n == cap && peek <= out[n - 1].hits)) continue;

        BlockLogEntry e;
        LOCK();
        e = s_tab[i];
        UNLOCK();
        if (e.hits == 0) continue;                 /* cleared meanwhile */

        uint32_t at = n < cap ? n : cap - 1;       /* when full, drop the last */
        while (at > 0 && out[at - 1].hits < e.hits) {
            out[at] = out[at - 1];
            at--;
        }
        out[at] = e;
        if (n < cap) n++;
    }
    return n;
}

void block_log_clear(void)
{
    if (!s_tab) return;
    for (uint32_t i = 0; i < BLOCK_LOG_ENTRIES; i++) {
        LOCK();
        memset(&s_tab[i], 0, sizeof(s_tab[i]));
        UNLOCK();
    }
    /* Raised after the table is empty: a save already running may have written
     * some old entries, and this makes another one follow it. */
    atomic_store(&s_dirty, true);
    atomic_store(&s_save_requested, true);
}

block_log_status_t block_log_status(void)
{
    if (!s_tab) return BLOCK_LOG_OFF;
    if (!s_attached) return BLOCK_LOG_RAM_ONLY;
    if (atomic_load(&s_save_requested)) return BLOCK_LOG_CLEAR_PENDING;
    return atomic_load(&s_save_failed) ? BLOCK_LOG_SAVE_FAILED : BLOCK_LOG_SAVING;
}

bool block_log_save_requested(void)
{
    return s_attached && atomic_load(&s_save_requested);
}

/* Read and check the header and every record, storing them if apply is set.
 * Returns the record count, or -1 if the file is not a complete snapshot. */
static int32_t read_snapshot(FILE *f, bool apply)
{
    uint8_t hdr[HDR_SZ];
    if (fseek(f, 0, SEEK_SET) != 0 || fread(hdr, 1, HDR_SZ, f) != HDR_SZ) return -1;
    uint32_t count = get_u32(hdr + 8);
    if (get_u32(hdr) != FILE_MAGIC || get_u32(hdr + 4) != REC_SZ || count > BLOCK_LOG_ENTRIES)
        return -1;

    uint32_t sum = FNV_INIT;
    for (uint32_t i = 0; i < count; i++) {
        uint8_t rec[REC_SZ];
        if (fread(rec, 1, REC_SZ, f) != REC_SZ) return -1;
        sum = fnv1a(sum, rec, REC_SZ);
        if (!apply) continue;

        BlockLogEntry e;
        memcpy(e.name, rec, BLOCK_LOG_NAME_CAP);
        e.name[BLOCK_LOG_NAME_CAP - 1] = '\0';
        e.hits    = get_u32(rec + BLOCK_LOG_NAME_CAP);
        e.first_s = get_u32(rec + BLOCK_LOG_NAME_CAP + 4);
        e.last_s  = get_u32(rec + BLOCK_LOG_NAME_CAP + 8);
        size_t len = name_len_ok(e.name);
        if (len == 0 || e.hits == 0) continue;
        BlockLogEntry *set = set_of(e.name, len);
        for (int w = 0; w < BLOCK_LOG_WAYS; w++) {
            /* A domain evicted and counted again while the snapshot was being
             * written can be in it twice: keep the larger count. */
            if (set[w].hits != 0 && strcmp(set[w].name, e.name) != 0) continue;
            if (e.hits > set[w].hits) set[w] = e;
            break;
        }
    }
    return sum == get_u32(hdr + 12) ? (int32_t)count : -1;
}

typedef enum { LOAD_MISSING, LOAD_OK, LOAD_FAILED } load_t;

/* The table is empty unless this returns LOAD_OK. */
static load_t load_file(const char *path)
{
    /* SD over SPI sometimes fails a single read. */
    for (int attempt = 0; attempt < 3; attempt++) {
        if (attempt > 0) RETRY_WAIT();
        errno = 0;
        FILE *f = fopen(path, "rb");
        if (!f) {
            if (errno == ENOENT) return LOAD_MISSING;
            continue;
        }
        bool ok = read_snapshot(f, false) >= 0 && read_snapshot(f, true) >= 0;
        fclose(f);
        if (ok) return LOAD_OK;
        memset(s_tab, 0, BLOCK_LOG_ENTRIES * sizeof(BlockLogEntry));
    }
    return LOAD_FAILED;
}

static bool make_path(char *out, const char *dir, const char *file)
{
    int n = snprintf(out, PATH_CAP, "%s/%s", dir, file);
    return n > 0 && n < PATH_CAP;
}

uint32_t block_log_attach(const char *dir)
{
    if (!s_tab || !dir) return 0;
    if (!make_path(s_path, dir, "blocked.bin") || !make_path(s_tmp, dir, "blocked.tmp") ||
        !make_path(s_bad, dir, "blocked.bad")) return 0;

    load_t main_file = load_file(s_path);
    if (main_file == LOAD_FAILED) {
        /* It may still be readable on a PC: do not save over it. */
        remove(s_bad);
        if (rename(s_path, s_bad) != 0) {
            ESP_LOGW(TAG, "%s cannot be read or moved: not saving this boot", s_path);
            return 0;
        }
        ESP_LOGW(TAG, "%s cannot be read, kept as %s", s_path, s_bad);
    }
    /* A power cut between block_log_save()'s remove and rename leaves only the
     * finished temporary file. The checksum tells it from a half-written one.
     * Give it its real name now: the next save starts by truncating it. */
    bool from_tmp = main_file != LOAD_OK && load_file(s_tmp) == LOAD_OK;
    if (from_tmp && rename(s_tmp, s_path) != 0) {
        ESP_LOGW(TAG, "%s cannot be renamed: not saving this boot", s_tmp);
        return block_log_count();
    }
    s_attached = true;
    uint32_t n = (from_tmp || main_file == LOAD_OK) ? block_log_count() : 0;
    ESP_LOGI(TAG, "%u blocked domains restored", (unsigned)n);
    return n;
}

static bool write_snapshot(FILE *f)
{
    uint8_t hdr[HDR_SZ] = {0};
    if (fwrite(hdr, 1, HDR_SZ, f) != HDR_SZ) return false;

    uint32_t count = 0, sum = FNV_INIT;
    for (uint32_t i = 0; i < BLOCK_LOG_ENTRIES; i++) {
        BlockLogEntry e;
        LOCK();
        e = s_tab[i];
        UNLOCK();
        if (e.hits == 0) continue;
        uint8_t rec[REC_SZ];
        memcpy(rec, e.name, BLOCK_LOG_NAME_CAP);
        put_u32(rec + BLOCK_LOG_NAME_CAP,     e.hits);
        put_u32(rec + BLOCK_LOG_NAME_CAP + 4, e.first_s);
        put_u32(rec + BLOCK_LOG_NAME_CAP + 8, e.last_s);
        if (fwrite(rec, 1, REC_SZ, f) != REC_SZ) return false;
        sum = fnv1a(sum, rec, REC_SZ);
        count++;
    }

    /* The header goes in last, so an interrupted write has no valid magic. */
    put_u32(hdr,      FILE_MAGIC);
    put_u32(hdr + 4,  REC_SZ);
    put_u32(hdr + 8,  count);
    put_u32(hdr + 12, sum);
    return fseek(f, 0, SEEK_SET) == 0 && fwrite(hdr, 1, HDR_SZ, f) == HDR_SZ &&
           fflush(f) == 0 && SYNC(f);
}

bool block_log_save(void)
{
    if (!s_tab || !s_attached) return false;
    /* Both flags drop before the table is read, so a record or clear that lands
     * during the write raises them again and is not lost. */
    bool requested = atomic_exchange(&s_save_requested, false);
    if (!atomic_exchange(&s_dirty, false)) return true;

    FILE *f = fopen(s_tmp, "wb");
    bool ok = false;
    if (f) {
        ok = write_snapshot(f);
        if (fclose(f) != 0) ok = false;
    }
    if (ok) {
        /* FatFs rename() refuses to replace an existing file. */
        remove(s_path);
        ok = rename(s_tmp, s_path) == 0;
    } else {
        remove(s_tmp);
    }
    if (!ok) {
        atomic_store(&s_dirty, true);   /* the caller tries again later */
        if (requested) atomic_store(&s_save_requested, true);
        ESP_LOGW(TAG, "saving %s failed", s_path);
    }
    atomic_store(&s_save_failed, !ok);
    return ok;
}
