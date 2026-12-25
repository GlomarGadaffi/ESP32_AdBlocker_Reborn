#pragma once
/*
 * Long-term blocked-domain log (#159).
 *
 * query_log.c answers "what happened just now": a 512-entry ring that a busy
 * LAN rolls over in minutes and a reboot erases. This module answers "what has
 * this box been blocking": one counter per blocked domain, in a fixed PSRAM
 * table, snapshotted to the SD card so it survives a reboot.
 *
 * It is a set of counters, not a history of individual queries, so neither
 * memory nor the file on the card grows with traffic. No client address is
 * stored.
 *
 * No ESP-IDF dependency beyond the allocator and the lock, so the whole module
 * (file format included) is host-tested: tests/block_log_test.c.
 */
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BLOCK_LOG_SETS     128
#define BLOCK_LOG_WAYS     8
#define BLOCK_LOG_ENTRIES  (BLOCK_LOG_SETS * BLOCK_LOG_WAYS)
#define BLOCK_LOG_NAME_CAP 64

/* Longest name recorded. The L2 staging ring cuts names at 63 characters, so a
 * 63-character name may be the front of a longer one. Whitelisting that would
 * unblock nothing, or something else, so such names are not recorded. */
#define BLOCK_LOG_NAME_MAX 62

typedef struct {
    char     name[BLOCK_LOG_NAME_CAP];
    uint32_t hits;      /* 0 = empty slot */
    uint32_t first_s;   /* UNIX time, 0 = clock was not synced */
    uint32_t last_s;
} BlockLogEntry;

/* Allocate the table. False if PSRAM is exhausted; every other call is then a
 * harmless no-op. */
bool block_log_init(void);

/* Restore from dir (the SD mount point) and enable saving there. Call once at
 * boot, before the DNS task starts, and only if a card is mounted. Returns the
 * number of domains restored.
 *
 * A file that exists but cannot be loaded is renamed to blocked.bad, never
 * overwritten, for recovery on a PC: the firmware does not read it back, and
 * only the latest one is kept. If the rename fails, saving stays off for this
 * boot. */
uint32_t block_log_attach(const char *dir);

typedef enum {
    BLOCK_LOG_OFF,            /* no table: too little PSRAM */
    BLOCK_LOG_RAM_ONLY,       /* no usable card: lost on reboot */
    BLOCK_LOG_CLEAR_PENDING,  /* cleared here, not yet on the card */
    BLOCK_LOG_SAVE_FAILED,    /* the last save did not reach the card */
    BLOCK_LOG_SAVING,         /* saved periodically */
} block_log_status_t;

block_log_status_t block_log_status(void);

/* Count one blocked query. epoch_s = 0 if the clock is not synced. Called from
 * dns_task only. */
void block_log_record(const char *name, uint32_t epoch_s);

/* Copy the most-blocked domains into out, highest count first. Returns the
 * number written. */
uint32_t block_log_top(BlockLogEntry *out, uint32_t cap);

/* Number of domains currently held. */
uint32_t block_log_count(void);

/* Forget everything and ask for the file to be rewritten empty. */
void block_log_clear(void);

/* True until a block_log_clear() has reached the card. */
bool block_log_save_requested(void);

/* Write the snapshot if anything changed since the last one. Single caller
 * (download_task). True if the file is up to date on return. */
bool block_log_save(void);

#ifdef __cplusplus
}
#endif
