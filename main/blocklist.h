#pragma once
#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "bl_rank.h"
#include "bl_table.h"   /* bl_verdict_t and friends, for blocklist_verdict{,_nb}() below */

/* OISD big list URL (domainswild2 format) */
#define BLOCKLIST_URL  "https://big.oisd.nl/domainswild2"

/* Capacity must hold the DEDUPED union of every source: each feed is folded
 * into the sorted prefix as it finishes, so a domain carried by any two feeds
 * costs one slot regardless of which feeds or what order.
 * Sized against hagezi's wildcard/ variants (Pro ~226k, Ultimate ~269k,
 * tif.medium ~326k as of 2026-08) - never the domains/ versions. Two separate
 * things are easy to conflate here:
 *   - FORMAT: wildcard/ vs domains/ is the same coverage in fewer entries. Our
 *     suffix-walk matching resolves a wildcard parent, so one entry replaces
 *     every child the domains/ file enumerates. Lossless, purely cheaper.
 *   - TIER: tif.medium is hagezi's deliberately REDUCED threat-intel tier, a
 *     subset - not full TIF in a cheaper encoding. Full wildcard/tif.txt is
 *     ~2.1M entries and cannot fit here at any encoding.
 * OISD big (~266k measured) + AdGuard + Ultimate + tif.medium peaked at 778,569
 * deduped (2026-08-26) - the raw union (~1.04M) would not fit at all.
 * Overflow is counted and surfaced via blocklist_dropped_count(), not silent,
 * and once full the remaining feeds are skipped instead of downloaded to be
 * discarded - so dropped is then a lower bound on what is missing.
 *
 * 800,000 rather than the old 820,000, and the 20k is bought back many times
 * over. The cost model changed with the bucket-split format: what binds is no
 * longer two equal 4-byte buffers but the 5-byte staging array plus the 3-byte
 * live image.
 *
 *   stage  800k * 5B                    = 3.81 MB
 *   image  262,148 + 800k * 3B          = 2.54 MB
 *                                 total = 6.35 MB   (was 6.26 MB at 820k)
 *
 * ~100 KB more PSRAM for 8 more hash bits (false positives 1/1,500 -> 1/350,000)
 * and ~4 probes per lookup instead of ~20. Headroom above the measured 778,569
 * peak narrows from 41k to 21k, which is the one real cost; Wave 2 (flash) is
 * where capacity grows. See docs/blocklist-format.md. */
#define BLOCKLIST_CAPACITY  800000u

/* (#49) The capacity actually in force. Equal to BLOCKLIST_CAPACITY on the
 * 8 MB-PSRAM boards; smaller on a generic ESP32-S3 with 2/4 MB PSRAM, where
 * blocklist_init() sizes the table to what is fitted (see capacity_for_psram). */
uint32_t blocklist_capacity(void);

/* NVS whitelist — domains that always bypass blocklist (up to 64) */
#define WHITELIST_MAX  64

/*
 * Allocate the two ping-pong PSRAM buffers at boot.
 * Must be called once before any other blocklist function.
 * Returns false if PSRAM allocation fails.
 */
bool blocklist_init(void);

/*
 * Download BLOCKLIST_URL plus every configured extra into the inactive buffer,
 * sort it, then atomically swap it live.
 * The old list serves for the whole fetch. The live pointer only goes NULL
 * (graceful degradation, ~1-2s) when the sort has no scratch but the live
 * buffer — i.e. no extras configured AND more than CAPACITY/2 entries.
 * Safe to call from a background task (Core 0).
 * Returns number of domains loaded, or 0 on failure.
 */
uint32_t blocklist_load(void);

/*
 * Live blocklist snapshot descriptor (#117 stage e-ii).
 * Bundles the block image and exception table into one immutable descriptor
 * swapped by a single atomic store, guaranteeing that the block image and
 * exception table published to readers always come from the exact same reload.
 */
typedef struct {
    const uint8_t *block_img;      /* [ idx | 3-byte entries ] */
    uint32_t       block_count;
    const uint8_t *exc_recs;       /* sorted 5-byte records (BL_REC_BYTES each) */
    const uint8_t *exc_flags;      /* parallel flag bytes (RULE_IMPORTANT, RULE_EXACT) */
    uint32_t       exc_count;
    uint8_t        feed_max_rank;  /* 0 if no exceptions loaded, else max rank (1 or 3) */
} bl_snapshot_t;

/*
 * The shared rank-ordered verdict (#117): feed block table, NVS whitelist,
 * and custom rules (both BLOCK and ALLOW/$important) resolved through one
 * function instead of the hand-copied boolean ORs this issue closes out.
 * See bl_rank.h for bl_verdict_t / BL_NO_MATCH / BL_ALLOW / BL_BLOCK.
 *
 * Socket path: bounded ~2ms take on the small tables; a busy take yields
 * NO_MATCH with .unproven set rather than a guess — the caller forwards
 * the query and must not cache that answer.
 */
bl_verdict_t blocklist_verdict(const char *name, size_t len);

/* blocklist_verdict_nb()'s two "must defer" outcomes, distinguished so the
 * caller can count each separately (dns_sink.cpp's l2_defer_lock_busy /
 * l2_defer_snapshot). Both negative — a caller that only needs "must I
 * defer" can just test the return value `< 0`. */
#define BL_DEFER_LOCK_BUSY  (-1)   /* the zero-wait small-table take failed */
#define BL_DEFER_SNAPSHOT   (-2)   /* a reload published underneath the walk */

/*
 * L2 hook: never blocks. Returns 1 with *out filled (a proven verdict the
 * hook may act on), or one of the BL_DEFER_* values above meaning the hook
 * must defer to the socket path — it could not prove an answer without
 * stalling the Ethernet RX task.
 */
int blocklist_verdict_nb(const char *name, size_t len, bl_verdict_t *out);

/* Human-readable label for a bl_verdict_t.src (#103): "feed", "whitelist",
 * "custom", or "none" (state == BL_NO_MATCH). Reporting only. */
const char *blocklist_verdict_src_name(uint8_t src);

/*
 * Check if domain (already normalized, NUL-terminated) is blocked.
 * Thin wrapper over blocklist_verdict() — kept as a bool for callers that
 * only ever needed one (pause.h and this header's own prose still name
 * it); a second independent implementation would recreate the very
 * "hand-copied ladder" defect #117 exists to close.
 * During a reload's degraded window (live pointer == NULL) the feed table
 * contributes nothing to the verdict; the whitelist and custom rules still
 * apply as usual.
 */
bool blocklist_is_blocked(const char *domain, size_t len);
/* Thin bool wrapper over blocklist_verdict_nb(): a deferred (-1) verdict
 * collapses to false here, same as any other "could not prove" case this
 * function has always folded into "not blocked". Prefer blocklist_verdict_nb()
 * directly wherever the caller can act on the defer signal (the L2 hook does). */
bool blocklist_is_blocked_nb(const char *domain, size_t len);

/* Whitelist management (stored in NVS, survives reboot) */
/* True if the domain is on the list afterwards, including when it already was. */
bool blocklist_whitelist_add(const char *domain);
bool blocklist_whitelist_remove(const char *domain);
uint32_t blocklist_whitelist_count(void);
void blocklist_whitelist_get(char out[][64], uint32_t *count_inout);

/* Last thing that happened to the SD snapshot, as a short stable token for
 * /metrics: "unknown", "absent", "bad-magic", "format-mismatch", "bad-count",
 * "short-read", "invalid-index", "loaded", "saved", "open-failed",
 * "short-write". Without this the difference between "no SD card in the slot"
 * and "the snapshot was written but rejected on load" is only visible on a
 * serial console — which is exactly the information you need when a board
 * silently stops warm-booting, and exactly what you cannot get remotely. */
const char *blocklist_sd_status(void);

/* Byte size of the snapshot seen at boot, or 0 if there was none. */
uint32_t blocklist_sd_bytes(void);

/* Same idea, for the flash A/B slots (#70): "unknown", "absent" (partitions
 * missing — pre-#70 partition table), "empty" (never written), "bad-count",
 * "short-read", "invalid-index", "loaded", "saved", "too-big" (s_count
 * exceeds a slot's capacity — see partitions.csv), "erase-failed",
 * "write-failed". */
const char *blocklist_flash_status(void);

/* SD card persistence — call after blocklist_init(), before download_task */
bool     blocklist_load_sd(void);   /* returns true if loaded from /sdcard/blocklist.bin */
void     blocklist_save_sd(void);   /* write sorted array to SD after successful download */

/* Flash-resident persistence (#70): a partition-backed analog of the SD
 * snapshot above, for boards with no SD card (and as a second copy on boards
 * that have one). Two slots (partitions "bl_a"/"bl_b"), each a header plus one
 * complete image; load picks whichever slot validates AND carries the higher
 * sequence number, so a power cut mid-write always leaves a working fallback
 * in the other slot. Call after blocklist_init(), before blocklist_load_sd()
 * (flash wins the race on every board; SD stays as a second warm-boot path on
 * boards that have one). The save side has no public entry point — it's
 * called internally by blocklist_load(), same feed_failures==0 gate as the
 * SD save, so nothing external needs to trigger it. */
bool     blocklist_load_flash(void);   /* returns true if loaded from either slot */

/* Extra blocklist URLs (up to 4, NVS-backed; idx 0-3; empty string = disabled).
 * Merged with BLOCKLIST_URL on each blocklist_load() call. (#4, #9) */
#define BLOCKLIST_EXTRA_MAX  4
#define BLOCKLIST_URL_CAP    256
bool blocklist_extra_url_set(int idx, const char *url);   /* "" to clear */
void blocklist_extra_url_get(int idx, char *buf, size_t cap);

/* Per-slot enable/disable (#48): keeps the URL on a disabled source instead of
 * clearing it, so it can be re-enabled later without retyping. Default true
 * (enabled) for any slot with no stored preference — existing configured URLs
 * stay active with no migration. Takes effect on the next reload. */
bool blocklist_extra_enabled_get(int idx);
bool blocklist_extra_enabled_set(int idx, bool enabled);

/* Custom block/allow rules — the AdGuard rule-grammar subset entered inline
 * in the UI (#14, #117). Newline/space-separated list, stored in NVS as a
 * single blob (max 4000 chars). Supports plain domain names, hosts-file
 * format ("0.0.0.0 domain"), ||/| anchors, @@ exceptions, and $important —
 * see main/domain.h's rule_parse_next(). blocklist_custom_set() validates
 * the WHOLE text before writing anything (no partial/truncated save) and
 * refuses (returns false, NVS and the live rule set both untouched) if it
 * would overflow CUSTOM_RULES_MAX entries or contain a token 64 chars or
 * longer; an unsupported line (regex, wildcard, an unhandled modifier, ...)
 * is skipped rather than stored, same as today, and does not fail the save.
 * Applied as part of the shared blocklist_verdict{,_nb}() resolution, not a
 * separate overlay — see #117 for why a bool-only "is this custom-blocked"
 * function could never express an @@ rule and has been removed. */
#define CUSTOM_RULES_MAX  256    /* max parsed entries */
#define CUSTOM_RULES_CAP  4000   /* max raw text bytes */
bool   blocklist_custom_set(const char *text);      /* validate, save, re-parse */
size_t blocklist_custom_get(char *buf, size_t cap); /* retrieve raw text */

/* Global pause switch — mirrors upstream ESP32_AdBlocker's "Enable AdBlocker"
 * toggle. While paused, blocklist_verdict()/_nb() (and therefore
 * blocklist_is_blocked()/_nb()) return NO_MATCH/false unconditionally (every
 * query resolves ALLOWED); whitelist, custom rules, and ACL data are
 * untouched, only the verdict is short-circuited, in the shared verdict
 * path so the L2 hook and the socket path can't diverge. NVS-persisted,
 * survives reboot. */
void blocklist_set_paused(bool paused);
bool blocklist_is_paused(void);

/* Bumped on every reload that swaps in a new live list (#85). The forward
 * cache in dns_server.cpp stamps each stored entry with this value and
 * treats a stale generation as a miss on lookup, rather than serving a
 * verdict made under a blocklist that's no longer current. Cheap to call —
 * IRAM_ATTR-tagged, no lock, single atomic load. */
uint32_t blocklist_generation(void);

/* Abort an in-progress blocklist download/reload (#1, mirrors upstream's
 * xStop). No-op (logged, not silently dropped) if nothing is loading yet —
 * see blocklist_stop_load()'s own comment for why that guard exists. The
 * current fetch's callback returns false on its next line, which
 * blocklist_load() already treats like a dead feed: "keeping previous list"
 * for the primary, feed_failures++ for an extra — the old list keeps serving
 * either way. */
void blocklist_stop_load(void);
bool blocklist_stop_requested(void);

/* blocklist_load(), retried on failure with the given backoff (#57). delay_s[]
 * holds n sleeps in seconds; `what` names the caller in the log lines. Stop is
 * honoured between and during attempts. Returns the domain count, 0 if every
 * attempt failed or a stop cut it short. */
uint32_t blocklist_load_with_retry(const int *delay_s, size_t n, const char *what);

/* Stats */
uint32_t blocklist_domain_count(void);
bool     blocklist_is_loading(void);
/* Entries discarded on the last reload because the union of all sources
 * exceeded BLOCKLIST_CAPACITY. Non-zero means the live list is INCOMPLETE, and
 * it is a LOWER bound: feeds skipped entirely once full are not counted here.
 * Persisted in the SD snapshot, so a truncated warm-boot list stays flagged. */
uint32_t blocklist_dropped_count(void);
/* Extra feeds that hard-failed (404 / TLS / timeout / stream died mid-body) on
 * the last reload that published a list. Non-zero means the live list is
 * missing whole sources — and that reload's SD snapshot was deliberately not
 * written, so the cached list on disk is the last complete one. */
uint32_t blocklist_feed_failures(void);

/* Per-reason feed-line rejects from the last reload (#117), split out of
 * the plain total above so a list that's mostly regex/wildcard/modifier
 * syntax a wave-1 sinkhole can't act on shows up as such, instead of just
 * a smaller-than-expected domain count with no explanation. */
uint32_t blocklist_rejected_regex(void);
uint32_t blocklist_rejected_wildcard(void);
uint32_t blocklist_rejected_modifier(void);
uint32_t blocklist_rejected_cosmetic(void);
uint32_t blocklist_rejected_cidr(void);
uint32_t blocklist_rejected_too_wide(void);
/* $important on a feed BLOCK rule — accepted from custom rules, rejected
 * here because the feed block-table entry has no spare bit for the flag. */
uint32_t blocklist_rejected_important_block(void);
/* Feed exceptions loaded and active in the live snapshot (#117 stage e-ii). */
uint32_t blocklist_exceptions_loaded(void);
/* Feed exceptions dropped when capacity (BL_EXCEPT_CAPACITY = 2048) was exceeded.
 * Exceeding capacity vetoes publishing to fail closed. */
uint32_t blocklist_exceptions_dropped(void);

#ifdef __cplusplus
}
#endif
