/*
 * lock.h — lock table: byte_start + length, offset arithmetic
 */
#ifndef LOCK_H
#define LOCK_H

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#include <time.h>

#define MAX_LOCKS     256
#define DEFAULT_TTL   600   /* 10 minutes */

/* "strict" locks (the byte-range lock model, see LOCKS.md) expire on
 * inactivity, not age: DEFAULT_IDLE seconds without a renew or any file
 * activity inside the lock, unless the lock carries its own lease. */
#define DEFAULT_IDLE     300       /* 5 minutes */
#define LOCK_MAX_LEASE   86400     /* 24 hours */

/* lock_request kinds */
#define LOCK_REQ_BYTES   1   /* a = byte start, b = length */
#define LOCK_REQ_LINES   2   /* a = first line, b = last line (1-based) */
#define LOCK_REQ_TO_EOF  3   /* a = byte start; extends to end of file, growing */

/* lock_request results */
#define LOCK_OK            0
#define LOCK_ERR_CONFLICT -1 /* another agent's lock touches the range */
#define LOCK_ERR_FULL     -2 /* lock table is full */
#define LOCK_ERR_RANGE    -3 /* bad range, or the file cannot be read */

typedef struct {
    int      id;
    char     agent[128];
    char     display_agent[128];
    char     file[4096];
    dev_t    dev;
    ino_t    ino;
    off_t    byte_start;
    size_t   length;
    uint32_t line_start;    /* original lines (informational only) */
    uint32_t line_end;
    int      active;
    time_t   acquired_at;
    int      ttl_seconds;
    /* byte-range lock model (strict == 1); zero for legacy line locks */
    int      strict;        /* closed-interval conflicts, inactivity expiry */
    int      to_eof;        /* range runs from byte_start to end of file */
    int      lease_seconds; /* inactivity budget, 0 = DEFAULT_IDLE */
    time_t   last_activity; /* reset by renew and by activity inside the lock */
} Lock;

typedef struct {
    Lock  entries[MAX_LOCKS];
    int   count;
    int   next_id;
    void (*on_release)(const Lock *);
} LockTable;

void locktable_init(LockTable *lt);

/* check whether a lock matches a target path (by dev/ino if available, else path) */
int lock_matches_file(const Lock *l, const char *file);

/* acquire a lock on a byte range. returns lock id or -1 on conflict. */
int lock_acquire(LockTable *lt, const char *agent, const char *file,
                 off_t byte_start, size_t length,
                 uint32_t line_start, uint32_t line_end);

/* release all locks an agent holds on a file */
int lock_release_agent(LockTable *lt, const char *agent, const char *file);

/* release all locks an agent holds across all files */
int lock_release_all_agent(LockTable *lt, const char *agent);


/* rule 4: after a write at edit_offset with delta bytes inserted/removed,
 * adjust byte_start for all locks on that file below the edit point. */
void lock_adjust(LockTable *lt, const char *file,
                 off_t edit_offset, ssize_t delta);

/* adjust line_start/line_end for all locks after a line-count change */
void lock_adjust_lines(LockTable *lt, const char *file,
                       uint32_t after_line, ssize_t delta);

/* rule 7: expire stale locks */
void lock_expire(LockTable *lt);

/*
 * Byte-range lock model.
 *
 * lock_request takes a range as bytes, lines or "to end of file" and grants
 * it unless another agent's lock touches it (closed intervals: two agents'
 * locks never share even a boundary byte). The agent's own touching or
 * overlapping locks on the file are coalesced into one, whose id is returned
 * in *out_id. On LOCK_ERR_CONFLICT, *out_blocker is the blocking lock's id.
 * lease_seconds > 0 sets the lock's inactivity budget (clamped to
 * LOCK_MAX_LEASE); 0 keeps the default or the existing lease.
 */
int lock_request(LockTable *lt, const char *agent, const char *file,
                 int kind, uint64_t a, uint64_t b, int lease_seconds,
                 int *out_id, int *out_blocker);

/* reset the inactivity clock of the agent's strict locks (all files when
 * file is NULL); lease_seconds > 0 also replaces their lease. Returns the
 * number of locks renewed, or -1 if there were none. */
int lock_renew(LockTable *lt, const char *agent, const char *file,
               int lease_seconds);

/* release the agent's strict locks (all files when file is NULL); legacy
 * ticket locks are untouched. Returns how many were released. */
int lock_release_strict(LockTable *lt, const char *agent, const char *file);

/* file activity by the agent in [start, start + length] resets the clock of
 * the strict locks it touches. Returns how many were reset. */
int lock_touch(LockTable *lt, const char *agent, const char *file,
               off_t start, size_t length);

/* would a strict request by agent for [start, start + length] clash with
 * another agent's lock? the blocker's id, or 0; nothing is taken */
int lock_conflict(const LockTable *lt, const char *agent, const char *file,
                  off_t start, size_t length);

/* does the agent hold a to-EOF lock from byte 0 (a file it created)? */
int lock_owns_whole(const LockTable *lt, const char *agent, const char *file);

/* populate dev/ino on the agent's locks for a newly created/moved file */
void lock_refresh_inode(LockTable *lt, const char *agent, const char *file);

/* does one strict lock of the agent contain [start, start + length]? An
 * empty range (an insertion point) is contained at either end. */
int lock_covers(const LockTable *lt, const char *agent, const char *file,
                off_t start, size_t length, int *out_id);

/* the agent replaced old_length bytes at start with new_length bytes: grow
 * or shrink its covering lock and shift every lock behind the edit. */
void lock_splice_applied(LockTable *lt, const char *agent, const char *file,
                         off_t start, size_t old_length, size_t new_length);

/* like lines_to_bytes, but a line lock excludes the last line's trailing
 * newline, so locks on adjacent lines stay one byte apart */
int lines_to_lock_bytes(const char *file, uint32_t line_start,
                        uint32_t line_end, off_t *byte_start, size_t *length);

/* convert line range to byte range */
int lines_to_bytes(const char *file, uint32_t line_start, uint32_t line_end,
                   off_t *byte_start, size_t *length);

/* find lock by id */
Lock *lock_find(LockTable *lt, int lock_id);
void lock_release_id(LockTable *lt, int id);
Lock *lock_blocker(LockTable *lt, const char *agent, const char *file, off_t start, size_t length);

#endif /* LOCK_H */
