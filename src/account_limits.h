#ifndef ALOCK_ACCOUNT_LIMITS_H
#define ALOCK_ACCOUNT_LIMITS_H

/* File content plus room for the DTOB envelope and path/ticket fields. */
#define ALOCK_CONTENT_LIMIT (128u * 1024u * 1024u)
#define ALOCK_FRAME_LIMIT (ALOCK_CONTENT_LIMIT + 64u * 1024u)

#endif
