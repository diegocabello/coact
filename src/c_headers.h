#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#elif defined(__linux__)
#undef _FORTIFY_SOURCE
#define _FORTIFY_SOURCE 0
#define _GNU_SOURCE 1
#endif

#define _DEFAULT_SOURCE 1
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __APPLE__
#include <sys/acl.h>
#include <sys/clonefile.h>
#elif defined(__linux__)
#include <linux/fs.h>
#include <sys/random.h>
#include <sys/xattr.h>
#endif

#include "dtob.h"
#include "account.h"
#include "account_io.h"
#include "account_limits.h"
#include "cli.h"
#include "daemon.h"
#include "events.h"
#include "history.h"
#include "ipc.h"
#include "lock.h"
#include "syntax.h"
#include "turns.h"
