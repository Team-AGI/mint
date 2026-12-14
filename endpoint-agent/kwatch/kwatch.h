#ifndef KWATCH_H
#define KWATCH_H

#define CHUNK 8192
#define MAX_CHUNKS 32 /* 한 번의 쓰기에서 최대 256 KiB */

enum { K_WRITE = 1, K_SSL_WRITE = 2, K_SSL_READ = 3, K_EXEC = 4, K_SIGNAL = 5, K_SNI = 6, K_GWDENY = 7 };
enum { F_OTHER = 0, F_PIPE = 1, F_SOCK = 2 };
enum { A_NONE = 0, A_STOPPED = 1, A_KILLED = 2, A_BLOCK_FAILED = 3, A_BLOCKED_SEND = 4 };
enum { CFG_BEAT = 0, CFG_ENFORCE = 1, CFG_UID = 2, CFG_SELF = 3, CFG_UNPROTECT = 4, CFG_NSINO = 5, CFG_MAX = 8 };

struct event {
	unsigned long long ts;
	unsigned long long conn;
	unsigned int tgid, tid, ppid, uid;
	unsigned int len, off, n;
	int fd;
	unsigned char kind, ftype, action, pad;
	char comm[16];
	char data[CHUNK];
};

#endif
