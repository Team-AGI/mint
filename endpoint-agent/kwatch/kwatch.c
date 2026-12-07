// MINT 커널 MCP 감시 적재기: eBPF를 붙이고 사건을 JSON 줄로 표준 출력에 낸다.
// 판정은 부모(kernel_watch.py)가 한다. 표준 입력 명령: exempt <pid> | protect <pid> | enforce 0|1 | unprotect
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "kwatch.h"
#include "kwatch.skel.h"

static volatile sig_atomic_t stop;
static struct kwatch_bpf *skel;

// 감시기가 멈춘 프로세스. 판정 없이 끝나면 되살린다(멈춘 채 버려지지 않게).
#define HELD 512
static struct { unsigned int pid; unsigned long long at; } held[HELD];
static int held_next;

static unsigned long long now_ns(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (unsigned long long)t.tv_sec * 1000000000ULL + t.tv_nsec;
}

static void set_cfg(unsigned int key, unsigned long long value)
{
	bpf_map__update_elem(skel->maps.kw_config, &key, sizeof(key), &value, sizeof(value), BPF_ANY);
}

static void mark(struct bpf_map *map, unsigned int pid)
{
	unsigned char one = 1;
	bpf_map__update_elem(map, &pid, sizeof(pid), &one, sizeof(one), BPF_ANY);
}

static void release_held(unsigned long long older_than)
{
	unsigned long long t = now_ns();
	for (int i = 0; i < HELD; i++)
		if (held[i].pid && t - held[i].at >= older_than) {
			kill((pid_t)held[i].pid, SIGCONT);
			held[i].pid = 0;
		}
}

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static void put_b64(const unsigned char *s, unsigned int n)
{
	char out[4];
	for (unsigned int i = 0; i < n; i += 3) {
		unsigned int v = s[i] << 16 | (i + 1 < n ? s[i + 1] << 8 : 0) | (i + 2 < n ? s[i + 2] : 0);
		out[0] = B64[v >> 18 & 63];
		out[1] = B64[v >> 12 & 63];
		out[2] = i + 1 < n ? B64[v >> 6 & 63] : '=';
		out[3] = i + 2 < n ? B64[v & 63] : '=';
		fwrite(out, 1, 4, stdout);
	}
}

static int on_event(void *ctx, void *data, size_t size)
{
	const struct event *e = data;
	char comm[17] = {};
	memcpy(comm, e->comm, 16);
	for (char *c = comm; *c; c++)
		if (*c == '"' || *c == '\\' || (unsigned char)*c < 0x20)
			*c = '_';
	unsigned int n = e->n > CHUNK ? CHUNK : e->n;
	printf("{\"k\":%u,\"t\":%u,\"tid\":%u,\"pp\":%u,\"u\":%u,\"c\":\"%s\",\"fd\":%d,\"ft\":%u,\"cn\":%llu,"
	       "\"len\":%u,\"off\":%u,\"a\":%u,\"d\":\"",
	       e->kind, e->tgid, e->tid, e->ppid, e->uid, comm, e->fd, e->ftype, e->conn, e->len, e->off, e->action);
	put_b64((const unsigned char *)e->data, n);
	fputs("\"}\n", stdout);
	if (e->action == A_STOPPED && e->off == 0) {
		held[held_next].pid = e->tgid;
		held[held_next].at = now_ns();
		held_next = (held_next + 1) % HELD;
	}
	return 0;
}

static int attach_ssl(const char *path, int *count);

static void command(char *line)
{
	unsigned int v;
	if (sscanf(line, "exempt %u", &v) == 1)
		mark(skel->maps.exempt, v);
	else if (sscanf(line, "protect %u", &v) == 1)
		mark(skel->maps.protect, v);
	else if (sscanf(line, "enforce %u", &v) == 1)
		set_cfg(CFG_ENFORCE, v);
	else if (!strncmp(line, "ssl ", 4)) {
		int n = 0;
		line[strcspn(line, "\r\n")] = 0;
		attach_ssl(line + 4, &n);
		printf("{\"attached\":\"%s\",\"uprobes\":%d}\n", line + 4, n);
	} else if (sscanf(line, "released %u", &v) == 1) {
		for (int i = 0; i < HELD; i++)
			if (held[i].pid == v)
				held[i].pid = 0;
	} else if (!strncmp(line, "unprotect", 9))
		set_cfg(CFG_UNPROTECT, 1);
}

static void on_signal(int sig) { stop = 1; }

static int lsm_active(void)
{
	char buf[512] = {};
	FILE *f = fopen("/sys/kernel/security/lsm", "r");
	if (!f)
		return 0;
	size_t got = fread(buf, 1, sizeof(buf) - 1, f);
	fclose(f);
	buf[got] = 0;
	for (char *t = strtok(buf, ",\n"); t; t = strtok(NULL, ",\n"))
		if (!strcmp(t, "bpf"))
			return 1;
	return 0;
}

static int attach_ssl(const char *path, int *count)
{
	struct { struct bpf_program *prog; const char *fn; int ret; } spec[] = {
		{skel->progs.ssl_write, "SSL_write", 0},
		{skel->progs.ssl_ctrl, "SSL_ctrl", 0},
		{skel->progs.ssl_write_ex, "SSL_write_ex", 0},
		{skel->progs.ssl_read, "SSL_read", 0},
		{skel->progs.ssl_read_ret, "SSL_read", 1},
		{skel->progs.ssl_read_ex, "SSL_read_ex", 0},
		{skel->progs.ssl_read_ex_ret, "SSL_read_ex", 1},
	};
	int ok = 0;
	for (size_t i = 0; i < sizeof(spec) / sizeof(spec[0]); i++) {
		LIBBPF_OPTS(bpf_uprobe_opts, o, .func_name = spec[i].fn, .retprobe = spec[i].ret);
		if (bpf_program__attach_uprobe_opts(spec[i].prog, -1, path, 0, &o))
			ok++;
	}
	*count += ok;
	return ok;
}

static int quiet(enum libbpf_print_level level, const char *fmt, va_list args)
{
	return level == LIBBPF_WARN ? vfprintf(stderr, fmt, args) : 0;
}

int main(int argc, char **argv)
{
	unsigned int uid = 0xffffffff;
	int enforce = 0;
	const char *prefix[4] = {};
	int nprefix = 0;
	setvbuf(stdout, NULL, _IOFBF, 1 << 16);
	libbpf_set_print(quiet);
	prctl(PR_SET_PDEATHSIG, SIGTERM);
	signal(SIGTERM, on_signal);
	signal(SIGINT, on_signal);
	signal(SIGPIPE, on_signal);

	for (int i = 1; i < argc; i++)
		if (!strcmp(argv[i], "--uid") && i + 1 < argc)
			uid = (unsigned int)strtoul(argv[++i], NULL, 10);
		else if (!strcmp(argv[i], "--enforce"))
			enforce = 1;
		else if (!strcmp(argv[i], "--exempt-prefix") && i + 1 < argc && nprefix < 4)
			prefix[nprefix++] = argv[++i];

	skel = kwatch_bpf__open();
	if (!skel) {
		fprintf(stderr, "열기 실패: %s\n", strerror(errno));
		return 2;
	}
	int lsm = lsm_active();
	if (!lsm)
		bpf_program__set_autoload(skel->progs.guard_kill, false);
	// 감시 대상 uprobe는 아래에서 경로마다 붙인다.
	bpf_program__set_autoattach(skel->progs.ssl_write, false);
	bpf_program__set_autoattach(skel->progs.ssl_ctrl, false);
	bpf_program__set_autoattach(skel->progs.ssl_write_ex, false);
	bpf_program__set_autoattach(skel->progs.ssl_read, false);
	bpf_program__set_autoattach(skel->progs.ssl_read_ret, false);
	bpf_program__set_autoattach(skel->progs.ssl_read_ex, false);
	bpf_program__set_autoattach(skel->progs.ssl_read_ex_ret, false);
	if (kwatch_bpf__load(skel)) {
		fprintf(stderr, "적재 실패: %s\n", strerror(errno));
		return 3;
	}
	// 이 적재기의 PID 네임스페이스. 커널은 이 네임스페이스의 번호로 알린다(컨테이너·WSL 배포판 안에서도 kill이 맞게).
	struct stat ns;
	if (stat("/proc/self/ns/pid", &ns) != 0) {
		fprintf(stderr, "PID 네임스페이스를 읽지 못했습니다: %s\n", strerror(errno));
		return 3;
	}
	set_cfg(CFG_NSINO, (unsigned long long)ns.st_ino);
	set_cfg(CFG_UID, uid);
	set_cfg(CFG_SELF, (unsigned long long)getpid());
	set_cfg(CFG_ENFORCE, enforce);
	set_cfg(CFG_BEAT, now_ns());
	for (int k = 0; k < nprefix; k++) {
		struct { unsigned int len; char path[120]; } p = {};
		p.len = strlen(prefix[k]) < 119 ? strlen(prefix[k]) : 119;
		memcpy(p.path, prefix[k], p.len);
		unsigned int key = k;
		bpf_map__update_elem(skel->maps.prefixes, &key, sizeof(key), &p, sizeof(p), BPF_ANY);
	}
	mark(skel->maps.exempt, getpid());
	mark(skel->maps.protect, getpid());
	if (kwatch_bpf__attach(skel)) {
		fprintf(stderr, "연결 실패: %s\n", strerror(errno));
		return 4;
	}
	int uprobes = 0;
	printf("{\"ready\":1,\"pid\":%d,\"lsm\":%d,\"ssl\":[", getpid(), lsm);
	int first = 1;
	for (int i = 1; i < argc; i++)
		if (!strcmp(argv[i], "--ssl") && i + 1 < argc) {
			const char *path = argv[++i];
			if (attach_ssl(path, &uprobes) > 0) {
				printf("%s\"%s\"", first ? "" : ",", path);
				first = 0;
			}
		} else if ((!strcmp(argv[i], "--exempt") || !strcmp(argv[i], "--protect")) && i + 1 < argc) {
			unsigned int pid = (unsigned int)strtoul(argv[i + 1], NULL, 10);
			mark(argv[i][2] == 'e' ? skel->maps.exempt : skel->maps.protect, pid);
			i++;
		}
	printf("],\"uprobes\":%d}\n", uprobes);
	fflush(stdout);

	struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(skel->maps.events), on_event, NULL, NULL);
	if (!rb)
		return 5;
	struct pollfd fds[2] = {{ring_buffer__epoll_fd(rb), POLLIN, 0}, {STDIN_FILENO, POLLIN, 0}};
	char line[256];
	size_t used = 0;
	while (!stop) {
		set_cfg(CFG_BEAT, now_ns());
		int r = poll(fds, 2, 200);
		if (r < 0 && errno != EINTR)
			break;
		ring_buffer__consume(rb);
		if (fflush(stdout) == EOF)
			break;
		if (fds[1].revents & (POLLIN | POLLHUP)) {
			ssize_t got = read(STDIN_FILENO, line + used, sizeof(line) - 1 - used);
			if (got <= 0)
				break;
			used += (size_t)got;
			line[used] = 0;
			char *nl;
			while ((nl = strchr(line, '\n'))) {
				*nl = 0;
				command(line);
				memmove(line, nl + 1, used - (size_t)(nl + 1 - line) + 1);
				used -= (size_t)(nl + 1 - line);
			}
			if (used >= sizeof(line) - 1)
				used = 0;
		}
		release_held(10000000000ULL);
	}
	release_held(0);
	ring_buffer__free(rb);
	kwatch_bpf__destroy(skel);
	return 0;
}
