// MINT 커널 MCP 감시 적재기: eBPF를 붙이고 사건을 JSON 줄로 표준 출력에 낸다.
// 판정은 부모(kernel_watch.py)가 한다. 표준 입력 명령: exempt <pid> | protect <pid> | enforce 0|1 | unprotect
// | gateway <ip> <port> | gateways-reset | gwname <host> | gwnames-reset | gwresume <tgid> <tid>
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <linux/perf_event.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "kwatch.h"
#include "kwatch.skel.h"

static volatile sig_atomic_t stop;
static struct kwatch_bpf *skel;
static int *extra_perf_fds;
static size_t extra_perf_count;
static size_t extra_perf_capacity;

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

// 게이트웨이 주소: IPv4는 ::ffff:a.b.c.d 꼴(커널 쪽 struct endpoint와 같은 배치).
static int gateway_add(const char *ip, unsigned int port)
{
	struct { unsigned char addr[16]; unsigned short port, pad; } ep = {};
	struct in_addr v4;
	if (inet_pton(AF_INET, ip, &v4) == 1) {
		ep.addr[10] = ep.addr[11] = 0xff;
		memcpy(&ep.addr[12], &v4, 4);
	} else if (inet_pton(AF_INET6, ip, ep.addr) != 1) {
		return -1;
	}
	ep.port = (unsigned short)port;
	unsigned char one = 1;
	return bpf_map__update_elem(skel->maps.gateways, &ep, sizeof(ep), &one, sizeof(one), BPF_ANY);
}

static void gateways_reset(void)
{
	struct { unsigned char addr[16]; unsigned short port, pad; } key, next;
	int fd = bpf_map__fd(skel->maps.gateways);
	while (bpf_map_get_next_key(fd, NULL, &next) == 0) {
		key = next;
		bpf_map_delete_elem(fd, &key);
	}
	set_cfg(CFG_GWREADY, 0);
}

// 게이트웨이 호스트 이름(소문자, 남는 자리는 0): 커널이 접속 이름(SNI)·Host 머리와 견준다.
static int gateway_name_add(const char *name)
{
	struct { char name[GWNAME]; } key = {};
	size_t n = strlen(name);
	if (!n || n >= sizeof(key.name))
		return -1;
	for (size_t i = 0; i < n; i++)
		key.name[i] = (char)tolower((unsigned char)name[i]);
	unsigned char one = 1;
	return bpf_map__update_elem(skel->maps.gateway_names, &key, sizeof(key), &one, sizeof(one), BPF_ANY);
}

static void gateway_names_reset(void)
{
	struct { char name[GWNAME]; } key, next;
	int fd = bpf_map__fd(skel->maps.gateway_names);
	while (bpf_map_get_next_key(fd, NULL, &next) == 0) {
		key = next;
		bpf_map_delete_elem(fd, &key);
	}
}

// 게이트웨이 요청이라는 판정으로 재개: 표시를 먼저 건 뒤 깨운다(다음 TCP 송신은 게이트웨이 주소일 때만 나간다).
static void gateway_resume(unsigned int tgid, unsigned int tid)
{
	unsigned long long key = (unsigned long long)tgid << 32 | tid;
	struct { unsigned long long at; unsigned char state; } g = {.at = now_ns(), .state = 3};
	bpf_map__update_elem(skel->maps.gate, &key, sizeof(key), &g, sizeof(g), BPF_ANY);
	kill((pid_t)tgid, SIGCONT);
	for (int i = 0; i < HELD; i++)
		if (held[i].pid == tgid)
			held[i].pid = 0;
}

// 링 버퍼 예약 실패 누계(모든 CPU 합).
static unsigned long long dropped_total(void)
{
	int cpus = libbpf_num_possible_cpus();
	if (cpus <= 0 || cpus > 4096)
		return 0;
	unsigned long long *values = calloc((size_t)cpus, sizeof(*values)), sum = 0;
	unsigned int z = 0;
	if (values && bpf_map__lookup_elem(skel->maps.dropped, &z, sizeof(z), values, sizeof(*values) * cpus, 0) == 0)
		for (int i = 0; i < cpus; i++)
			sum += values[i];
	free(values);
	return sum;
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
	       "\"len\":%u,\"off\":%u,\"a\":%u,\"ts\":%llu,\"d\":\"",
	       e->kind, e->tgid, e->tid, e->ppid, e->uid, comm, e->fd, e->ftype, e->conn, e->len, e->off, e->action, e->ts);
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
	} else if (!strncmp(line, "unprotect", 9)) {
		set_cfg(CFG_UNPROTECT, 1);
	} else if (!strncmp(line, "gateways-reset", 14)) {
		gateways_reset();
	} else if (!strncmp(line, "gwnames-reset", 13)) {
		gateway_names_reset();
	} else {
		char ip[64] = {}, name[GWNAME] = {};
		unsigned int tid;
		if (sscanf(line, "gateway %63s %u", ip, &v) == 2) {
			if (gateway_add(ip, v) == 0)
				set_cfg(CFG_GWREADY, 1);
		} else if (sscanf(line, "gwname %127s", name) == 1) {
			gateway_name_add(name);
		} else if (sscanf(line, "gwresume %u %u", &v, &tid) == 2) {
			gateway_resume(v, tid);
		}
	}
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

static void detach_probes(void)
{
	kwatch_bpf__destroy(skel);
	for (size_t i = 0; i < extra_perf_count; i++)
		close(extra_perf_fds[i]);
	free(extra_perf_fds);
}

static int open_tracepoint(const char *name, int cpu, struct perf_event_attr *attr)
{
	int fd = syscall(SYS_perf_event_open, attr, -1, cpu, -1, PERF_FLAG_FD_CLOEXEC);
	if (fd < 0)
		fprintf(stderr, "%s CPU %d perf 이벤트 연결 실패: %s\n", name, cpu, strerror(errno));
	return fd;
}

static int tracepoint_id(const char *name, unsigned long long *id)
{
	const char *roots[] = {"/sys/kernel/tracing", "/sys/kernel/debug/tracing"};
	char path[256];
	for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++) {
		snprintf(path, sizeof(path), "%s/events/%s/id", roots[i], name);
		FILE *f = fopen(path, "r");
		if (f) {
			int got = fscanf(f, "%llu", id);
			fclose(f);
			return got == 1 ? 0 : -EINVAL;
		}
	}
	return -ENOENT;
}

static int attach_tracepoint(const char *name, struct bpf_program *prog,
			     struct bpf_link **link, const char *online)
{
	struct perf_event_attr attr = {.type = PERF_TYPE_TRACEPOINT, .size = sizeof(attr), .disabled = 1};
	unsigned long long id;
	int err = tracepoint_id(name, &id);
	if (err)
		return err;
	attr.config = id;

	// The kernel shares the tracepoint's BPF program list across CPUs. Add our program
	// once. Some kernels also require a live perf event on the CPU running the syscall.
	for (const char *p = online; *p >= '0' && *p <= '9';) {
		char *end;
		long first = strtol(p, &end, 10);
		long last = first;
		if (*end == '-') {
			p = end + 1;
			last = strtol(p, &end, 10);
			if (end == p)
				return -EINVAL;
		}
		if (first < 0 || last < first || last >= INT_MAX || (*end != ',' && *end != '\n' && *end))
			return -EINVAL;
		for (int cpu = first; cpu <= last; cpu++) {
			int fd = open_tracepoint(name, cpu, &attr);
			if (fd < 0)
				return -errno;
			if (!*link) {
				*link = bpf_program__attach_perf_event(prog, fd);
				err = libbpf_get_error(*link);
				if (!err)
					continue;
				*link = NULL;
			} else if (ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) < 0) {
				err = -errno;
			} else {
				if (extra_perf_count == extra_perf_capacity) {
					size_t capacity = extra_perf_capacity ? extra_perf_capacity * 2 : 16;
					int *fds = reallocarray(extra_perf_fds, capacity, sizeof(*extra_perf_fds));
					if (!fds) {
						close(fd);
						return -ENOMEM;
					}
					extra_perf_fds = fds;
					extra_perf_capacity = capacity;
				}
				extra_perf_fds[extra_perf_count++] = fd;
				continue;
			}
			close(fd);
			return err;
		}
		if (*end != ',')
			return 0;
		p = end + 1;
	}
	return -EINVAL;
}

static int attach_probes(void)
{
	struct { const char *name; struct bpf_program *prog; struct bpf_link **link; } probes[] = {
		{"syscalls/sys_enter_write", skel->progs.tp_write, &skel->links.tp_write},
		{"syscalls/sys_enter_sendto", skel->progs.tp_sendto, &skel->links.tp_sendto},
		{"syscalls/sys_enter_writev", skel->progs.tp_writev, &skel->links.tp_writev},
		{"sched/sched_process_exec", skel->progs.tp_exec, &skel->links.tp_exec},
		{"sched/sched_process_exit", skel->progs.tp_exit, &skel->links.tp_exit},
		{"syscalls/sys_enter_kill", skel->progs.tp_kill_enter, &skel->links.tp_kill_enter},
		{"syscalls/sys_exit_kill", skel->progs.tp_kill_exit, &skel->links.tp_kill_exit},
	};
	FILE *f = fopen("/sys/devices/system/cpu/online", "r");
	if (!f)
		return -errno;
	char *online = NULL;
	size_t size = 0;
	ssize_t got = getline(&online, &size, f);
	fclose(f);
	int err = got > 0 ? 0 : -EINVAL;
	for (size_t i = 0; !err && i < sizeof(probes) / sizeof(probes[0]); i++) {
		bpf_program__set_autoattach(probes[i].prog, false);
		err = attach_tracepoint(probes[i].name, probes[i].prog, probes[i].link, online);
	}
	free(online);
	return err ? err : kwatch_bpf__attach(skel);
}

int main(int argc, char **argv)
{
	unsigned int uid = 0xffffffff;
	int enforce = 0;
	int check = 0;
	const char *relay[64] = {};
	int nrelay = 0;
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
		else if (!strcmp(argv[i], "--check"))
			check = 1;
		else if (!strcmp(argv[i], "--relay-file") && i + 1 < argc && nrelay < 64)
			relay[nrelay++] = argv[++i];

	skel = kwatch_bpf__open();
	if (!skel) {
		fprintf(stderr, "열기 실패: %s\n", strerror(errno));
		return 2;
	}
	int lsm = lsm_active();
	if (!lsm) {
		bpf_program__set_autoload(skel->progs.guard_kill, false);
		bpf_program__set_autoload(skel->progs.gate_file, false);
		bpf_program__set_autoload(skel->progs.gate_send, false);
	}
	// 전송 보류(gate_*)는 따로 붙인다: 못 붙어도 감시는 돌고, 평문 쓰기는 보낸 뒤 멈추는 것으로 알린다.
	bpf_program__set_autoattach(skel->progs.gate_file, false);
	bpf_program__set_autoattach(skel->progs.gate_send, false);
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
		kwatch_bpf__destroy(skel);
		return 3;
	}
	// Connect all online CPUs before enabling observation or enforcement in the maps.
	int attach_err = attach_probes();
	if (attach_err) {
		fprintf(stderr, "온라인 CPU 전체에 연결하지 못했습니다: %s\n", strerror(-attach_err));
		detach_probes();
		return 4;
	}
	int send_guard = 0;
	if (lsm) {
		skel->links.gate_file = bpf_program__attach_lsm(skel->progs.gate_file);
		skel->links.gate_send = bpf_program__attach_lsm(skel->progs.gate_send);
		if (libbpf_get_error(skel->links.gate_file) || libbpf_get_error(skel->links.gate_send)) {
			bpf_link__destroy(libbpf_get_error(skel->links.gate_file) ? NULL : skel->links.gate_file);
			bpf_link__destroy(libbpf_get_error(skel->links.gate_send) ? NULL : skel->links.gate_send);
			skel->links.gate_file = skel->links.gate_send = NULL;
		} else {
			send_guard = 1;
		}
	}
	if (check) {
		// Zero config: no PID namespace or protected PIDs, so probes cannot capture or act on processes.
		detach_probes();
		puts("KWATCH_PREFLIGHT_V1");
		return 0;
	}
	// 이 적재기의 PID 네임스페이스. 커널은 이 네임스페이스의 번호로 알린다(컨테이너·WSL 배포판 안에서도 kill이 맞게).
	struct stat ns;
	if (stat("/proc/self/ns/pid", &ns) != 0) {
		fprintf(stderr, "PID 네임스페이스를 읽지 못했습니다: %s\n", strerror(errno));
		detach_probes();
		return 3;
	}
	set_cfg(CFG_NSINO, (unsigned long long)ns.st_ino);
	set_cfg(CFG_UID, uid);
	set_cfg(CFG_SELF, (unsigned long long)getpid());
	set_cfg(CFG_ENFORCE, enforce);
	set_cfg(CFG_GUARD, send_guard);
	set_cfg(CFG_BEAT, now_ns());
	for (int k = 0; k < nrelay; k++) {
		struct { char path[128]; } p = {};
		if (strlen(relay[k]) >= sizeof(p.path))
			continue;
		memcpy(p.path, relay[k], strlen(relay[k]));
		unsigned char one = 1;
		bpf_map__update_elem(skel->maps.relay_paths, &p, sizeof(p), &one, sizeof(one), BPF_ANY);
	}
	mark(skel->maps.exempt, getpid());
	mark(skel->maps.protect, getpid());
	int uprobes = 0;
	printf("{\"ready\":1,\"pid\":%d,\"lsm\":%d,\"send_guard\":%d,\"ssl\":[", getpid(), lsm, send_guard);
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
	if (!rb) {
		detach_probes();
		return 5;
	}
	struct pollfd fds[2] = {{ring_buffer__epoll_fd(rb), POLLIN, 0}, {STDIN_FILENO, POLLIN, 0}};
	char line[256];
	size_t used = 0;
	unsigned long long lost = 0, checked = 0;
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
		if (now_ns() - checked >= 1000000000ULL) {
			checked = now_ns();
			unsigned long long total = dropped_total();
			if (total != lost) {
				lost = total;
				printf("{\"dropped\":%llu}\n", total);
			}
		}
	}
	release_held(0);
	ring_buffer__free(rb);
	detach_probes();
	return 0;
}
