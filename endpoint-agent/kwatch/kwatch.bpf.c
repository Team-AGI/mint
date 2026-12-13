// SPDX-License-Identifier: GPL-2.0
// MINT 커널 MCP 감시: 파이프·소켓 쓰기와 OpenSSL 평문 쓰기·읽기에서 MCP JSON-RPC를 잡는다.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "kwatch.h"

char LICENSE[] SEC("license") = "GPL";

#define SIGKILL 9
#define SIGSTOP 19
#define EPERM 1
#define S_IFMT 00170000
#define S_IFSOCK 0140000
#define S_IFIFO 0010000
#define SCAN 1024

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 32 << 20);
} events SEC(".maps");

// CFG_*: kwatch.h
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, CFG_MAX);
	__type(key, u32);
	__type(value, u64);
} kw_config SEC(".maps");

// 감시에서 빼는 프로세스(키트·중계·감시기). 자식도 빠진다.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, u32);
	__type(value, u8);
} exempt SEC(".maps");

// 종료 신호를 막는 프로세스(감시기·키트 서비스).
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, u32);
	__type(value, u8);
} protect SEC(".maps");

// 실행 경로가 이 접두어로 시작하면 감시에서 뺀다(root 소유 키트 폴더).
struct prefix { u32 len; char path[120]; };
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, u32);
	__type(value, struct prefix);
} prefixes SEC(".maps");

struct pending { u64 buf; u64 out; u64 conn; };
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, u64);
	__type(value, struct pending);
} reads SEC(".maps");

struct scratch { char head[SCAN]; };
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct scratch);
} scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u64);
} dropped SEC(".maps");

// 평문 HTTP에서 머리만 먼저 쓴 POST(프로세스·fd). 다음 '{' 본문 쓰기를 멈춘다.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, u64);
	__type(value, u8);
} posted SEC(".maps");

static __always_inline u64 cfg(u32 key)
{
	u64 *v = bpf_map_lookup_elem(&kw_config, &key);
	return v ? *v : 0;
}

// 감시기와 같은 PID 네임스페이스에서 보이는 번호(컨테이너·WSL 배포판 안에서 돌 때도 kill이 맞는 프로세스에 간다).
// 그 네임스페이스 밖의 프로세스는 0.
// Keep PID namespace lookup out of callers' loops so the verifier can reuse its state.
static __noinline u32 vnr(struct pid *p)
{
	if (!p)
		return 0;
	u32 top = BPF_CORE_READ(p, level), ino = (u32)cfg(CFG_NSINO);
	struct upid up = {};
	// 네임스페이스 깊이 4단까지(호스트·컨테이너·중첩).
	for (u32 i = 0; i < 4; i++) {
		if (i > top || bpf_probe_read_kernel(&up, sizeof(up), &p->numbers[i]) != 0)
			return 0;
		if (BPF_CORE_READ(up.ns, ns.inum) == ino)
			return (u32)up.nr;
	}
	return 0;
}

static __always_inline u32 vpid(struct task_struct *task)
{
	return vnr(BPF_CORE_READ(task, group_leader, thread_pid));
}

static __always_inline u32 vtid(struct task_struct *task)
{
	return vnr(BPF_CORE_READ(task, thread_pid));
}

static __always_inline bool watched(struct task_struct *task)
{
	u32 tgid = vpid(task);
	if (!tgid || tgid == (u32)cfg(CFG_SELF))
		return false;
	u32 uid = BPF_CORE_READ(task, cred, uid.val);
	u32 login = uid;
	if (bpf_core_field_exists(task->loginuid))
		login = BPF_CORE_READ(task, loginuid.val);
	u32 want = (u32)cfg(CFG_UID);
	// 직원 계정이거나, 직원이 sudo로 띄운 프로세스(로그인 UID 유지).
	if (want != 0xffffffff && uid != want && login != want)
		return false;
	struct task_struct *t = task;
#pragma clang loop unroll(disable)
	for (int i = 0; i < 8; i++) {
		u32 id = vpid(t);
		if (id <= 1)
			break;
		if (bpf_map_lookup_elem(&exempt, &id))
			return false;
		t = BPF_CORE_READ(t, real_parent);
	}
	return true;
}

static __always_inline u8 fd_type(struct task_struct *task, int fd)
{
	struct files_struct *files = BPF_CORE_READ(task, files);
	struct fdtable *fdt = BPF_CORE_READ(files, fdt);
	if (fd < 0 || fd >= (int)BPF_CORE_READ(fdt, max_fds))
		return F_OTHER;
	struct file **arr = BPF_CORE_READ(fdt, fd);
	struct file *f = NULL;
	bpf_probe_read_kernel(&f, sizeof(f), &arr[fd]);
	if (!f)
		return F_OTHER;
	umode_t mode = BPF_CORE_READ(f, f_inode, i_mode);
	if ((mode & S_IFMT) == S_IFIFO)
		return F_PIPE;
	if ((mode & S_IFMT) == S_IFSOCK)
		return F_SOCK;
	return F_OTHER;
}

static __always_inline bool starts(const char *h, const char *p, int n)
{
	for (int i = 0; i < n; i++)
		if (h[i] != p[i])
			return false;
	return true;
}

// h[0..SCAN) 안에 p가 있는가. p 길이는 상수여야 반복이 검증된다.
#define CONTAINS(h, lit, win) ({                                                   \
	bool _f = false;                                                             \
	for (int _i = 0; _i < (win) - (int)sizeof(lit) + 1; _i++) {                 \
		if (h[_i] == lit[0] && starts(&h[_i], lit, sizeof(lit) - 1)) {       \
			_f = true;                                                   \
			break;                                                       \
		}                                                                    \
	}                                                                            \
	_f;                                                                          \
})

// 감시기가 살아 있을 때만 멈춘다(3초 안에 심장 박동). 멈춘 채 버려지는 프로세스가 없게 한다.
static __always_inline bool holdable(void)
{
	u64 beat = cfg(CFG_BEAT);
	return cfg(CFG_ENFORCE) && beat && bpf_ktime_get_ns() - beat < 3000000000ULL;
}

// 쓰기 앞부분이 MCP·HTTP 요청일 수 있는가.
static __always_inline bool candidate(const char *h, u8 kind, u8 ftype)
{
	if (h[0] == '{')
		return true;
	if (ftype == F_PIPE)
		return false;  // 파이프 MCP는 줄마다 JSON 한 개(첫 글자 '{')
	return starts(h, "POST ", 5) || starts(h, "GET ", 4);
}

// stop이면 첫 조각을 링 버퍼에 잡은 뒤에만 멈춘다: 감시기가 모르는 멈춤이 생기지 않게.
static __always_inline void emit(u8 kind, u8 ftype, u8 action, int fd, u64 conn, const char *ubuf, u32 len, bool stop)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	u32 tgid = vpid(task), tid = vtid(task), ppid = vpid(BPF_CORE_READ(task, real_parent));
	u32 uid = (u32)bpf_get_current_uid_gid();
	u32 total = len;
	for (int c = 0; c < MAX_CHUNKS; c++) {
		u32 off = c * CHUNK;
		if (off >= total)
			break;
		u32 n = total - off;
		if (n > CHUNK)
			n = CHUNK;
		struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
		if (!e) {
			u32 z = 0;
			u64 *d = bpf_map_lookup_elem(&dropped, &z);
			if (d)
				__sync_fetch_and_add(d, 1);
			return;
		}
		if (c == 0 && stop) {
			if (!bpf_send_signal(SIGSTOP))
				action = A_STOPPED;
		}
		e->ts = bpf_ktime_get_ns();
		e->conn = conn;
		e->tgid = tgid;
		e->tid = tid;
		e->ppid = ppid;
		e->uid = uid;
		e->len = total;
		e->off = off;
		e->n = n;
		e->fd = fd;
		e->kind = kind;
		e->ftype = ftype;
		e->action = action;
		bpf_get_current_comm(e->comm, sizeof(e->comm));
		if (bpf_probe_read_user(e->data, n, ubuf + off) != 0)
			e->n = 0;
		bpf_ringbuf_submit(e, 0);
		if (kind == K_SSL_READ)
			break;  // 응답은 앞부분만: 기록용
	}
}

// 파이프·소켓 쓰기. MCP 서버의 initialize 응답이면 그 서버를 바로 끝낸다(게이트웨이 밖 MCP 서버).
static __always_inline int on_write(int fd, const char *ubuf, u64 count)
{
	if (count < 2)
		return 0;
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	if (!watched(task))
		return 0;
	u8 ftype = fd_type(task, fd);
	if (ftype == F_OTHER)
		return 0;
	u32 z = 0;
	struct scratch *s = bpf_map_lookup_elem(&scratch, &z);
	if (!s)
		return 0;
	u32 n = count < SCAN ? (u32)count : SCAN;
	__builtin_memset(s->head, 0, SCAN);
	if (bpf_probe_read_user(s->head, n, ubuf) != 0)
		return 0;
	if (!candidate(s->head, K_WRITE, ftype))
		return 0;
	u8 action = A_NONE;
	bool stop = false;
	if (ftype == F_SOCK && holdable()) {
		// 평문 HTTP 요청: 본문이 있는 POST는 보내기 전에 멈춘다(TLS 쪽과 같은 판정).
		u64 key = (bpf_get_current_pid_tgid() & 0xffffffff00000000ULL) | (u32)fd;
		if (starts(s->head, "POST ", 5)) {
			char tail[4] = {};
			bool head_only = count >= 4 && bpf_probe_read_user(tail, 4, ubuf + count - 4) == 0 && tail[0] == '\r'
			                 && tail[1] == '\n' && tail[2] == '\r' && tail[3] == '\n';
			if (head_only) {
				u8 one = 1;
				bpf_map_update_elem(&posted, &key, &one, BPF_ANY);
			} else {
				stop = true;
			}
		} else if (s->head[0] == '{' && bpf_map_lookup_elem(&posted, &key)) {
			bpf_map_delete_elem(&posted, &key);
			stop = true;
		}
	}
	// initialize 응답의 protocolVersion은 앞쪽(SDK마다 40자 안), serverInfo는 capabilities 뒤에 온다.
	if (s->head[0] == '{' && cfg(CFG_ENFORCE) && CONTAINS(s->head, "\"protocolVersion\"", 128)
	    && CONTAINS(s->head, "\"serverInfo\"", 512)) {
		action = bpf_send_signal(SIGKILL) ? A_BLOCK_FAILED : A_KILLED;
		stop = false;
	}
	emit(K_WRITE, ftype, action, fd, fd, ubuf, count > (u64)CHUNK * MAX_CHUNKS ? CHUNK * MAX_CHUNKS : (u32)count, stop);
	return 0;
}

SEC("tp/syscalls/sys_enter_write")
int tp_write(struct trace_event_raw_sys_enter *ctx)
{
	return on_write((int)ctx->args[0], (const char *)ctx->args[1], ctx->args[2]);
}

SEC("tp/syscalls/sys_enter_sendto")
int tp_sendto(struct trace_event_raw_sys_enter *ctx)
{
	return on_write((int)ctx->args[0], (const char *)ctx->args[1], ctx->args[2]);
}

SEC("tp/syscalls/sys_enter_writev")
int tp_writev(struct trace_event_raw_sys_enter *ctx)
{
	struct iovec iov = {};
	if (ctx->args[2] < 1 || bpf_probe_read_user(&iov, sizeof(iov), (void *)ctx->args[1]) != 0)
		return 0;
	return on_write((int)ctx->args[0], (const char *)iov.iov_base, iov.iov_len);
}

// HTTP/2 프레임 묶음(앞에 연결 서두가 붙을 수 있음) 안에 본문이 '{'로 시작하는 DATA 프레임이 있는가.
static __always_inline bool h2_json(const char *ubuf, u32 num, const char *head)
{
	u32 at = starts(head, "PRI * HTTP/2.0", 14) ? 24 : 0;
	char fh[10];
#pragma unroll
	for (int i = 0; i < 8; i++) {
		if (at + 10 > num)
			return false;
		if (bpf_probe_read_user(fh, sizeof(fh), ubuf + at) != 0)
			return false;
		u8 type = fh[3];
		if (type > 9)
			return false;
		if (type == 0)
			return fh[9] == '{';
		at += 9 + ((u8)fh[0] << 16 | (u8)fh[1] << 8 | (u8)fh[2]);
	}
	return false;
}

// TLS 평문 쓰기. 본문이 있는 요청이면 감시기가 판정할 때까지 멈춘다(SIGSTOP은 SSL_write가 보내기 전에 걸린다).
static __always_inline int on_ssl_write(void *ssl, const char *ubuf, int num)
{
	if (num < 2)
		return 0;
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	if (!watched(task))
		return 0;
	u32 z = 0;
	struct scratch *s = bpf_map_lookup_elem(&scratch, &z);
	if (!s)
		return 0;
	__builtin_memset(s->head, 0, 16);
	if (bpf_probe_read_user(s->head, 16, ubuf) != 0)
		return 0;
	bool body = s->head[0] == '{';
	if (starts(s->head, "POST ", 5)) {
		// 머리만 쓴 것(끝이 빈 줄)은 멈추지 않는다. 본문은 다음 쓰기에서 '{'로 온다.
		char tail[4] = {};
		body = num >= 4 && bpf_probe_read_user(tail, 4, ubuf + num - 4) == 0
		       && !(tail[0] == '\r' && tail[1] == '\n' && tail[2] == '\r' && tail[3] == '\n');
	} else if (!body && !starts(s->head, "GET ", 4)) {
		body = h2_json(ubuf, (u32)num, s->head);
		if (!body)
			return 0;
	}
	bool stop = body && holdable();
	emit(K_SSL_WRITE, F_SOCK, A_NONE, -1, (u64)ssl, ubuf, num > CHUNK * MAX_CHUNKS ? CHUNK * MAX_CHUNKS : (u32)num, stop);
	return 0;
}

SEC("uprobe")
int BPF_UPROBE(ssl_write, void *ssl, const char *buf, int num)
{
	return on_ssl_write(ssl, buf, num);
}

SEC("uprobe")
int BPF_UPROBE(ssl_write_ex, void *ssl, const char *buf, size_t num)
{
	return on_ssl_write(ssl, buf, (int)num);
}

// 접속 대상 이름(SNI). SSL_set_tlsext_host_name은 SSL_ctrl(ssl, 55, 0, name) 매크로다. HTTP/2도 이것으로 대상을 안다.
SEC("uprobe")
int BPF_UPROBE(ssl_ctrl, void *ssl, int cmd, long larg, const char *name)
{
	if (cmd != 55 || !name)
		return 0;
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	if (!watched(task))
		return 0;
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;
	e->ts = bpf_ktime_get_ns();
	e->conn = (u64)ssl;
	e->tgid = vpid(task);
	e->tid = vtid(task);
	e->ppid = vpid(BPF_CORE_READ(task, real_parent));
	e->uid = (u32)bpf_get_current_uid_gid();
	e->off = 0;
	e->fd = -1;
	e->kind = K_SNI;
	e->ftype = F_SOCK;
	e->action = A_NONE;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	long got = bpf_probe_read_user_str(e->data, 256, name);
	e->n = e->len = got > 0 ? (u32)got - 1 : 0;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

static __always_inline int read_enter(void *ssl, void *buf, void *out)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	if (!watched(task))
		return 0;
	u64 id = bpf_get_current_pid_tgid();
	struct pending p = {.buf = (u64)buf, .out = (u64)out, .conn = (u64)ssl};
	bpf_map_update_elem(&reads, &id, &p, BPF_ANY);
	return 0;
}

static __always_inline int read_exit(long ret)
{
	u64 id = bpf_get_current_pid_tgid();
	struct pending *p = bpf_map_lookup_elem(&reads, &id);
	if (!p)
		return 0;
	struct pending q = *p;
	bpf_map_delete_elem(&reads, &id);
	long n = (int)ret;
	if (q.out) {
		size_t got = 0;
		if (ret != 1 || bpf_probe_read_user(&got, sizeof(got), (void *)q.out) != 0)
			return 0;
		n = (long)got;
	}
	if (n < 2)
		return 0;
	u32 z = 0;
	struct scratch *s = bpf_map_lookup_elem(&scratch, &z);
	if (!s)
		return 0;
	__builtin_memset(s->head, 0, 16);
	if (bpf_probe_read_user(s->head, 16, (void *)q.buf) != 0)
		return 0;
	bool keep = starts(s->head, "HTTP/1.", 7) || starts(s->head, "data:", 5) || starts(s->head, "event:", 6);
	for (int i = 0; i < 16 && !keep; i++)
		keep = s->head[i] == '{';
	if (keep)
		emit(K_SSL_READ, F_SOCK, A_NONE, -1, q.conn, (const char *)q.buf, n > CHUNK ? CHUNK : (u32)n, false);
	return 0;
}

SEC("uprobe")
int BPF_UPROBE(ssl_read, void *ssl, void *buf, int num)
{
	return read_enter(ssl, buf, 0);
}

SEC("uprobe")
int BPF_UPROBE(ssl_read_ex, void *ssl, void *buf, size_t num, size_t *readbytes)
{
	return read_enter(ssl, buf, readbytes);
}

SEC("uretprobe")
int BPF_URETPROBE(ssl_read_ret, long ret)
{
	return read_exit(ret);
}

SEC("uretprobe")
int BPF_URETPROBE(ssl_read_ex_ret, long ret)
{
	return read_exit(ret);
}

// 실행: 키트 폴더 프로그램은 감시에서 빼고, 감시 대상이면 실행 경로를 알린다.
SEC("tp/sched/sched_process_exec")
int tp_exec(struct trace_event_raw_sched_process_exec *ctx)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	u32 tgid = vpid(task);
	if (!tgid)
		return 0;
	unsigned short off = ctx->__data_loc_filename & 0xFFFF;
	char path[128] = {};
	bpf_probe_read_kernel_str(path, sizeof(path), (void *)ctx + off);
	for (u32 k = 0; k < 4; k++) {
		struct prefix *p = bpf_map_lookup_elem(&prefixes, &k);
		if (!p || p->len == 0 || p->len > 119)
			continue;
		bool same = true;
		for (int i = 0; i < 119; i++) {
			if (i >= p->len)
				break;
			if (path[i] != p->path[i]) {
				same = false;
				break;
			}
		}
		if (same) {
			u8 one = 1;
			bpf_map_update_elem(&exempt, &tgid, &one, BPF_ANY);
			return 0;
		}
	}
	if (!watched(task))
		return 0;
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;
	e->ts = bpf_ktime_get_ns();
	e->conn = 0;
	e->tgid = tgid;
	e->tid = vtid(task);
	e->ppid = vpid(BPF_CORE_READ(task, real_parent));
	e->uid = (u32)bpf_get_current_uid_gid();
	e->len = e->n = 0;
	e->off = 0;
	e->fd = -1;
	e->kind = K_EXEC;
	e->ftype = F_OTHER;
	e->action = A_NONE;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	long got = bpf_probe_read_kernel_str(e->data, 128, (void *)ctx + off);
	e->n = got > 0 ? (u32)got - 1 : 0;
	// 실행 경로 뒤에 NUL 하나, 그 뒤 인자(NUL 구분, 앞 256바이트). 짧게 사는 프로세스도 명령줄이 남는다.
	struct mm_struct *mm = BPF_CORE_READ(task, mm);
	u64 as = BPF_CORE_READ(mm, arg_start), ae = BPF_CORE_READ(mm, arg_end);
	u32 at = got > 0 ? (u32)got & 127 : 0;
	u32 alen = ae > as ? (u32)(ae - as) : 0;
	if (alen > 256)
		alen = 256;
	if (at && alen && bpf_probe_read_user(e->data + at, alen, (void *)as) == 0)
		e->n = at + alen;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

static __always_inline bool fatal(int sig)
{
	return sig == 9 || sig == 15 || sig == 19 || sig == 2 || sig == 1 || sig == 3 || sig == 6;
}

// 보호 프로세스에 보낸 종료 신호를 기록한다(LSM이 없어도).
SEC("tp_btf/signal_generate")
int BPF_PROG(tp_signal, int sig, struct kernel_siginfo *info, struct task_struct *victim, int group, int result)
{
	u32 target = vpid(victim);
	if (!target || !fatal(sig) || !bpf_map_lookup_elem(&protect, &target))
		return 0;
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	u32 me = vpid(task);
	// 감시 구성 요소끼리(감시기가 센서를 끝낼 때 등)는 기록하지 않는다.
	if (me == 1 || me == target || bpf_map_lookup_elem(&protect, &me))
		return 0;
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;
	e->ts = bpf_ktime_get_ns();
	e->conn = target;
	e->tgid = me;
	e->tid = vtid(task);
	e->ppid = vpid(BPF_CORE_READ(task, real_parent));
	e->uid = (u32)bpf_get_current_uid_gid();
	e->len = sig;
	e->off = 0;
	e->n = 0;
	e->fd = result;
	e->kind = K_SIGNAL;
	e->ftype = F_OTHER;
	e->action = A_NONE;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// BPF LSM이 켜진 커널에서는 보호 프로세스 종료를 커널이 거부한다(root 포함, systemd 제외).
SEC("lsm/task_kill")
int BPF_PROG(guard_kill, struct task_struct *p, struct kernel_siginfo *info, int sig, const struct cred *cred, int ret)
{
	if (ret)
		return ret;
	u32 target = vpid(p);
	if (!target || !fatal(sig) || !bpf_map_lookup_elem(&protect, &target))
		return 0;
	u32 me = vpid((struct task_struct *)bpf_get_current_task());
	// 0은 감시기 네임스페이스 밖(그 밖의 init 등)이다.
	if (me <= 1 || me == target || cfg(CFG_UNPROTECT) || bpf_map_lookup_elem(&protect, &me))
		return 0;
	return -EPERM;
}
