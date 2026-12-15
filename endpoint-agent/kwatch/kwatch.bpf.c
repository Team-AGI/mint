// SPDX-License-Identifier: GPL-2.0
// MINT 커널 MCP 감시: 파이프·소켓 쓰기와 OpenSSL 평문 쓰기·읽기에서 MCP JSON-RPC를 잡는다.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "kwatch.h"

char LICENSE[] SEC("license") = "GPL";

#define SIGKILL 9
#define SIGSTOP 19
#define EPERM 1
#define ERESTARTSYS 512
#define MAY_WRITE 0x2
#define S_IFMT 00170000
#define S_IFSOCK 0140000
#define S_IFIFO 0010000
#define SCAN 1024
#define AF_INET 2
#define AF_INET6 10
#define SOCK_STREAM 1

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

// 키트가 하네스에 주는 중계 스크립트(root 소유, 정확한 경로). 그 경로를 실행한 프로세스 자신만, 그것도 파이프
// 쪽 stdio 판정에서만 뺀다: 중계는 하네스에게 MCP 서버로 답하지만, 소켓으로 보내는 것은 다른 프로세스와 똑같이 본다.
struct relay_path { char path[128]; };
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct relay_path);
	__type(value, u8);
} relay_paths SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, u32);
	__type(value, u8);
} relay SEC(".maps");

// 게이트웨이의 실제 목적지(IPv4는 ::ffff:a.b.c.d)와 포트. 게이트웨이로 보내는 요청이라 풀어 준 쓰기는 이 주소로만 나간다.
struct endpoint { u8 addr[16]; u16 port; u16 pad; };
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16);
	__type(key, struct endpoint);
	__type(value, u8);
} gateways SEC(".maps");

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

// 요청이 가리키는 곳: 게이트웨이 이름(NAMED_GW)인가 다른 곳(NAMED_OTHER)인가.
#define NAMED_GW 1
#define NAMED_OTHER 2

// 평문 HTTP에서 머리만 먼저 쓴 POST(프로세스·fd)와 그 Host. 다음 '{' 본문 쓰기를 판정한다.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, u64);
	__type(value, u8);
} posted SEC(".maps");

// 게이트웨이 호스트 이름(적재기가 kernel_watch.py에서 받아 넣는다).
struct gwname { char name[GWNAME]; };
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16);
	__type(key, struct gwname);
	__type(value, u8);
} gateway_names SEC(".maps");

// TLS 연결(프로세스·SSL 객체)이 가리키는 곳. sni_named: 접속 이름(SNI), head_named: 머리만 먼저 쓴 요청의 Host.
// kernel_watch.py와 같은 순서로 본다: 접속 이름이 있으면 그것, 없으면 Host.
struct conn { u32 tgid; u32 pad; u64 ssl; };
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct conn);
	__type(value, u8);
} sni_named SEC(".maps");
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct conn);
	__type(value, u8);
} head_named SEC(".maps");

// 본문 표시 찾기(창마다 16바이트 더)와 요청 머리 읽기(호스트 이름 자리 더)에 쓰는 CPU별 버퍼. 뒤쪽은 0으로 채운다.
#define SCANW 1008  /* SCANW + 16 = 1 KiB: memset이 펼쳐지고, 앞 글자 자리를 1023으로 가린다 */
#define HEADW 768
struct scanbuf { char b[SCANW + 16]; };
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct scanbuf);
} scanbuf SEC(".maps");
struct headbuf { char b[HEADW + GWNAME + 16]; };
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct headbuf);
} headbuf SEC(".maps");

// 감시기 판정을 기다리며 멈춘 쓰기(스레드별). 첫 시도는 LSM이 아무것도 보내지 않고 되돌린다(ERESTARTSYS):
// 멈춘 채 판정받고, 허용돼 SIGCONT를 받으면 커널이 같은 시스템 호출을 다시 시작하며 그때 한 번 통과한다.
#define GATE_HOLD 1
#define GATE_RETRY 2
// 게이트웨이 요청이라는 판정으로 재개된 스레드: 다음 TCP 송신이 게이트웨이 주소일 때만 통과한다(10초 안).
#define GATE_GW 3
struct gate { u64 at; u8 state; };
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, u64);
	__type(value, struct gate);
} gate SEC(".maps");

// 보호 프로세스로 보낸 kill(): 시스템 호출이 끝날 때 거부 결과를 알리려고 대상을 잡아 둔다.
struct killreq { u32 target; u32 sig; };
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, u64);
	__type(value, struct killreq);
} killreqs SEC(".maps");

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


// 감시기가 살아 있을 때만 멈춘다(3초 안에 심장 박동). 멈춘 채 버려지는 프로세스가 없게 한다.
static __always_inline bool holdable(void)
{
	u64 beat = cfg(CFG_BEAT);
	return cfg(CFG_ENFORCE) && beat && bpf_ktime_get_ns() - beat < 3000000000ULL;
}

// 8바이트 낱말 w에 바이트 b(pat = b를 여덟 번 늘어놓은 값)가 있는가.
static __always_inline bool has_byte(u64 w, u64 pat)
{
	u64 v = w ^ pat;
	return ((v - 0x0101010101010101ULL) & ~v & 0x8080808080808080ULL) != 0;
}

// s->b[i..i+8)의 따옴표 가운데 MCP 표시(이스케이프되지 않은 "jsonrpc"·"mcp"·"mcp_servers")로 시작하는 것이 있는가.
__noinline int marks_at(u32 i)
{
	u32 z = 0;
	struct scanbuf *s = bpf_map_lookup_elem(&scanbuf, &z);
	if (!s || i >= SCANW)
		return 0;
#pragma unroll
	for (u32 j = 0; j < 8; j++) {
		u32 k = i + j;
		if (k >= SCANW)
			return 0;
		if (s->b[k] != '"')
			continue;
		if (k > 0 && s->b[(k - 1) & (sizeof(s->b) - 1)] == '\\')
			continue;
		const char *p = &s->b[k];
		if (starts(p, "\"jsonrpc\"", 9) || starts(p, "\"mcp\"", 5) || starts(p, "\"mcp_servers\"", 13))
			return 1;
	}
	return 0;
}

// 한 창(SCANW)에 MCP 표시가 있는가. 창 끝에 걸친 표시도 보이게 16바이트를 더 읽는다. 읽지 못하면 멈추는 쪽(1).
__noinline int marked_window(u64 uptr, u32 left)
{
	u32 z = 0;
	struct scanbuf *s = bpf_map_lookup_elem(&scanbuf, &z);
	if (!s)
		return 1;
	u32 n = left < SCANW + 16 ? left : SCANW + 16;
	if (n < 5)
		return 0;
	__builtin_memset(s->b, 0, sizeof(s->b));
	if (bpf_probe_read_user(s->b, n, (const void *)uptr) != 0)
		return 1;
	for (u32 i = 0; i < SCANW; i += 8) {
		u64 w = *(u64 *)&s->b[i];
		if (has_byte(w, 0x2222222222222222ULL) && marks_at(i))
			return 1;
	}
	return 0;
}

// 판정을 기다리게 할 본문인가: 이스케이프되지 않은 "jsonrpc"(MCP JSON-RPC 봉투), "mcp_servers"·"mcp"(모델 API의
// MCP 연결). 감시기 분류(kernel_watch.py classify)가 잡는 본문에는 이 가운데 하나가 있다. 일반 JSON 요청은 멈추지
// 않는다(대화형 셸은 멈춘 전경 작업을 정지로 보인다).
__noinline int marked(u64 uptr, u32 len)
{
	for (u32 off = 0; off < CHUNK * MAX_CHUNKS; off += SCANW) {
		if (off >= len)
			break;
		if (marked_window(uptr + off, len - off))
			return 1;
	}
	return 0;
}

// headbuf[i]의 줄바꿈 다음이 Host 머리면 그 값(':'·공백·줄 끝 앞까지, 소문자)이 게이트웨이 이름인가: NAMED_GW·NAMED_OTHER.
// Host 머리가 아니면 0.
__noinline int host_at(u32 i)
{
	u32 z = 0;
	struct headbuf *h = bpf_map_lookup_elem(&headbuf, &z);
	if (!h || i >= HEADW)
		return 0;
	const char *p = &h->b[i];
	if ((p[1] | 0x20) != 'h' || (p[2] | 0x20) != 'o' || (p[3] | 0x20) != 's' || (p[4] | 0x20) != 't' || p[5] != ':')
		return 0;
	const char *v = p[6] == ' ' || p[6] == '\t' ? p + 7 : p + 6;
	struct gwname key = {};
	for (int k = 0; k < GWNAME - 1; k++) {
		char c = v[k];
		if (c == ':' || c == '\r' || c == '\n' || c == ' ' || c == '\t' || c == 0)
			break;
		key.name[k] = c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
	}
	return bpf_map_lookup_elem(&gateway_names, &key) ? NAMED_GW : NAMED_OTHER;
}

// headbuf[i..i+8)의 줄바꿈 가운데 Host 머리가 있으면 그 판정.
__noinline int hosts_at(u32 i)
{
	u32 z = 0;
	struct headbuf *h = bpf_map_lookup_elem(&headbuf, &z);
	if (!h || i >= HEADW)
		return 0;
	for (int j = 0; j < 8; j++) {
		if (h->b[i + j] != '\n')
			continue;
		int named = host_at(i + j);
		if (named)
			return named;
	}
	return 0;
}

// HTTP/1 요청 머리의 Host가 게이트웨이 이름인가: NAMED_GW·NAMED_OTHER, 앞 768바이트에 Host가 없으면 0.
__noinline int host_named(u64 uptr, u32 len)
{
	u32 z = 0;
	struct headbuf *h = bpf_map_lookup_elem(&headbuf, &z);
	if (!h)
		return 0;
	u32 n = len < HEADW ? len : HEADW;
	if (n < 16)
		return 0;
	__builtin_memset(h->b, 0, sizeof(h->b));
	if (bpf_probe_read_user(h->b, n, (const void *)uptr) != 0)
		return 0;
	for (u32 i = 0; i < HEADW; i += 8) {
		u64 w = *(u64 *)&h->b[i];
		if (has_byte(w, 0x0a0a0a0a0a0a0a0aULL)) {
			int named = hosts_at(i);
			if (named)
				return named;
		}
	}
	return 0;
}

// scratch(쓰기 앞부분, 뒤쪽은 0)의 [i, i+8) 따옴표 가운데 last 이하 자리에서 "protocolVersion"(lit 0)·"serverInfo"(lit 1)로
// 시작하는 것이 있는가.
__noinline int lit_at(u32 i, u32 last, int lit)
{
	u32 z = 0;
	struct scratch *s = bpf_map_lookup_elem(&scratch, &z);
	if (!s || i >= SCAN)
		return 0;
#pragma unroll
	for (u32 j = 0; j < 8; j++) {
		u32 k = i + j;
		if (k > last || k >= SCAN - 32)
			return 0;
		if (s->head[k] != '"')
			continue;
		const char *p = &s->head[k];
		if (lit == 0 ? starts(p, "\"protocolVersion\"", 17) : starts(p, "\"serverInfo\"", 12))
			return 1;
	}
	return 0;
}

// 쓰기 앞 win바이트 안에 문자열 전체가 들어 있는가(lit 0: "protocolVersion" 128바이트, lit 1: "serverInfo" 512바이트).
// 8바이트씩 따옴표가 있는 자리만 맞춰 본다.
__noinline int head_has(int lit)
{
	u32 z = 0;
	struct scratch *s = bpf_map_lookup_elem(&scratch, &z);
	if (!s)
		return 0;
	u32 last = lit == 0 ? 128 - 18 : 512 - 13;
	for (u32 i = 0; i < 512; i += 8) {
		if (i > last)
			break;
		u64 w = *(u64 *)&s->head[i];
		if (has_byte(w, 0x2222222222222222ULL) && lit_at(i, last, lit))
			return 1;
	}
	return 0;
}

// 게이트웨이로 가는 요청은 멈추지 않는다. LSM 송신 차단과 게이트웨이 실제 주소가 있으면 다음 TCP 송신이 그 주소일
// 때만 나가게 표시한다(감시기의 gwresume과 같은 표시). 없으면 감시기도 이름으로만 판정해 되살리던 것과 같다.
static __always_inline void go_gateway(void)
{
	if (!cfg(CFG_GUARD) || !cfg(CFG_GWREADY))
		return;
	u64 id = bpf_get_current_pid_tgid();
	struct gate g = {.at = bpf_ktime_get_ns(), .state = GATE_GW};
	bpf_map_update_elem(&gate, &id, &g, BPF_ANY);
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

// stop이면 첫 조각을 링 버퍼에 잡은 뒤에만 멈춘다: 감시기가 모르는 멈춤이 생기지 않게. 실제로 건 조치를 돌려준다.
static __always_inline u8 emit(u8 kind, u8 ftype, u8 action, int fd, u64 conn, const char *ubuf, u32 len, bool stop)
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
			return action;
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
	return action;
}

// 판정 대기 중 재개된 쓰기가 다시 시작된 것이면(GATE_RETRY) 한 번 그대로 둔다. 30초 넘은 표시는 버린다.
static __always_inline bool restarted(void)
{
	u64 id = bpf_get_current_pid_tgid();
	struct gate *g = bpf_map_lookup_elem(&gate, &id);
	if (g && g->state == GATE_GW)
		return bpf_ktime_get_ns() - g->at < 10000000000ULL;  // the LSM checks where it goes, and clears the mark
	if (!g || g->state != GATE_RETRY)
		return false;
	bool fresh = bpf_ktime_get_ns() - g->at < 30000000000ULL;
	bpf_map_delete_elem(&gate, &id);
	return fresh;
}

// 평문 HTTP 요청 쓰기를 판정 때까지 멈출 것인가(1). MCP 표시가 있는 본문만 멈추고(TLS 쪽과 같은 판정), Host가
// 게이트웨이면 멈추지 않는다. 머리만 먼저 쓴 POST는 Host를 남겨 다음 '{' 본문 쓰기에서 본다. 따로 검증되는 함수라
// 호출한 쪽의 검증 경로가 늘지 않는다.
__noinline int sock_hold(int fd, u64 uptr, u64 count)
{
	if (!holdable() || count < 2)
		return 0;
	const char *ubuf = (const char *)uptr;
	char head[8] = {};
	if (bpf_probe_read_user(head, count < 8 ? 2 : 8, ubuf) != 0)
		return 0;
	u32 len = count > (u64)CHUNK * MAX_CHUNKS ? CHUNK * MAX_CHUNKS : (u32)count;
	u64 key = (bpf_get_current_pid_tgid() & 0xffffffff00000000ULL) | (u32)fd;
	u8 named = 0;
	if (starts(head, "POST ", 5)) {
		char tail[4] = {};
		bool head_only = count >= 4 && bpf_probe_read_user(tail, 4, ubuf + count - 4) == 0 && tail[0] == '\r'
		                 && tail[1] == '\n' && tail[2] == '\r' && tail[3] == '\n';
		named = host_named(uptr, len) == NAMED_GW ? NAMED_GW : NAMED_OTHER;
		if (head_only) {
			bpf_map_update_elem(&posted, &key, &named, BPF_ANY);
			return 0;
		}
	} else if (head[0] == '{') {
		u8 *seen = bpf_map_lookup_elem(&posted, &key);
		if (!seen)
			return 0;
		named = *seen;
		bpf_map_delete_elem(&posted, &key);
	} else {
		return 0;
	}
	if (!marked(uptr, len))
		return 0;
	if (named != NAMED_GW)
		return 1;
	go_gateway();
	return 0;
}

// 파이프·소켓 쓰기 한 조각. MCP 서버의 initialize 응답이면 그 서버를 바로 끝낸다(게이트웨이 밖 MCP 서버).
// 멈추거나 끝낸 쓰기는 GATE_HOLD로 표시해 LSM이 이번 시도를 보내지 않게 한다(bpf_send_signal은 시스템 호출이
// 끝난 뒤에 걸리므로, 표시가 없으면 첫 요청이 이미 나간다). 조치했으면 1. writev가 조각마다 부르므로 따로 검증되는 함수다.
__noinline int on_write(int fd, u64 uptr, u64 count)
{
	const char *ubuf = (const char *)uptr;
	if (count < 2)
		return 0;
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	if (!watched(task))
		return 0;
	u8 ftype = fd_type(task, fd);
	if (ftype == F_OTHER)
		return 0;
	u32 me = vpid(task);
	if (ftype == F_PIPE && bpf_map_lookup_elem(&relay, &me))
		return 0;  // the kit's relay answering its harness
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
	u32 len = count > (u64)CHUNK * MAX_CHUNKS ? CHUNK * MAX_CHUNKS : (u32)count;
	// initialize 응답의 protocolVersion은 앞쪽(SDK마다 40자 안), serverInfo는 capabilities 뒤에 온다.
	if (s->head[0] == '{' && cfg(CFG_ENFORCE) && head_has(0) && head_has(1))
		action = bpf_send_signal(SIGKILL) ? A_BLOCK_FAILED : A_KILLED;
	bool stop = action == A_NONE && ftype == F_SOCK && sock_hold(fd, uptr, count);
	u8 done = emit(K_WRITE, ftype, action, fd, fd, ubuf, len, stop);
	if (done != A_STOPPED && done != A_KILLED)
		return 0;
	u64 id = bpf_get_current_pid_tgid();
	struct gate g = {.at = bpf_ktime_get_ns(), .state = GATE_HOLD};
	bpf_map_update_elem(&gate, &id, &g, BPF_ANY);
	return 1;
}

SEC("tp/syscalls/sys_enter_write")
int tp_write(struct trace_event_raw_sys_enter *ctx)
{
	if (restarted())
		return 0;
	on_write((int)ctx->args[0], ctx->args[1], ctx->args[2]);
	return 0;
}

SEC("tp/syscalls/sys_enter_sendto")
int tp_sendto(struct trace_event_raw_sys_enter *ctx)
{
	if (restarted())
		return 0;
	on_write((int)ctx->args[0], ctx->args[1], ctx->args[2]);
	return 0;
}

// writev는 앞 네 조각을 차례로 본다: Node(libuv)는 HTTP 머리와 본문을 한 번의 writev로 보낸다.
SEC("tp/syscalls/sys_enter_writev")
int tp_writev(struct trace_event_raw_sys_enter *ctx)
{
	if (restarted())
		return 0;
	u64 count = ctx->args[2];
	const struct iovec *vec = (const struct iovec *)ctx->args[1];
	for (int i = 0; i < 4; i++) {
		struct iovec iov = {};
		if (i >= count || bpf_probe_read_user(&iov, sizeof(iov), &vec[i]) != 0)
			break;
		if (on_write((int)ctx->args[0], (u64)iov.iov_base, iov.iov_len))
			break;
	}
	return 0;
}

// 표시된 쓰기의 첫 시도를 거절한다. 파이프·소켓의 write·writev는 file_permission, send·sendto는 socket_sendmsg를 지난다.
static __always_inline int gate_check(void)
{
	u64 id = bpf_get_current_pid_tgid();
	struct gate *g = bpf_map_lookup_elem(&gate, &id);
	if (!g || g->state != GATE_HOLD)
		return 0;
	struct gate retry = {.at = bpf_ktime_get_ns(), .state = GATE_RETRY};
	bpf_map_update_elem(&gate, &id, &retry, BPF_ANY);
	return -ERESTARTSYS;
}

// 게이트웨이 판정으로 재개된 스레드의 TCP 송신: 목적지가 게이트웨이가 아니면 보내지 않고(EPERM) 알린다(감시기가 끝낸다).
// Host·SNI는 요청을 보내는 쪽이 정하므로, 게이트웨이인지는 소켓의 실제 목적지로 정한다.
static __always_inline int gateway_send(struct socket *sock, u64 id, u64 at)
{
	if (bpf_ktime_get_ns() - at > 10000000000ULL) {
		bpf_map_delete_elem(&gate, &id);
		return 0;
	}
	struct sock *sk = BPF_CORE_READ(sock, sk);
	u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if ((family != AF_INET && family != AF_INET6) || BPF_CORE_READ(sock, type) != SOCK_STREAM)
		return 0;  // a unix or datagram send is not the request: the mark waits for it
	struct endpoint ep = {};
	if (family == AF_INET) {
		u32 a = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		ep.addr[10] = 0xff;
		ep.addr[11] = 0xff;
		__builtin_memcpy(&ep.addr[12], &a, 4);
	} else {
		BPF_CORE_READ_INTO(&ep.addr, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
	}
	ep.port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	bpf_map_delete_elem(&gate, &id);
	if (bpf_map_lookup_elem(&gateways, &ep))
		return 0;
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (e) {
		struct task_struct *task = (struct task_struct *)bpf_get_current_task();
		e->ts = bpf_ktime_get_ns();
		e->conn = 0;
		e->tgid = vpid(task);
		e->tid = vtid(task);
		e->ppid = vpid(BPF_CORE_READ(task, real_parent));
		e->uid = (u32)bpf_get_current_uid_gid();
		e->len = ep.port;
		e->off = 0;
		e->n = 16;
		e->pad = 0;
		e->fd = -1;
		e->kind = K_GWDENY;
		e->ftype = F_SOCK;
		e->action = A_BLOCKED_SEND;
		bpf_get_current_comm(e->comm, sizeof(e->comm));
		__builtin_memcpy(e->data, ep.addr, 16);
		bpf_ringbuf_submit(e, 0);
	}
	return -EPERM;
}

SEC("lsm/file_permission")
int BPF_PROG(gate_file, struct file *file, int mask, int ret)
{
	if (ret || !(mask & MAY_WRITE))
		return ret;
	u64 id = bpf_get_current_pid_tgid();
	struct gate *g = bpf_map_lookup_elem(&gate, &id);
	if (g && g->state == GATE_GW)
		return 0;  // decided at socket_sendmsg, where the destination is known
	return gate_check();
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(gate_send, struct socket *sock, struct msghdr *msg, int size, int ret)
{
	if (ret)
		return ret;
	u64 id = bpf_get_current_pid_tgid();
	struct gate *g = bpf_map_lookup_elem(&gate, &id);
	if (g && g->state == GATE_GW)
		return gateway_send(sock, id, g->at);
	return gate_check();
}

// 끝난 프로세스의 예외 표시를 지운다: 같은 번호를 다시 받은 다른 프로세스가 예외를 이어받지 않게.
SEC("tp/sched/sched_process_exit")
int tp_exit(void *ctx)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	u32 tgid = vpid(task);
	if (!tgid || tgid != vtid(task))
		return 0;
	bpf_map_delete_elem(&exempt, &tgid);
	bpf_map_delete_elem(&relay, &tgid);
	return 0;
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

// 본문이 있는 TLS 요청 쓰기를 판정 때까지 멈출 것인가(1). 게이트웨이 이름은 접속 이름(SNI)이 있으면 그것, 없으면
// 이 요청이나 앞서 머리만 쓴 요청의 Host로 본다(kernel_watch.py와 같은 순서). 머리 쓰기(post, 본문 없음)는 Host만 남긴다.
__noinline int tls_hold(u64 ssl, u64 uptr, u32 len, int post, int body)
{
	if (!holdable())
		return 0;
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct conn c = {.tgid = vpid(task), .ssl = ssl};
	u8 *sni = bpf_map_lookup_elem(&sni_named, &c);
	u8 named = sni ? *sni : 0;
	if (!sni && post) {
		named = host_named(uptr, len) == NAMED_GW ? NAMED_GW : NAMED_OTHER;
		bpf_map_update_elem(&head_named, &c, &named, BPF_ANY);
	} else if (!sni) {
		u8 *head = bpf_map_lookup_elem(&head_named, &c);
		named = head ? *head : 0;
	}
	if (!body || !marked(uptr, len))
		return 0;
	if (named != NAMED_GW)
		return 1;
	go_gateway();
	return 0;
}

// TLS 평문 쓰기. 본문에 MCP 표시가 있고 게이트웨이로 가는 요청이 아니면 감시기가 판정할 때까지 멈춘다(SIGSTOP은
// SSL_write가 보내기 전에 걸린다). 멈춤은 대화형 셸에 작업 정지로 보이므로, 판정할 것이 없는 요청은 멈추지 않는다.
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
	bool post = starts(s->head, "POST ", 5);
	if (post) {
		// 머리만 쓴 것(끝이 빈 줄)은 멈추지 않는다. 본문은 다음 쓰기에서 '{'로 온다.
		char tail[4] = {};
		body = num >= 4 && bpf_probe_read_user(tail, 4, ubuf + num - 4) == 0
		       && !(tail[0] == '\r' && tail[1] == '\n' && tail[2] == '\r' && tail[3] == '\n');
	} else if (!body && !starts(s->head, "GET ", 4)) {
		body = h2_json(ubuf, (u32)num, s->head);
		if (!body)
			return 0;
	}
	u32 len = num > CHUNK * MAX_CHUNKS ? CHUNK * MAX_CHUNKS : (u32)num;
	bool stop = (body || post) && tls_hold((u64)ssl, (u64)ubuf, len, post, body);
	emit(K_SSL_WRITE, F_SOCK, A_NONE, -1, (u64)ssl, ubuf, len, stop);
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
	struct gwname key = {};
	if (bpf_probe_read_user_str(key.name, sizeof(key.name), name) > 0) {
		for (int i = 0; i < GWNAME; i++)
			if (key.name[i] >= 'A' && key.name[i] <= 'Z')
				key.name[i] += 'a' - 'A';
		u8 named = bpf_map_lookup_elem(&gateway_names, &key) ? NAMED_GW : NAMED_OTHER;
		struct conn c = {.tgid = vpid(task), .ssl = (u64)ssl};
		bpf_map_update_elem(&sni_named, &c, &named, BPF_ANY);
	}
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
	struct relay_path rp = {};
	bpf_probe_read_kernel_str(rp.path, sizeof(rp.path), (void *)ctx + off);
	if (bpf_map_lookup_elem(&relay_paths, &rp)) {
		// The relay is a root-owned shell script that execs the kit's Python with fixed arguments: the mark stays
		// with the process through that exec, and is cleared when it exits (tp_exit).
		u8 one = 1;
		bpf_map_update_elem(&relay, &tgid, &one, BPF_ANY);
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

// 보호 프로세스에 막을 신호: 기본 동작이 무시·계속인 것(0 존재 확인, SIGCHLD 17, SIGCONT 18, SIGURG 23, SIGWINCH 28)
// 말고 전부. SIGUSR1·SIGALRM·실시간 신호처럼 처리기가 없으면 프로세스를 끝내는 신호도 막는다.
static __always_inline bool fatal(int sig)
{
	return sig > 0 && sig != 17 && sig != 18 && sig != 23 && sig != 28;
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

// 보호 프로세스로 보낸 kill()이 거부되면(일반 사용자는 커널 권한 검사, root는 위 LSM) 신호가 생기지 않아
// signal_generate에 남지 않는다. 시스템 호출 출구에서 결과를 보고 거부를 알린다(off=1, fd=오류 번호).
SEC("tp/syscalls/sys_enter_kill")
int tp_kill_enter(struct trace_event_raw_sys_enter *ctx)
{
	int pid = (int)ctx->args[0], sig = (int)ctx->args[1];
	if (pid <= 0 || !fatal(sig))
		return 0;
	u32 target = (u32)pid;
	if (!bpf_map_lookup_elem(&protect, &target))
		return 0;
	u32 me = vpid((struct task_struct *)bpf_get_current_task());
	if (me <= 1 || me == target || bpf_map_lookup_elem(&protect, &me))
		return 0;
	u64 id = bpf_get_current_pid_tgid();
	struct killreq r = {.target = target, .sig = (u32)sig};
	bpf_map_update_elem(&killreqs, &id, &r, BPF_ANY);
	return 0;
}

SEC("tp/syscalls/sys_exit_kill")
int tp_kill_exit(struct trace_event_raw_sys_exit *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	struct killreq *r = bpf_map_lookup_elem(&killreqs, &id);
	if (!r)
		return 0;
	struct killreq q = *r;
	bpf_map_delete_elem(&killreqs, &id);
	if (ctx->ret >= 0)
		return 0;  // 생긴 신호는 signal_generate가 알린다
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;
	e->ts = bpf_ktime_get_ns();
	e->conn = q.target;
	e->tgid = vpid(task);
	e->tid = vtid(task);
	e->ppid = vpid(BPF_CORE_READ(task, real_parent));
	e->uid = (u32)bpf_get_current_uid_gid();
	e->len = q.sig;
	e->off = 1;
	e->n = 0;
	e->fd = (int)ctx->ret;
	e->kind = K_SIGNAL;
	e->ftype = F_OTHER;
	e->action = A_NONE;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
	return 0;
}
