#include "mini_kernel.h"

extern void __cfi_check(u64 id, void *ptr, void *diag);

#define KADDR_MIN 0xffff800000000000UL
#define STR_MAX   96
#define BUF_MAX   64

#define OFF_FILE_PATH    0x10
#define OFF_PATH_DENTRY  0x08
#define OFF_DENTRY_NAME  0x20
#define OFF_QSTR_LEN     0x04
#define OFF_QSTR_NAME    0x08
#define OFF_FN_NAME      0x00
#define OFF_TASK_COMM    0x7a8
#define OFF_TASK_TGID    0x5dc

#define OFF_ARCH_CFU (-0x601B50L)

#define CSLOT 128

static const char *g_skip[] = {
	"/proc/", "/sys/", "/dev/",
	"[", "NETLINK", "PACKET", "sock", "anon_inode",
	"pipe", "dmabuf", "ashmem", "binder", "fuse",
};
#define N_SKIP 13

static const char g_na[] = "[no-access]";

struct tgt {
	const char *sym;
	int         nargs;
	int         kind;
	int         rdbuf;
	int         head;
	const char *an[4];
};

#define N_TARGETS 2
static const struct tgt g_targets[N_TARGETS] = {
	{ "do_filp_open", 3, 2, 0,  256, { "dfd",  "pathname", "op",    0 } },
	{ "vfs_write",    4, 1, 1, 1000, { "file", "buf",      "count", "pos" } },
};

static struct kprobe g_kp[N_TARGETS];
static int          g_hits[N_TARGETS];
static int          g_armed[N_TARGETS];
static char         g_cname[CSLOT][16];
static int          g_chit[CSLOT][N_TARGETS];
static int          g_cn;

__attribute__((section(".modinfo"), used))
static const char mi_vermagic[] =
	"vermagic=5.15.197-g7f6cc9256dde-dirty SMP preempt mod_unload modversions vivo aarch64";
__attribute__((section(".modinfo"), used))
static const char mi_name[]    = "name=hookmod";
__attribute__((section(".modinfo"), used))
static const char mi_license[] = "license=GPL";
__attribute__((section(".modinfo"), used))
static const char mi_author[]  = "author=ko";
__attribute__((section(".modinfo"), used))
static const char mi_desc[]    = "description=file write probe";

__attribute__((section("__versions"), used))
static const struct modversion_info ____versions[] = {
	{ 0x5ec51e3cUL, "module_layout"      },
	{ 0x0472cf3bUL, "register_kprobe"    },
	{ 0xeb78b1edUL, "unregister_kprobe"  },
	{ 0x92997ed8UL, "_printk"            },
};

static int kptr(unsigned long p)
{
	return p >= KADDR_MIN;
}

static unsigned long cur_task(void)
{
	unsigned long t;

	__asm__ __volatile__("mrs %0, sp_el0" : "=r"(t));
	return kptr(t) ? t : 0;
}

static const char *cur_comm(void)
{
	unsigned long t = cur_task();

	if (!t)
		return 0;
	return (const char *)(t + OFF_TASK_COMM);
}

static int cur_tgid(void)
{
	unsigned long t = cur_task();

	if (!t)
		return -1;
	return *(int *)(t + OFF_TASK_TGID);
}

static int comm_slot(const char *c)
{
	int i, j;

	for (i = 0; i < g_cn; i++) {
		for (j = 0; j < 16; j++) {
			if (g_cname[i][j] != c[j])
				break;
			if (!c[j])
				return i;
		}
	}

	if (g_cn >= CSLOT)
		return CSLOT - 1;

	for (j = 0; j < 16; j++) {
		g_cname[g_cn][j] = c[j];
		if (!c[j])
			break;
	}
	return g_cn++;
}

static int str_has(const char *s, unsigned long n, const char *pat)
{
	unsigned long i, j, pn;

	pn = 0;
	while (pat[pn])
		pn++;
	if (!pn || n < pn)
		return 0;

	for (i = 0; i + pn <= n; i++) {
		for (j = 0; j < pn; j++)
			if (s[i + j] != pat[j])
				break;
		if (j == pn)
			return 1;
	}
	return 0;
}

static int pat_hit(const char *s, unsigned long n)
{
	int i;

	if (!s || !n)
		return 0;
	for (i = 0; i < N_SKIP; i++)
		if (str_has(s, n, g_skip[i]))
			return 0;
	return 1;
}

static unsigned long ucopy(void *to, unsigned long from, unsigned long n)
{
	unsigned long fn, r;

	fn = (unsigned long)g_kp[0].addr + OFF_ARCH_CFU;
	if (!kptr(fn))
		return n;

	__asm__ __volatile__(
		"mov x0, %[to]\n"
		"mov x1, %[from]\n"
		"mov x2, %[n]\n"
		"mov x16, %[fn]\n"
		"blr x16\n"
		"mov %[r], x0\n"
		: [r] "=r"(r)
		: [to] "r"(to), [from] "r"(from), [n] "r"(n), [fn] "r"(fn)
		: "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
		  "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
		  "x16", "x17", "x30", "memory");
	return r;
}

static void sanitize(char *s, unsigned long n)
{
	unsigned long  i;
	unsigned char  c;

	for (i = 0; i < n; i++) {
		c = (unsigned char)s[i];
		if (!c)
			break;
		if (c < 0x20 || c > 0x7e)
			s[i] = '.';
	}
	s[i] = 0;
}

static const char *dentry_name(unsigned long d, unsigned long *slen)
{
	unsigned long q;
	unsigned long l;
	const char     *n;

	q = d + OFF_DENTRY_NAME;
	l = *(unsigned int *)(q + OFF_QSTR_LEN);
	n = *(const char **)(q + OFF_QSTR_NAME);

	if (!kptr((unsigned long)n) || l == 0)
		return 0;

	*slen = l > STR_MAX ? STR_MAX : l;
	return n;
}

static const char *resolve_name(int kind, const struct pt_regs *r, unsigned long *slen)
{
	unsigned long a, b, l;
	const char   *n;

	*slen = 0;

	if (kind == 1) {
		a = (unsigned long)r->regs[0];
		if (!kptr(a))
			return 0;
		b = *(unsigned long *)(a + OFF_FILE_PATH + OFF_PATH_DENTRY);
		if (!kptr(b))
			return 0;
		return dentry_name(b, slen);
	}

	if (kind == 2) {
		a = (unsigned long)r->regs[1];
		if (!kptr(a))
			return 0;
		n = *(const char **)(a + OFF_FN_NAME);
		if (!kptr((unsigned long)n))
			return 0;
		for (l = 0; l < STR_MAX; l++)
			if (!n[l])
				break;
		if (l == 0)
			return 0;
		*slen = l;
		return n;
	}

	return 0;
}

static void dump_hit(int idx, const struct pt_regs *r, unsigned long long addr,
		     int tgid, const char *c, const char *s, unsigned long slen, int hit)
{
	const struct tgt *t = &g_targets[idx];
	char              sb[BUF_MAX + 8];
	const char       *bp = 0;
	unsigned long     bn = 0;
	int               prec;

	prec = (int)slen;

	sb[0] = 0;
	if (t->rdbuf) {
		unsigned long p = (unsigned long)r->regs[1];
		unsigned long n = (unsigned long)r->regs[2];

		if (n > BUF_MAX)
			n = BUF_MAX;
		if (n && p > 0x1000 && p < KADDR_MIN) {
			k_zero(sb, sizeof(sb));
			if (ucopy(sb, p, n) == 0) {
				sanitize(sb, n);
				while (bn < n && sb[bn])
					bn++;
				bp = sb;
			} else {
				bp = g_na;
				bn = sizeof(g_na) - 1;
			}
			sb[BUF_MAX] = 0;
		}
	}

	switch (t->nargs * 100 + t->kind * 10 + t->rdbuf) {
	case 320:
		_printk("%d/%s: %s @ 0x%llx  #%d  sp=0x%llx\n"
			"%s=0x%llx  %s=0x%llx(%.*s)  %s=0x%llx\n"
			"\n",
			tgid, c, t->sym, addr, hit, r->sp,
			t->an[0], r->regs[0], t->an[1], r->regs[1], prec, s,
			t->an[2], r->regs[2]);
		break;
	case 411:
		if (bp)
			_printk("%d/%s: %s @ 0x%llx  #%d  sp=0x%llx\n"
				"%s=0x%llx(%.*s)  %s=0x%llx(%.*s)  %s=0x%llx  %s=0x%llx\n"
				"\n",
				tgid, c, t->sym, addr, hit, r->sp,
				t->an[0], r->regs[0], prec, s,
				t->an[1], r->regs[1], (int)bn, bp,
				t->an[2], r->regs[2], t->an[3], r->regs[3]);
		else
			_printk("%d/%s: %s @ 0x%llx  #%d  sp=0x%llx\n"
				"%s=0x%llx(%.*s)  %s=0x%llx  %s=0x%llx  %s=0x%llx\n"
				"\n",
				tgid, c, t->sym, addr, hit, r->sp,
				t->an[0], r->regs[0], prec, s,
				t->an[1], r->regs[1], t->an[2], r->regs[2],
				t->an[3], r->regs[3]);
		break;
	default:
		break;
	}
}

static int hook_pre(struct kprobe *p, void *regs)
{
	const struct pt_regs *r = (const struct pt_regs *)regs;
	const struct tgt    *t;
	const char          *c, *s;
	unsigned long        slen = 0;
	long                 idx;
	int                  slot, tgid;

	idx = (long)(p - g_kp);
	if (idx < 0 || idx >= N_TARGETS)
		return 0;

	t = &g_targets[idx];

	c = cur_comm();
	if (!c)
		return 0;

	tgid = cur_tgid();

	s = resolve_name(t->kind, r, &slen);
	if (!pat_hit(s, slen))
		return 0;

	g_hits[idx] += 1;

	slot = comm_slot(c);
	if (g_chit[slot][idx] >= t->head)
		return 0;

	g_chit[slot][idx] += 1;

	dump_hit((int)idx, r, (unsigned long long)(unsigned long)p->addr,
		 tgid, c, s, slen, g_chit[slot][idx]);
	return 0;
}

__attribute__((section(".init.text")))
int init_module(void)
{
	int i;

	for (i = 0; i < N_TARGETS; i++) {
		k_zero(&g_kp[i], sizeof(g_kp[i]));
		g_kp[i].symbol_name = g_targets[i].sym;
		g_kp[i].pre_handler = (void *)hook_pre;
		if (register_kprobe(&g_kp[i]) != 0) {
			_printk("%s register FAILED\n", g_targets[i].sym);
			continue;
		}
		g_armed[i] = 1;
	}
	return 0;
}

__attribute__((section(".exit.text")))
void cleanup_module(void)
{
	int i;

	for (i = 0; i < N_TARGETS; i++) {
		if (g_armed[i]) {
			unregister_kprobe(&g_kp[i]);
			g_armed[i] = 0;
		}
		_printk("%s hits=%d\n", g_targets[i].sym, g_hits[i]);
	}
}

__attribute__((section(".gnu.linkonce.this_module"), used, aligned(64)))
struct module_stub __this_module = {
	.name      = "hookmod",
	.init      = init_module,
	.exit      = cleanup_module,
	.cfi_check = (void *)__cfi_check,
};