
#ifndef MINI_KERNEL_H
#define MINI_KERNEL_H

typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;
typedef signed   long long s64;
typedef int                s32;

#ifndef NULL
#define NULL ((void *)0)
#endif

#define __section(x) __attribute__((section(x)))
#define __used       __attribute__((used))
#define __noinline   __attribute__((noinline))
#define __packed     __attribute__((packed))

/* ---- 内部工具：绝不依赖 libc，避免任何 libcall 引入 CRC 依赖 ---- */
static inline void k_zero(void *p, u64 n)
{
	u8 *b = (u8 *)p;
	while (n--) *b++ = 0;
}

static inline void k_copy(void *d, const void *s, u64 n)
{
	u8 *a = (u8 *)d;
	const u8 *c = (const u8 *)s;
	while (n--) *a++ = *c++;
}

static inline int k_streq(const char *a, const char *b)
{
	while (*a && *a == *b) { a++; b++; }
	return *a == *b;
}

/* ---- 基础内核结构（BTF: list_head 0x10 / hlist_node 0x10）---- */
struct list_head {
	struct list_head *next;
	struct list_head *prev;
};

struct hlist_node {
	struct hlist_node  *next;
	struct hlist_node **pprev;
};

/* BTF: struct kprobe id=5351 size=0x80 members=11 */
struct kprobe {
	struct hlist_node hlist;         /* +0x00 */
	struct list_head  list;          /* +0x10 */
	unsigned long     nmissed;       /* +0x20 */
	void             *addr;          /* +0x28 */
	const char       *symbol_name;   /* +0x30 */
	unsigned int      offset;        /* +0x38 */
	void             *pre_handler;   /* +0x40 */
	void             *post_handler;  /* +0x48 */
	unsigned int      opcode;        /* +0x50 */
	unsigned int      _pad0;         /* +0x54 */
	unsigned char     ainsn[0x20];   /* +0x58 (arch_specific_insn) */
	unsigned int      flags;         /* +0x78 */
	unsigned int      _pad1;         /* +0x7c */
};
_Static_assert(sizeof(struct kprobe) == 0x80, "kprobe layout mismatch");

/* BTF: struct module id=194 size=0x3c0 members=71
 * 只需要 state(+0x00) / list(+0x08) / name(+0x18, char[56])
 * 其余填充到 0x3c0，内核自己会写
 */
struct module_stub {
	unsigned int      state;              /* +0x00 */
	unsigned int      _pad0;              /* +0x04 */
	struct list_head  list;               /* +0x08 */
	char              name[56];           /* +0x18  MODULE_NAME_LEN */
	u8                _pad1[0x110 - 0x050];
	void             *cfi_check;          /* +0x110 BTF: cfi_check (页对齐要求) */
	u8                _pad2[0x178 - 0x118];
	int             (*init)(void);        /* +0x178 BTF */
	u8                _pad3[0x378 - 0x180];
	void            (*exit)(void);        /* +0x378 BTF */
	u8                tail[0x3c0 - 0x380];
};
_Static_assert(sizeof(struct module_stub) == 0x3c0, "module stub size mismatch");

/* BTF: struct pt_regs id=883 size=0x150 members=9
 *   +0x000 user_pt_regs { regs[31]@0x000, sp@0x0f8, pc@0x100, pstate@0x108 }
 *   +0x110 orig_x0 / +0x118 syscallno
 * 只声明用到的头部，实际大小 0x150（访问只走指针，不需要完整尺寸）
 */
struct pt_regs {
	u64 regs[31];                    /* +0x000 x0..x30 */
	u64 sp;                          /* +0x0f8 */
	u64 pc;                          /* +0x100 */
	u64 pstate;                      /* +0x108 */
	u64 orig_x0;                     /* +0x110 */
	s32 syscallno;                   /* +0x118 */
	u32 _pad_pt;                     /* +0x11c */
};

/* BTF: struct modversion_info id=8800 size=0x40 (crc + char[56]) */
struct modversion_info {
	unsigned long crc;
	char          name[56];
};
_Static_assert(sizeof(struct modversion_info) == 0x40, "modversion_info size mismatch");

/* ---- 内核导出的、本模块需要 import 的函数（CRC 见 __versions） ---- */
extern int  register_kprobe(struct kprobe *p);
extern void unregister_kprobe(struct kprobe *p);
extern int  _printk(const char *fmt, ...);
extern void *memcpy(void *d, const void *s, unsigned long n);
extern void *memset(void *s, int c, unsigned long n);

#endif /* MINI_KERNEL_H */