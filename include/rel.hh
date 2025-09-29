#include <assert.h>
#include <memory>
#include <shared_mutex>
#include <x86disass/disass.hpp>
#include <elflib/elf.hpp>

#ifndef FREAK_REL_H
#define FREAK_REL_H
#include "./util.hh"

#define REL_TYPE(t) (static_cast<RelTypeT>((static_cast<__u8>((t)) & 0b100)))
#define REL_PATCH(t) (static_cast<RelPatchT>((static_cast<__u8>((t)) & 0b11)))

enum class RelTypeT : __u8
{
    Buf=0, Ins=4
};

enum class RelPatchT : __u8
{
    Rel=1, Insert=2, Replace=3, Remove=4
};

enum class RelT : __u8
{
    BufRel=1, BufInsert=2, BufReplace=3, BufRemove=4,
    InsRel=5, InsInsert=6, InsReplace=7, InsRemove=8
};

struct hook_ctx {
    bool ok;
    __u64 v;
};

struct rel_hook_st {
    __u64 src_off, dst_off;
    std::shared_ptr<Elf> elf;
    rel_hook_st(__u64 s, __u64 d, std::shared_ptr<Elf> _elf)
        : src_off{s}, dst_off{d}, elf{_elf} {}
};

struct rel_patch_t {
    RelT    t;
    mmsz_t  src;
    __s64 align;
    std::shared_ptr<Elf>            s_elf; 
    std::list<struct rel_hook_st>   hooks;
    struct {
        __u64 off;
    } out;
    struct {
        __u64 off, sz;
    } orig;
    __u64 repl_sz;
    std::list<struct rel_patch_t>   ll;
};

struct rel_vmmap_entry_t {
    std::shared_ptr<Elf>    elf;
    void                   *addr;
    __u64                   size;
    struct {
        __u64 vaddr;    //, off;
        __u64 memsz;    //, filesz;
    } orig;
};

typedef std::list<rel_vmmap_entry_t> rel_vmmap_t;

class RelBase {
public:
    RelBase() = default;
    virtual struct hook_ctx hook_fn(struct rel_patch_t *rx, __u64 i, insn_t& in, __u64 imm) {return hook_ctx{}; }
};
typedef hook_ctx (RelBase::*RelPluginFn)(struct rel_patch_t *rx, __u64 i, __u64 imm);

struct off_sz_t {
    __u64 off, align, sz;
    struct rel_patch_t     *rx;
    off_sz_t() = default;
    off_sz_t(struct rel_patch_t *rp, __u64 a, __u64 b, __u64 c) :  rx{rp}, off{a}, align{b}, sz{c} {}
    bool operator<(struct off_sz_t& st) {
        return off < st.off;
    }
};


struct range_t {
    __u64 start, end;
};

struct tup {
    std::shared_mutex   mu;
    std::list<off_sz_t> list;
    std::map<struct rel_patch_t *, std::map<__u64, __u64>> map;
    std::map<rel_patch_t*, std::vector<range_t>> range_map;
};

class RelBits;

class RelInstr {
protected:
    RelBase     *hook_obj;
    Disass      d;
    mmsz_t      mm_base;
    // patch -> off,sz -> align
    std::map<struct rel_patch_t *, std::map<__u64, __u64>> off_map;

    std::list<std::shared_ptr<Elf>> elfs;
    std::list<struct rel_patch_t>   patches;
public:
    friend class RelBits;
    std::shared_ptr<Elf> elf;
    struct {
        __u64 off, sz;
    } src;
    rel_vmmap_t vmmap;
    RelInstr() = delete;
    RelInstr(RelBase *fn, __u64 off, std::shared_ptr<Elf> _elf, mmsz_t&& px_mm)
            : hook_obj{fn}, mm_base{px_mm}, src{off, px_mm.sz}, elf{_elf}
    {
        add_elf(elf);
        mm_base.off = off;
        mm_base.alloc();
    }
    RelInstr(RelBase *fn, rel_vmmap_t&& _vmmap, __u64 off, mmsz_t&& px_mm)
        : vmmap{_vmmap}, hook_obj{fn}, mm_base{px_mm}, src{off, px_mm.sz}
    {
        mm_base.off = off;
        mm_base.alloc();
    }
    RelInstr(RelBase *fn, __u64 off, void *mem, __u64 size)
            : hook_obj{fn}, src{off, size}
    {
        mm_base.off = off;
        mm_base.sz = size;
    }
    bool hook(struct rel_patch_t& rx, __u64 s, Elf *elf, __u64 d);

    struct rel_patch_t& _rel_(RelT t, mmsz_t& mm, __u64 dst);
    struct rel_patch_t& _rel_(RelT t, void *ptr, __u64 dst, __u64 size);
    struct rel_patch_t& _rel_(RelT t, __s64 align, void *ptr, __u64 dst, __u64 size);
    
    struct rel_patch_t& _rel_(std::list<struct rel_patch_t>& ll, RelT t, void *ptr, __u64 dst, __u64 size) {
        return _rel_(ll, t, ptr, dst, size, 0);
    }
    struct rel_patch_t& _rel_(std::list<struct rel_patch_t>& ll, RelT t, void *ptr, __u64 dst, __u64 size, __u64 orig_size) {
        auto lelf = ptr_to_elf(ptr);
        
        struct rel_patch_t rx = {
            .t      = t,
            .src    = {
                .t      = (!!lelf) ? PackPtrT::Elf : PackPtrT::SC,
                .mem    = ptr,
                .sz     = size
            },
            .s_elf  = (!!lelf) ? lelf : nullptr,
            .out    = { .off = dst, },
            .orig   = {
                .off    = (!!lelf) ? (__u64)ptr - (__u64)lelf->map : 0,
                .sz     = size,
            },
            .repl_sz = orig_size,
        };
        
        return ll.emplace_back(rx);
    }
    struct rel_patch_t *_rx_(__u64 off) {
        return get_patch(elf, off);
    }
    bool has(__u64 off);
    mmsz_t *init() { return init(0); }
    mmsz_t *init(__u64 align);
    // std::list<off_sz_t> setup_off_map(struct rel_patch_t *parent, std::list<struct rel_patch_t>& list, tup& t, __u64 align);
    void same(std::list<struct rel_patch_t>& ll, tup& t);
    void same_set(struct rel_patch_t *rx, std::list<struct rel_patch_t>& ll, tup& t, __u64 i);
    void xyz(std::list<struct rel_patch_t>& ll, tup& t);
    void each_px(mmsz_t *mm, std::list<struct rel_patch_t>& ll, tup& t);
    void sort_patches(std::list<struct rel_patch_t>& ll);
    // void auto_patch();  // Exec PHDR > BBlocks to ll_px
    __u64 offset(std::shared_ptr<Elf> elf, __u64 v);
    __u64 virt(std::shared_ptr<Elf> elf, __u64 v);
    std::shared_ptr<Elf> ptr_to_elf(void *ptr); // Find ELF containing ~ptr at ELF+?
    void xtc_insn();
    void rel_instr(mmsz_t *mm_ret, struct rel_patch_t& px, tup& t);
    void run_rel_instr(mmsz_t *mm_ret, __u64 off, __u64 sz, struct rel_patch_t& px, tup& t);
    void ins_instr(mmsz_t *mm_ret, struct rel_patch_t& px, tup& t);
    void rel_buffer(mmsz_t *mm_ret, struct rel_patch_t& px);
    void add_elf(std::shared_ptr<Elf> elf);
    struct rel_patch_t *get_patch(std::shared_ptr<Elf> elf, __u64 orig);
    __s64 off_align(__u64 v);
    __s64 off_align(struct rel_patch_t *rp, __u64 v);
    __s64 each_off_align(std::list<struct rel_patch_t>& ll, struct rel_patch_t *rp, __u64 v);
    mmsz_t *mm_make_ret();
private:
    __u64 ftov(__u64 off) {
        if (!!elf.get() && !vmmap.size()) return elf->ftov(off);
    }
    __u64 vtof(__u64 off) {
        if (!!elf.get() && !vmmap.size()) return elf->vtof(off);
    }
};

typedef struct {
    __u64 off;
    __u64 virt;
} off_virt_t;

// Its a fucking mess
class RelBits {
public:
    typedef RelBits R;
    struct Ctx {
        RelInstr&           r;
        struct rel_patch_t& rx;
        insn_t              *in;
        __u64               i;
        void *ptr;
        struct {
            __u64 off, virt;
        } imm;
        __u64   offset;
        std::list<off_sz_t> *align_list{};
        std::map<struct rel_patch_t *, std::map<__u64, __u64>> *align_map{};

        // RelInstr >> Patch >> insn & offset
        Ctx(RelInstr& _r, struct rel_patch_t& _rx, insn_t *_in, __u64 _i)
            : r{_r}, rx{_rx}, in{_in}, i{_i} {}

        Ctx(RelInstr& _r, struct rel_patch_t& _rx, insn_t *_in, __u64 _i,
            std::list<off_sz_t> *list, std::map<struct rel_patch_t *, std::map<__u64, __u64>> *map)
            : r{_r}, rx{_rx}, in{_in}, i{_i}, align_list{list}, align_map{map}
        {}

        Ctx& operator<<(void *mem) {
            ptr = mem + R::out_off(*this);
            return *this;
        }
    };
    /* Where shall it lay now */
    static __u64 out_off(RelBits::Ctx& ctx) {
        __u64 align = RelBits::align(ctx, &ctx.rx, ctx.rx.out.off + ctx.i);
        return ctx.rx.out.off - ctx.r.mm_base.off + ctx.i + align;
    }
    /* Where was it supposed to point to */
    static off_virt_t imm(RelBits::Ctx& ctx) {
        if (!ctx.rx.s_elf) {
            __u64 v = ctx.in->PtrAddr(ctx.rx.orig.off + ctx.i);
            return (off_virt_t){ .off=v, .virt=v };
        }
        __u64 virt  = ctx.in->PtrAddr(ctx.rx.s_elf->ftov(ctx.rx.orig.off + ctx.i));
        __u64 off   = ctx.rx.s_elf->vtof(virt);

        return (off_virt_t){ .off=off, .virt=virt };
    }
    /* Where Shall it point now */
    static __u64 ptr(RelBits::Ctx& ctx) {
        auto [f, v] = imm(ctx);

        auto h = hook(ctx, f);
        if (!!h.ok) {
            f = h.v;
            v = (!!ctx.rx.s_elf) ? ctx.rx.s_elf->ftov(f) : h.v;
        }

        __u64 align = RelBits::align(ctx, &ctx.rx, ctx.rx.out.off+ctx.i);
        auto dst_px = ctx.r.get_patch(ctx.rx.s_elf, f);
        return (!!dst_px)
            ? (v + RelBits::align(ctx, dst_px, f) - align)
            : (v - align);
    }

    static struct hook_ctx hook(RelBits::Ctx& ctx, __u64 off) {
        return ctx.r.hook_obj->hook_fn(&ctx.rx, ctx.i, *ctx.in, off);
    }

    static __s64 align(RelBits::Ctx& ctx, struct rel_patch_t *rx, __u64 v) {
        if (!!ctx.align_map) {
            try {
                return (*ctx.align_map)[rx].at(v);
            } catch(...) {}
        }
        return ctx.r.each_off_align(ctx.r.patches, rx, v);
    }

    static __u8 stick_ya(RelBits::Ctx& ctx, __u64 imm, ReAsmT t) {
        auto elf    = ctx.rx.s_elf;
        __u64 v     = ctx.rx.out.off + ctx.i;
        __u64 virt  = (!!elf) ? elf->ftov(v) : v;
        return ctx.in->stick_in(ctx.ptr, imm, virt, t);
    }
};
#endif