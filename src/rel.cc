#include <linux/types.h>
#include <assert.h>
#include <algorithm>
#include <future>
#include <thread>
#include <x86disass/disass.hpp>
#include "../include/rel.hh"
typedef RelBits R;
bool RelInstr::hook(struct rel_patch_t& rx, __u64 s, Elf *elf, __u64 d) {
    auto lelf = ptr_to_elf(elf->map);
    if (!lelf) return false;

    rx.hooks.emplace_back(s, d, lelf);
    return true;
}

struct rel_patch_t& RelInstr::_rel_(RelT t, mmsz_t& mm, __u64 dst) {
    return _rel_(patches, t, mm.mem, dst, mm.sz);
}

struct rel_patch_t& RelInstr::_rel_(RelT t, void *ptr, __u64 dst, __u64 size) {
    return _rel_(patches, t, ptr, dst, size);
}

struct rel_patch_t& RelInstr::_rel_(RelT t, __s64 align, void *ptr, __u64 dst, __u64 size) {
    auto rx = _rel_(patches, t, ptr, dst, size);
    rx.align = align;
    return rx;
}

void RelInstr::sort_patches(std::list<struct rel_patch_t>& px) {
    px.sort([](struct rel_patch_t& a, struct rel_patch_t& b) {
        return (a.out.off < b.out.off);
    });
}

void RelInstr::xyz(std::list<struct rel_patch_t>& ll, tup& t) {
    for (auto& p : ll) {
        if (!p.ll.empty()) {
            xyz(p.ll, t);
        } else {
            t.map[&p][p.out.off] = off_align(&p, p.out.off);
            t.list.emplace_back(nullptr, p.out.off, t.map[&p][p.out.off], 0);
        }
    }
}

// void RelInstr::same_set(struct rel_patch_t *rx, std::list<struct rel_patch_t>& ll, tup& t, __u64 off) {
//     for (auto& px : ll) {
//         if (!px.ll.empty()) same_set(rx, px.ll, t, off);
//         auto it = t.map[&px].upper_bound(off);
//         if (it != t.map[&px].end()) {
//             t.map[rx][off] = it->second;
//         }
//     }
// }

void RelInstr::same(std::list<struct rel_patch_t>& ll, tup& t) {
    for (auto& px : ll) {
        if (!px.ll.empty()) same(px.ll, t);
        if (!px.ll.empty()) {
            // d.iter(px.src.mem, px.src.sz, [&](__u64 i, insn_t& in) {
            for (auto& e : t.list) {
                t.map[&px][px.out.off+e.off] = px.out.off+e.off+e.align;
            }
            // });
        }
    }
}

mmsz_t *RelInstr::init(__u64 align) {
    auto mm_ret = mm_make_ret();
    tup t = {};
    xyz(patches, t);
    same(patches, t);
    each_px(mm_ret, patches, t);
    return mm_ret;
}

void RelInstr::each_px(mmsz_t *mm, std::list<struct rel_patch_t>& ll, tup& t) {
    sort_patches(ll);
    for (auto& px : ll) {
        if (!px.ll.empty()) each_px(mm, px.ll, t);
        switch (REL_TYPE(px.t)) {
            case RelTypeT::Ins:
                switch (REL_PATCH(px.t)) {
                    case RelPatchT::Rel:    rel_instr(mm, px, t);  break;
                    case RelPatchT::Insert: rel_instr(mm, px, t);  break;
                }
            break;
            case RelTypeT::Buf: rel_buffer(mm, px);    break;
        }
    }
}

void RelInstr::rel_instr(mmsz_t *mm_ret, struct rel_patch_t& px, tup& t) {
    auto elf = px.s_elf;
    auto in1 = insn_t("\x90");
    auto ctx = R::Ctx(*this, px, &in1, 0, &t.list, &t.map);
    d.iter(px.src.mem, px.src.sz, [&](__u64 i, insn_t& in) {
        ctx.in  = &in;
        ctx.i   = i;
        ctx << mm_ret->mem;

        if (in.IsNull()) return;
        void *ptr = ctx.ptr;
        if (!in.IsRip() && !in.IsPtr()) {
            memcpy(ptr, px.src.mem + i, in.size());
            return;
        }
        /* Where was it supposed to go */
        auto [imm_off, imm_virt] = R::imm(ctx);
        auto h = R::hook(ctx, imm_off);
        if (!!h.ok) {
            imm_off     = h.v;
            imm_virt    = (!!elf) ? elf->ftov(imm_off) : h.v;
        }

        auto dst_px = get_patch(elf, imm_off);
        if (!dst_px) {
            /* Outside of _rel_'d PHDR */
            __u64 imm = R::ptr(ctx);
            if (imm_virt == -1) {
                memcpy(ptr, px.src.mem + i, in.size());
                return;
            }
            R::stick_ya(ctx, imm, ReAsmT::REL);
            return;
        }
        /* Where is the ptr now */
        __u64 imm = R::ptr(ctx);
        R::stick_ya(ctx, imm, ReAsmT::REL);
    });
}

void RelInstr::ins_instr(mmsz_t *mm_ret, struct rel_patch_t& px, tup& t) {
    d.iter(px.src.mem, px.src.sz, [&](__u64 i, insn_t& in) {
        auto ctx = R::Ctx(*this, px, &in, i) << mm_ret->mem;
        // prf(BRED "[+++]" CRST "0x%lx\n", R::out_off(ctx));
        memset(ctx.ptr, u'\xcc', in.size());
        // pr("$$");
    });
    // pr("BLANK FOR NOW");
}

__u64 RelInstr::offset(std::shared_ptr<Elf> elf, __u64 v) {
    auto px = get_patch(elf, v);
    return ((!px) ? -1 : (v + off_align(px, v)));
}

__u64 RelInstr::virt(std::shared_ptr<Elf> elf, __u64 v) {
    auto px = get_patch(elf, elf->vtof(v));
    return ((!px) ? -1 : (v + off_align(px, elf->vtof(v))));
}

void RelInstr::rel_buffer(mmsz_t *mm_ret, struct rel_patch_t &px) {
    memcpy(mm_ret->mem + px.out.off - mm_base.off + off_align(&px, px.out.off), px.src.mem, px.src.sz);
}

mmsz_t *RelInstr::mm_make_ret() {
    return new mmsz_tup(PackPtrT::MMAP, mm_base.sz + off_align(mm_base.off + mm_base.sz));
}

__s64 RelInstr::off_align(__u64 v) {
    return each_off_align(patches, nullptr, v);
}
__s64 RelInstr::off_align(struct rel_patch_t *rp, __u64 v) {
    return each_off_align(patches, rp, v);
}

bool qmemcmp(void *a, void *b, __u64 sz) {
    char *a1 = (char*)a;
    char *b1 = (char*)b;
    for (__u64 i=0; i<sz; i++) if (a1[i] != b1[i]) return false;
    return true;
}

__s64 RelInstr::each_off_align(std::list<struct rel_patch_t>& ll, struct rel_patch_t *rp, __u64 v) {
    __s64 r = 0;
    for (auto& p : ll) {
        if (!p.ll.empty()) r += each_off_align(p.ll, rp, v);
        if ((!rp || (!!rp && &p.out != &rp->out))) {
            if (p.out.off > v) return r;

            RelPatchT t = REL_PATCH(p.t);
            //p.out.off != v
            if (t == RelPatchT::Replace)r += p.src.sz - p.repl_sz;
            if (t == RelPatchT::Insert) r += p.src.sz;
            if (t == RelPatchT::Remove) r -= p.src.sz;
        }
    }
    return r;
}
struct rel_patch_t *RelInstr::get_patch(std::shared_ptr<Elf> elf, __u64 orig) {
    for (auto& p : patches) if (!!elf && p.s_elf == elf) {
        if (_contain_(p.orig.off, p.orig.sz, orig))
            return &p;
    }
    return nullptr;
}

std::shared_ptr<Elf> RelInstr::ptr_to_elf(void *ptr) {
    for (auto& e : elfs)
        if (_contain_(e->map, e->size, ptr))
            return e;
    return nullptr;
}

void RelInstr::add_elf(std::shared_ptr<Elf> elf) {
    elfs.emplace_back(elf);
}
bool RelInstr::has(__u64 off) {
    return _contain_(mm_base.off, mm_base.sz, off);
}