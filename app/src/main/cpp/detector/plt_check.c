#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <elf.h>
#include <link.h>

#include "plt_check.h"

typedef struct Symbol {
    ElfW(Addr) *symbol_plt;
    ElfW(Addr) *symbol_sym;
    const char *symbol_name;
} Symbol;

static uint32_t gnu_hash(const uint8_t *name) {
    uint32_t h = 5381;
    while (*name) h += (h << 5) + *name++;
    return h;
}

static uint32_t elf_hash(const uint8_t *name) {
    uint32_t h = 0, g;
    while (*name) {
        h = (h << 4) + *name++;
        g = h & 0xf0000000;
        h ^= g;
        h ^= g >> 24;
    }
    return h;
}

static size_t segment_remaining(const struct dl_phdr_info *info, const void *addr) {
    uintptr_t a = (uintptr_t)addr;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        uintptr_t start = (uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr;
        uintptr_t end = start + (uintptr_t)ph->p_memsz;
        if (ph->p_type == PT_LOAD && end > start && a >= start && a < end) return (size_t)(end - a);
    }
    return 0;
}

static ElfW(Dyn) *find_dyn_tag(ElfW(Dyn) *dyn, size_t max_entries, ElfW(Sxword) tag) {
    if (dyn == NULL) return NULL;
    for (size_t i = 0; i < max_entries; ++i) {
        if (dyn[i].d_tag == DT_NULL) return NULL;
        if (dyn[i].d_tag == tag) return &dyn[i];
    }
    return NULL;
}

static bool is_global(ElfW(Sym) *sym) {
    unsigned char stb = ELF_ST_BIND(sym->st_info);
    return (stb == STB_GLOBAL || stb == STB_WEAK) && sym->st_shndx != SHN_UNDEF;
}

static bool name_equals(const char *strtab, size_t strtab_len, size_t offset, const char *target) {
    if (strtab == NULL || offset >= strtab_len) return false;
    size_t max = strtab_len - offset, n = 0;
    const char *s = strtab + offset;
    while (n < max && s[n]) ++n;
    return n < max && strcmp(s, target) == 0;
}

static ElfW(Addr) *find_symbol(struct dl_phdr_info *info, ElfW(Dyn) *base_addr, size_t dyn_count, const char *symbol, ElfW(Sym) *dynsym, size_t max_syms, char *dynstr, size_t dynstr_len) {
    if (max_syms == 0 || dynstr_len == 0) return NULL;

    ElfW(Dyn) *dyn = find_dyn_tag(base_addr, dyn_count, DT_GNU_HASH);
    if (dyn != NULL) {
        ElfW(Word) *dt_gnu_hash = (ElfW(Word) *)(info->dlpi_addr + dyn->d_un.d_ptr);
        size_t table_avail = segment_remaining(info, dt_gnu_hash);
        if (table_avail < 4 * sizeof(uint32_t)) return NULL;
        size_t gnu_nbucket_ = dt_gnu_hash[0];
        uint32_t gnu_symoffset_ = dt_gnu_hash[1];
        uint32_t gnu_maskwords_ = dt_gnu_hash[2];
        uint32_t gnu_shift2_ = dt_gnu_hash[3];
        if (gnu_nbucket_ == 0 || gnu_maskwords_ == 0 || gnu_shift2_ >= 32) return NULL;
        size_t need = 4 * sizeof(uint32_t) + (size_t)gnu_maskwords_ * sizeof(ElfW(Addr)) + gnu_nbucket_ * sizeof(uint32_t);
        if (table_avail < need) return NULL;

        ElfW(Addr) *bloom = (ElfW(Addr) *)(dt_gnu_hash + 4);
        uint32_t *buckets = (uint32_t *)(bloom + gnu_maskwords_);
        uintptr_t chains_addr = (uintptr_t)(buckets + gnu_nbucket_);
        size_t chain_cells = segment_remaining(info, (const void *)chains_addr) / sizeof(uint32_t);

        uint32_t hash = gnu_hash((const uint8_t *)symbol);
        uint32_t h2 = hash >> gnu_shift2_;
        uint32_t bits = sizeof(ElfW(Addr)) * 8;
        ElfW(Addr) bloom_word = bloom[(hash / bits) & (gnu_maskwords_ - 1)];
        if ((1 & (bloom_word >> (hash % bits)) & (bloom_word >> (h2 % bits))) == 0) return NULL;

        uint32_t n = buckets[hash % gnu_nbucket_];
        while (n != 0 && n >= gnu_symoffset_ && n < max_syms) {
            size_t ci = (size_t)(n - gnu_symoffset_);
            if (ci >= chain_cells) return NULL;
            uint32_t chain_val = ((const uint32_t *)chains_addr)[ci];
            ElfW(Sym) *sym = dynsym + n;
            if (((chain_val ^ hash) >> 1) == 0 && is_global(sym) && name_equals(dynstr, dynstr_len, sym->st_name, symbol)) {
                return (ElfW(Addr) *)(info->dlpi_addr + sym->st_value);
            }
            if (chain_val & 1) break;
            ++n;
        }
        return NULL;
    }

    dyn = find_dyn_tag(base_addr, dyn_count, DT_HASH);
    if (dyn == NULL) return NULL;
    ElfW(Word) *dt_hash = (ElfW(Word) *)(info->dlpi_addr + dyn->d_un.d_ptr);
    size_t avail = segment_remaining(info, dt_hash);
    if (avail < 2 * sizeof(uint32_t)) return NULL;
    size_t nbucket = dt_hash[0], nchain = dt_hash[1];
    size_t max_cells = (avail - 2 * sizeof(uint32_t)) / sizeof(uint32_t);
    if (nbucket == 0 || nchain == 0 || nbucket > max_cells) return NULL;
    if (nchain > max_cells - nbucket) nchain = max_cells - nbucket;
    uint32_t *bucket = (uint32_t *)(dt_hash + 2), *chain = bucket + nbucket;

    uint32_t hash = elf_hash((const uint8_t *)symbol);
    uint32_t n = bucket[hash % nbucket];
    for (size_t guard = 0; n != 0 && n < nchain && n < max_syms && guard < nchain; ++guard) {
        ElfW(Sym) *sym = dynsym + n;
        if (is_global(sym) && name_equals(dynstr, dynstr_len, sym->st_name, symbol)) {
            return (ElfW(Addr) *)(info->dlpi_addr + sym->st_value);
        }
        n = chain[n];
    }
    return NULL;
}

#if defined(__LP64__)
#define Elf_Rela ElfW(Rela)
#define ELF_R_SYM ELF64_R_SYM
#define EXPECTED_PLTREL DT_RELA
#else
#define Elf_Rela ElfW(Rel)
#define ELF_R_SYM ELF32_R_SYM
#define EXPECTED_PLTREL DT_REL
#endif

static ElfW(Addr) *find_plt(struct dl_phdr_info *info, ElfW(Dyn) *base_addr, size_t dyn_count, const char *symbol, ElfW(Sym) *dynsym, size_t max_syms, char *dynstr, size_t dynstr_len) {
    ElfW(Dyn) *pltrel = find_dyn_tag(base_addr, dyn_count, DT_PLTREL);
    if (pltrel && pltrel->d_un.d_val != EXPECTED_PLTREL) return NULL;
    ElfW(Dyn) *dyn = find_dyn_tag(base_addr, dyn_count, DT_JMPREL);
    if (dyn == NULL) return NULL;
    Elf_Rela *dynplt = (Elf_Rela *)(info->dlpi_addr + dyn->d_un.d_ptr);
    size_t avail = segment_remaining(info, dynplt);
    dyn = find_dyn_tag(base_addr, dyn_count, DT_PLTRELSZ);
    if (dyn == NULL || dyn->d_un.d_val < sizeof(Elf_Rela) || avail < sizeof(Elf_Rela)) return NULL;
    size_t count = dyn->d_un.d_val / sizeof(Elf_Rela);
    if (count > avail / sizeof(Elf_Rela)) count = avail / sizeof(Elf_Rela);

    for (size_t i = 0; i < count; ++i) {
        Elf_Rela *plt = dynplt + i;
        size_t idx = ELF_R_SYM(plt->r_info);
        if (idx >= max_syms) continue;
        if (!name_equals(dynstr, dynstr_len, dynsym[idx].st_name, symbol)) continue;
        ElfW(Addr) *slot = (ElfW(Addr) *)(info->dlpi_addr + plt->r_offset);
        if (segment_remaining(info, slot) >= sizeof(ElfW(Addr))) return slot;
    }
    return NULL;
}

static bool is_so(const char *str) {
    if (str == NULL) return false;
    const char *dot = strrchr(str, '.');
    return dot != NULL && *++dot == 's' && *++dot == 'o' && (*++dot == '\0' || *dot == '\r' || *dot == '\n');
}

static int callback(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    if (info == NULL || info->dlpi_phdr == NULL || !is_so(info->dlpi_name)) return 0;
    Symbol *symbol = (Symbol *)data;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        ElfW(Phdr) phdr = info->dlpi_phdr[i];
        if (phdr.p_type != PT_DYNAMIC) continue;
        size_t dyn_count = phdr.p_memsz / sizeof(ElfW(Dyn));
        if (dyn_count == 0) continue;
        ElfW(Dyn) *base_addr = (ElfW(Dyn) *)(info->dlpi_addr + phdr.p_vaddr);
        ElfW(Dyn) *sym_dyn = find_dyn_tag(base_addr, dyn_count, DT_SYMTAB);
        ElfW(Dyn) *str_dyn = find_dyn_tag(base_addr, dyn_count, DT_STRTAB);
        if (sym_dyn == NULL || str_dyn == NULL) continue;
        ElfW(Sym) *dynsym = (ElfW(Sym) *)(info->dlpi_addr + sym_dyn->d_un.d_ptr);
        char *dynstr = (char *)(info->dlpi_addr + str_dyn->d_un.d_ptr);
        size_t max_syms = segment_remaining(info, dynsym) / sizeof(ElfW(Sym));
        size_t dynstr_len = segment_remaining(info, dynstr);
        if (max_syms == 0 || dynstr_len == 0) continue;

        ElfW(Addr) *addr = find_plt(info, base_addr, dyn_count, symbol->symbol_name, dynsym, max_syms, dynstr, dynstr_len);
        if (addr != NULL) {
            if (symbol->symbol_plt != NULL && *addr != *symbol->symbol_plt) return 1;
            symbol->symbol_plt = addr;
        }
        addr = find_symbol(info, base_addr, dyn_count, symbol->symbol_name, dynsym, max_syms, dynstr, dynstr_len);
        if (addr != NULL) symbol->symbol_sym = addr;
        if (symbol->symbol_plt != NULL && symbol->symbol_sym != NULL && (ElfW(Addr) *)*symbol->symbol_plt != symbol->symbol_sym) return 1;
    }
    return 0;
}

static bool is_plt_hooked(const char *name) {
    Symbol symbol;
    memset(&symbol, 0, sizeof(symbol));
    symbol.symbol_name = name;
    return dl_iterate_phdr(callback, &symbol) != 0;
}

int check_plt_hook(void) {
    static const char *symbols[] = {
        "open", "openat", "dup2", "fcntl", "fstatat", "readlinkat",
        "stat", "lstat", "access", "read", "close", "ioctl",
    };
    for (size_t i = 0; i < sizeof(symbols) / sizeof(symbols[0]); ++i) {
        if (is_plt_hooked(symbols[i])) return 1;
    }
    return 0;
}
