#include <stdint.h>
#include <string.h>
#include <stdbool.h>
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
    while (*name) {
        h += (h << 5) + *name++;
    }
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

static ElfW(Dyn) *find_dyn_tag(ElfW(Dyn) *dyn, ElfW(Sxword) tag) {
    while (dyn->d_tag != DT_NULL) {
        if (dyn->d_tag == tag) {
            return dyn;
        }
        ++dyn;
    }
    return NULL;
}

static bool is_global(ElfW(Sym) *sym) {
    unsigned char stb = ELF_ST_BIND(sym->st_info);
    return (stb == STB_GLOBAL || stb == STB_WEAK) && sym->st_shndx != SHN_UNDEF;
}

static ElfW(Addr) *find_symbol(struct dl_phdr_info *info, ElfW(Dyn) *base_addr, const char *symbol,
                               ElfW(Sym) *dynsym, char *dynstr) {
    ElfW(Dyn) *dyn = find_dyn_tag(base_addr, DT_GNU_HASH);
    if (dyn != NULL) {
        ElfW(Word) *dt_gnu_hash = (ElfW(Word) *) (info->dlpi_addr + dyn->d_un.d_ptr);
        size_t gnu_nbucket_ = dt_gnu_hash[0];
        uint32_t gnu_maskwords_ = dt_gnu_hash[2];
        uint32_t gnu_shift2_ = dt_gnu_hash[3];
        ElfW(Addr) *gnu_bloom_filter_ = (ElfW(Addr) *) (dt_gnu_hash + 4);
        uint32_t *gnu_bucket_ = (uint32_t *) (gnu_bloom_filter_ + gnu_maskwords_);
        uint32_t *gnu_chain_ = gnu_bucket_ + gnu_nbucket_ - dt_gnu_hash[1];

        --gnu_maskwords_;

        uint32_t hash = gnu_hash((uint8_t *) symbol);
        uint32_t h2 = hash >> gnu_shift2_;

        uint32_t bloom_mask_bits = sizeof(ElfW(Addr)) * 8;
        uint32_t word_num = (hash / bloom_mask_bits) & gnu_maskwords_;
        ElfW(Addr) bloom_word = gnu_bloom_filter_[word_num];

        if ((1 & (bloom_word >> (hash % bloom_mask_bits)) &
             (bloom_word >> (h2 % bloom_mask_bits))) == 0) {
            return NULL;
        }

        uint32_t n = gnu_bucket_[hash % gnu_nbucket_];
        if (n == 0) {
            return NULL;
        }

        do {
            ElfW(Sym) *sym = dynsym + n;
            if (((gnu_chain_[n] ^ hash) >> 1) == 0
                && is_global(sym)
                && strcmp(dynstr + sym->st_name, symbol) == 0) {
                return (ElfW(Addr) *) (info->dlpi_addr + sym->st_value);
            }
        } while ((gnu_chain_[n++] & 1) == 0);

        return NULL;
    }

    dyn = find_dyn_tag(base_addr, DT_HASH);
    if (dyn != NULL) {
        ElfW(Word) *dt_hash = (ElfW(Word) *) (info->dlpi_addr + dyn->d_un.d_ptr);
        size_t nbucket_ = dt_hash[0];
        uint32_t *bucket_ = dt_hash + 2;
        uint32_t *chain_ = bucket_ + nbucket_;

        uint32_t hash = elf_hash((uint8_t *) symbol);
        for (uint32_t n = bucket_[hash % nbucket_]; n != 0; n = chain_[n]) {
            ElfW(Sym) *sym = dynsym + n;
            if (is_global(sym) && strcmp(dynstr + sym->st_name, symbol) == 0) {
                return (ElfW(Addr) *) (info->dlpi_addr + sym->st_value);
            }
        }
    }

    return NULL;
}

#if defined(__LP64__)
#define Elf_Rela ElfW(Rela)
#define ELF_R_SYM ELF64_R_SYM
#else
#define Elf_Rela ElfW(Rel)
#define ELF_R_SYM ELF32_R_SYM
#endif

static ElfW(Addr) *find_plt(struct dl_phdr_info *info, ElfW(Dyn) *base_addr, const char *symbol,
                            ElfW(Sym) *dynsym, char *dynstr) {
    ElfW(Dyn) *dyn = find_dyn_tag(base_addr, DT_JMPREL);
    if (dyn == NULL) {
        return NULL;
    }
    Elf_Rela *dynplt = (Elf_Rela *) (info->dlpi_addr + dyn->d_un.d_ptr);

    dyn = find_dyn_tag(base_addr, DT_PLTRELSZ);
    if (dyn == NULL) {
        return NULL;
    }
    size_t count = dyn->d_un.d_val / sizeof(Elf_Rela);

    for (size_t i = 0; i < count; ++i) {
        Elf_Rela *plt = dynplt + i;
        size_t idx = ELF_R_SYM(plt->r_info);
        idx = dynsym[idx].st_name;
        if (strcmp(dynstr + idx, symbol) == 0) {
            return (ElfW(Addr) *) (info->dlpi_addr + plt->r_offset);
        }
    }

    return NULL;
}

static bool is_so(const char *str) {
    if (str == NULL) {
        return false;
    }
    const char *dot = strrchr(str, '.');
    return dot != NULL
           && *++dot == 's'
           && *++dot == 'o'
           && (*++dot == '\0' || *dot == '\r' || *dot == '\n');
}

static int callback(struct dl_phdr_info *info, size_t size, void *data) {
    (void) size;
    if (!is_so(info->dlpi_name)) {
        return 0;
    }
    Symbol *symbol = (Symbol *) data;
    for (ElfW(Half) phdr_idx = 0; phdr_idx < info->dlpi_phnum; ++phdr_idx) {
        ElfW(Phdr) phdr = info->dlpi_phdr[phdr_idx];
        if (phdr.p_type != PT_DYNAMIC) {
            continue;
        }
        ElfW(Dyn) *base_addr = (ElfW(Dyn) *) (info->dlpi_addr + phdr.p_vaddr);
        ElfW(Dyn) *dyn = find_dyn_tag(base_addr, DT_SYMTAB);
        ElfW(Sym) *dynsym = (ElfW(Sym) *) (info->dlpi_addr + dyn->d_un.d_ptr);
        dyn = find_dyn_tag(base_addr, DT_STRTAB);
        char *dynstr = (char *) (info->dlpi_addr + dyn->d_un.d_ptr);

        ElfW(Addr) *addr = find_plt(info, base_addr, symbol->symbol_name, dynsym, dynstr);
        if (addr != NULL) {
            if (symbol->symbol_plt != NULL && *addr != *symbol->symbol_plt) {
                return 1;
            }
            symbol->symbol_plt = addr;
        }
        addr = find_symbol(info, base_addr, symbol->symbol_name, dynsym, dynstr);
        if (addr != NULL) {
            symbol->symbol_sym = addr;
        }
        if (symbol->symbol_plt != NULL && symbol->symbol_sym != NULL
            && (ElfW(Addr) *) *symbol->symbol_plt != symbol->symbol_sym) {
            return 1;
        }
    }
    return 0;
}

static bool is_plt_hooked(const char *name) {
    Symbol symbol;
    memset(&symbol, 0, sizeof(Symbol));
    symbol.symbol_name = name;
    return dl_iterate_phdr(callback, &symbol) != 0;
}

int check_plt_hook(void) {
    static const char *symbols[] = {
        "open", "openat", "dup2", "fcntl", "fstatat", "readlinkat",
    };
    int hooked = 0;
    for (size_t i = 0; i < sizeof(symbols) / sizeof(symbols[0]); ++i) {
        if (is_plt_hooked(symbols[i])) {
            hooked = 1;
        }
    }
    return hooked;
}