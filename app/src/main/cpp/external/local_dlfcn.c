#include "local_dlfcn.h"
#include "my_syscall.h"

#include <elf.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifdef __LP64__
#define Elf_Ehdr Elf64_Ehdr
#define Elf_Shdr Elf64_Shdr
#define Elf_Sym  Elf64_Sym
#define EXPECTED_ELF_CLASS ELFCLASS64
#else
#define Elf_Ehdr Elf32_Ehdr
#define Elf_Shdr Elf32_Shdr
#define Elf_Sym  Elf32_Sym
#define EXPECTED_ELF_CLASS ELFCLASS32
#endif

static int range_valid(size_t offset, size_t len, size_t total) {
    return offset <= total && len <= total - offset;
}

void *local_dlopen(const char *lib_path) {
    if (!lib_path) {
        return NULL;
    }
    long fd = syscall_invoke(__NR_openat, AT_FDCWD, (long)lib_path, O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) {
        return NULL;
    }
    long end = syscall_invoke(__NR_lseek, fd, 0, SEEK_END, 0, 0, 0);
    if (end <= (long)sizeof(Elf_Ehdr)) {
        syscall_invoke(__NR_close, fd, 0, 0, 0, 0, 0);
        return NULL;
    }
    size_t size = (size_t)end;
    Elf_Ehdr *elf = (Elf_Ehdr *)mmap(NULL, size, PROT_READ, MAP_PRIVATE, (int)fd, 0);
    syscall_invoke(__NR_close, fd, 0, 0, 0, 0, 0);
    if (elf == MAP_FAILED) {
        return NULL;
    }

    if (memcmp(elf->e_ident, ELFMAG, SELFMAG) != 0 || elf->e_ident[EI_CLASS] != EXPECTED_ELF_CLASS || elf->e_shentsize < sizeof(Elf_Shdr) || elf->e_shnum == 0) {
        munmap(elf, size);
        return NULL;
    }

    size_t sh_table_size = (size_t)elf->e_shnum * (size_t)elf->e_shentsize;
    if (!range_valid((size_t)elf->e_shoff, sh_table_size, size)) {
        munmap(elf, size);
        return NULL;
    }

    struct local_dlfcn_handle *handle = (struct local_dlfcn_handle *)calloc(1, sizeof(struct local_dlfcn_handle));
    if (!handle) {
        munmap(elf, size);
        return NULL;
    }

    /* Transfer mmap ownership to handle so cleanup never double-unmaps */
    handle->elf = (char *)elf;
    handle->size = size;

    const char *sh_base = handle->elf + elf->e_shoff;
    const Elf_Shdr *dynsym_sh = NULL;

    for (uint16_t k = 0; k < elf->e_shnum; k++) {
        const Elf_Shdr *sh = (const Elf_Shdr *)(sh_base + (size_t)k * elf->e_shentsize);
        if (sh->sh_type == SHT_DYNSYM) {
            if (dynsym_sh != NULL) {
                goto fail;
            }
            dynsym_sh = sh;
        }
    }

    if (!dynsym_sh || dynsym_sh->sh_size == 0 || !range_valid((size_t)dynsym_sh->sh_offset, (size_t)dynsym_sh->sh_size, size)) {
        goto fail;
    }

    /* Per ELF specification, SHT_DYNSYM.sh_link points to its associated .dynstr */
    if (dynsym_sh->sh_link >= elf->e_shnum) {
        goto fail;
    }
    const Elf_Shdr *dynstr_sh = (const Elf_Shdr *)(sh_base + (size_t)dynsym_sh->sh_link * elf->e_shentsize);
    if (dynstr_sh->sh_type != SHT_STRTAB || dynstr_sh->sh_size == 0 || !range_valid((size_t)dynstr_sh->sh_offset, (size_t)dynstr_sh->sh_size, size)) {
        goto fail;
    }

    handle->dynsym = (char *)malloc((size_t)dynsym_sh->sh_size);
    if (!handle->dynsym) {
        goto fail;
    }
    memcpy(handle->dynsym, handle->elf + dynsym_sh->sh_offset, (size_t)dynsym_sh->sh_size);
    handle->nsyms = (int)(dynsym_sh->sh_size / sizeof(Elf_Sym));

    /* Allocate +1 byte to guarantee NUL termination even on malformed strtab */
    handle->dynstr = (char *)malloc((size_t)dynstr_sh->sh_size + 1);
    if (!handle->dynstr) {
        goto fail;
    }
    memcpy(handle->dynstr, handle->elf + dynstr_sh->sh_offset, (size_t)dynstr_sh->sh_size);
    handle->dynstr[dynstr_sh->sh_size] = '\0';

    return handle;

fail:
    local_dlclose(handle);
    return NULL;
}

off_t local_dlsym(void *handle, const char *sym_name) {
    if (!handle || !sym_name) {
        return -1;
    }
    struct local_dlfcn_handle *h = (struct local_dlfcn_handle *)handle;
    if (!h->dynsym || !h->dynstr || !h->elf) {
        return -1;
    }

    const Elf_Ehdr *elf = (const Elf_Ehdr *)h->elf;
    const char *sh_base = h->elf + elf->e_shoff;

    /* Recover dynstr size from sh_link for bounds checking st_name */
    size_t dynstr_size = 0;
    for (uint16_t k = 0; k < elf->e_shnum; k++) {
        const Elf_Shdr *sh = (const Elf_Shdr *)(sh_base + (size_t)k * elf->e_shentsize);
        if (sh->sh_type == SHT_DYNSYM && sh->sh_link < elf->e_shnum) {
            const Elf_Shdr *str_sh = (const Elf_Shdr *)(sh_base + (size_t)sh->sh_link * elf->e_shentsize);
            dynstr_size = (size_t)str_sh->sh_size;
            break;
        }
    }

    const Elf_Sym *sym = (const Elf_Sym *)h->dynsym;
    const char *strings = h->dynstr;
    uint16_t dynsym_sh_ndx = 0;
    off_t dynsym_st_value = 0;
    int found_sym = 0;

    for (int i = 0; i < h->nsyms; ++sym, ++i) {
        if (sym->st_name == 0 || sym->st_name >= dynstr_size) continue;
        if (strcmp(strings + sym->st_name, sym_name) == 0) {
            dynsym_st_value = (off_t)sym->st_value;
            dynsym_sh_ndx = sym->st_shndx;
            found_sym = 1;
            break;
        }
    }
    if (!found_sym) {
        return -1;
    }
    if (dynsym_sh_ndx == SHN_UNDEF || dynsym_sh_ndx >= elf->e_shnum) {
        return -1;
    }
    const Elf_Shdr *sh = (const Elf_Shdr *)(sh_base + (size_t)dynsym_sh_ndx * elf->e_shentsize);
    if ((uint64_t)dynsym_st_value < (uint64_t)sh->sh_addr) {
        return -1;
    }
    return (off_t)(sh->sh_offset + ((uint64_t)dynsym_st_value - sh->sh_addr));
}

void local_dlclose(void *handle) {
    if (handle) {
        struct local_dlfcn_handle *h = (struct local_dlfcn_handle *)handle;
        if (h->dynstr) free(h->dynstr);
        if (h->dynsym) free(h->dynsym);
        if (h->elf && h->elf != MAP_FAILED) {
            munmap(h->elf, h->size);
            h->elf = NULL;
        }
        free(handle);
    }
}