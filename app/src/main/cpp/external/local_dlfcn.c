#include "local_dlfcn.h"

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <elf.h>

#ifdef __LP64__
#define Elf_Ehdr Elf64_Ehdr
#define Elf_Shdr Elf64_Shdr
#define Elf_Sym  Elf64_Sym
#else
#define Elf_Ehdr Elf32_Ehdr
#define Elf_Shdr Elf32_Shdr
#define Elf_Sym  Elf32_Sym
#endif

void *local_dlopen(const char* lib_path){
    int fd = open(lib_path, O_RDONLY);
    if (fd < 0) {
        return NULL;
    }
    off_t end = lseek(fd, 0, SEEK_END);
    if (end <= 0) {
        close(fd);
        return NULL;
    }
    size_t size = (size_t)end;
    Elf_Ehdr *elf = (Elf_Ehdr *) mmap(0, size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    fd = -1;
    if (elf == MAP_FAILED) {
        return NULL;
    }
    char* shoff = ((char *) elf) + elf->e_shoff;
    struct local_dlfcn_handle* handle = (struct local_dlfcn_handle *) calloc(1,sizeof(struct local_dlfcn_handle));
    if (!handle) {
        goto tail;
    }
    handle->elf = (char *)elf;
    handle->size = size;
    for (int k = 0; k < elf->e_shnum; k++, shoff += elf->e_shentsize) {
        Elf_Shdr *sh = (Elf_Shdr *) shoff;
        switch (sh->sh_type) {
            case SHT_DYNSYM:
                if (handle->dynsym){
                    goto tail;
                }
                handle->dynsym = malloc(sh->sh_size);
                if (!handle->dynsym) {
                    goto tail;
                }
                memcpy(handle->dynsym, ((char *) elf) + sh->sh_offset, sh->sh_size);
                handle->nsyms = (sh->sh_size / sizeof(Elf_Sym));
                break;

            case SHT_STRTAB:
                if (handle->dynstr) break;
                handle->dynstr = malloc(sh->sh_size);
                if (!handle->dynstr) {
                    goto tail;
                }
                memcpy(handle->dynstr, ((char *) elf) + sh->sh_offset, sh->sh_size);
                break;
        }
    }
    return handle;
    tail:
    if (fd >= 0) close(fd);
    if (elf != MAP_FAILED) {
        munmap(elf, size);
    }
    local_dlclose(handle);
    return NULL;
}

off_t local_dlsym(void *handle,const char *sym_name){
    struct local_dlfcn_handle* h = (struct local_dlfcn_handle*)handle;
    if (!h->dynsym || !h->dynstr) {
        return -1;
    }
    Elf_Sym *sym = (Elf_Sym *) h->dynsym;
    char *strings = h->dynstr;
    int dynsym_sh_ndx = 0;
    off_t dynsym_st_value = 0;
    int found_sym = 0;
    for(int i = 0; i < h->nsyms;sym++,i++){
        if (sym->st_name == 0) continue;
        if (strcmp(strings + sym->st_name, sym_name) == 0) {
            dynsym_st_value = sym->st_value;
            dynsym_sh_ndx = sym->st_shndx;
            found_sym = 1;
            break;
        }
    }
    if(!found_sym){
        return -1;
    }
    Elf_Ehdr *elf = (Elf_Ehdr *)h->elf;
    if (dynsym_sh_ndx <= 0 || dynsym_sh_ndx >= elf->e_shnum) {
        return -1;
    }
    char* shoff = ((char *) elf) + elf->e_shoff + (size_t)dynsym_sh_ndx * elf->e_shentsize;
    Elf_Shdr *sh = (Elf_Shdr *) shoff;
    return sh->sh_offset + dynsym_st_value - sh->sh_addr;
}

void local_dlclose(void *handle){
    if(handle){
        struct local_dlfcn_handle *h = (struct local_dlfcn_handle *) handle;
        if(h->dynstr) free(h->dynstr);
        if(h->dynsym) free(h->dynsym);
        if (h->elf != MAP_FAILED) {
            munmap(h->elf, h->size);
        }
        free(handle);
    }
}