#include <sys/mman.h>
#include <pthread.h>
#include <string.h>
#include <errno.h>
#include <libkern/OSCacheControl.h>
#include <stdint.h>
void* esc_alloc_exec(const unsigned char* code, int len, int* err) {
    void* p = mmap(NULL, 4096, PROT_READ|PROT_WRITE|PROT_EXEC, MAP_PRIVATE|MAP_ANON|MAP_JIT, -1, 0);
    if (p == MAP_FAILED) { if (err) *err = errno; return NULL; }
    pthread_jit_write_protect_np(0);
    memcpy(p, code, (size_t)len);
    pthread_jit_write_protect_np(1);
    sys_icache_invalidate(p, (size_t)len);
    if (err) *err = 0;
    return p;
}
int esc_free_exec(void* p) { return munmap(p, 4096); }
