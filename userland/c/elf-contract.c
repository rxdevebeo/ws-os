/* Linked as ET_EXEC and as static PIE without a C runtime. */
#include <stddef.h>

enum { PAGE = 4096 };

static volatile unsigned char data[2 * PAGE + 3] = {
    [0] = 0x11,
    [PAGE - 1] = 0x22,
    [PAGE] = 0x33,
    [2 * PAGE + 2] = 0x44,
};
static volatile unsigned char bss[2 * PAGE + 37];
/* Volatile pointers force the PIE to load the values written by RELATIVE. */
static volatile unsigned char *volatile relocated_data = &data[PAGE];
static volatile unsigned char *volatile relocated_bss = &bss[PAGE];

static long syscall3(long number, long arg1, long arg2, long arg3) {
    long result;
    __asm__ volatile("syscall" : "=a"(result)
                     : "0"(number), "D"(arg1), "S"(arg2), "d"(arg3)
                     : "rcx", "r11", "memory");
    return result;
}

__attribute__((noreturn))
static void finish(const char *message, size_t length, int status) {
    syscall3(1, 1, (long)message, (long)length);
    syscall3(60, status, 0, 0);
    __builtin_unreachable();
}

#define FINISH(message, status) finish(message, sizeof(message) - 1, status)

__attribute__((force_align_arg_pointer, noreturn))
void _start(void) {
    if (data[0] != 0x11 || data[PAGE - 1] != 0x22 ||
        data[PAGE] != 0x33 || data[sizeof(data) - 1] != 0x44)
        FINISH("FAIL ELF: initialized segment bytes\n", 1);
    for (size_t i = 0; i < sizeof(bss); ++i) {
        if (bss[i] != 0)
            FINISH("FAIL ELF: BSS was not zeroed\n", 2);
    }
    if (relocated_data != &data[PAGE] || relocated_bss != &bss[PAGE])
        FINISH("FAIL ELF: relocated pointer values\n", 3);
    *relocated_data ^= 0xff;
    *relocated_bss = *relocated_data;
    if (data[PAGE] != 0xcc || bss[PAGE] != 0xcc || data[PAGE - 1] != 0x22)
        FINISH("FAIL ELF: relocated pointer writes\n", 4);
    FINISH("ELF load segments, BSS and pointers ok\n", 0);
}
