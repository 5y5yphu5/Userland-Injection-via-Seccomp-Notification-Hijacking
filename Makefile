# Makefile

CC = gcc
CFLAGS = -Wall -Wextra -O2
BUILD_DIR = build
INJ_DIR = src/injector
LDR_DIR = src/loader
TOOLS_DIR = tools

INJ_SRCS = $(INJ_DIR)/main.c $(INJ_DIR)/supervisor.c $(INJ_DIR)/memfd_utils.c
LDR_SRCS = $(LDR_DIR)/ifunc_stager.c $(LDR_DIR)/crypto.c $(LDR_DIR)/executor.c

all: prep loader injector

prep:
	@echo "[*] Creating build directory and generating mock shellcode..."
	mkdir -p $(BUILD_DIR)
	@# Generate a safe mock payload (NOP sled + RET) for initial testing
	echo -ne "\x90\x90\x90\x90\xc3" > $(BUILD_DIR)/raw_shellcode.bin
	python3 $(TOOLS_DIR)/encrypt_shellcode.py $(BUILD_DIR)/raw_shellcode.bin $(BUILD_DIR)/encrypted_shellcode.h

loader: prep
	@echo "[*] Compiling freestanding loader payload..."
	$(CC) -shared -fPIC -nostartfiles $(LDR_SRCS) -o $(BUILD_DIR)/loader.so
	@echo "[*] Converting loader.so to C header..."
	xxd -i $(BUILD_DIR)/loader.so > $(BUILD_DIR)/loader_hex.h

injector: loader
	@echo "[*] Compiling Seccomp supervisor injector..."
	$(CC) $(CFLAGS) $(INJ_SRCS) -o $(BUILD_DIR)/injector

clean:
	@echo "[*] Cleaning build artifacts..."
	rm -rf $(BUILD_DIR)

.PHONY: all prep loader injector clean