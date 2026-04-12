CC = gcc
CFLAGS = -Wall -Wextra -g -Iinclude

INJECTOR_SRC = src/injector/main.c src/injector/supervisor.c src/injector/memfd_utils.c
LOADER_SRC = src/loader/ifunc_stager.c src/loader/executor.c src/loader/crypto.c

# Crypto and payload paths
CRYPTO_TOOL = tools/crypto.py
RAW_SHELLCODE = payload.bin
ENCRYPTED_SHELLCODE_HEADER = src/loader/shellcode.h

all: build_dir build/injector

build_dir:
	mkdir -p build

# 1. Generate the encrypted shellcode header first
$(ENCRYPTED_SHELLCODE_HEADER): $(RAW_SHELLCODE) $(CRYPTO_TOOL)
	@echo "[*] Encrypting shellcode..."
	python3 $(CRYPTO_TOOL) $(RAW_SHELLCODE) $(ENCRYPTED_SHELLCODE_HEADER)

# 2. Compile the loader, ensuring the generated shellcode header exists
build/loader.so: $(LOADER_SRC) $(ENCRYPTED_SHELLCODE_HEADER)
	@echo "[*] Compiling loader.so..."
	$(CC) -shared -fPIC -nostartfiles -Iinclude $(LOADER_SRC) -o $@

# 3. Convert the compiled loader.so to a C header
build/loader.h: build/loader.so
	@echo "[*] Generating loader.h..."
	cd build && xxd -i loader.so > loader.h

# 4. Compile the final injector executable
build/injector: $(INJECTOR_SRC) build/loader.h
	@echo "[*] Compiling injector..."
	$(CC) $(CFLAGS) $(INJECTOR_SRC) -o $@

clean:
	@echo "[*] Cleaning build artifacts..."
	rm -rf build $(ENCRYPTED_SHELLCODE_HEADER)