# Userland Injection via Seccomp Notification Hijacking

This repository contains a Proof of Concept (PoC) for a Linux userland process injection technique leveraging Seccomp Notifications (`SECCOMP_RET_USER_NOTIF`) and file descriptor injection (`SECCOMP_IOCTL_NOTIF_ADDFD`). 

This implementation is based on the technique detailed in the Outflank blog post: [Linux Process Injection via Seccomp Notifier](https://www.outflank.nl/blog/2025/12/09/seccomp-notify-injection/).

## 💡 How It Works

Instead of relying on classic `ptrace` or `LD_PRELOAD` mechanics, this technique abuses the Linux seccomp notification API to hijack the dynamic linking process of a legitimate binary.

1. **Seccomp Setup**: The `injector` creates a socket pair and forks. The child process applies a strict seccomp filter that intercepts file open syscalls (`openat`, `openat2`) and yields them to userspace. It then sends the seccomp notification file descriptor to the parent and `execve`'s the target application.
2. **Supervisor Loop**: The parent process acts as a supervisor, monitoring the child's blocked syscalls via the notification FD. 
3. **File Descriptor Hijacking**: When the target process attempts to open a specific library during its dynamic linking phase (e.g., `libc.so.6` as defined in `include/config.h`), the supervisor intercepts the request. Instead of allowing the normal open operation, the supervisor uses `SECCOMP_IOCTL_NOTIF_ADDFD` to install a file descriptor pointing to an anonymous, memory-backed file (`memfd`) containing our malicious `loader.so`. 
4. **Early Code Execution (IFUNC Stager)**: The target process unknowingly maps the malicious shared object into memory. To achieve execution before the target's `main()` function is even reached, the `loader.so` uses an indirect function (`ifunc`) resolver. When the dynamic linker processes the ELF relocations, it triggers the `ifunc` resolver, which in turn maps, decrypts (via RC4), and executes the embedded shellcode.

## 📂 Project Structure

* `src/injector/`: The main executable that acts as the supervisor. It forks the target, establishes the seccomp filter, and injects the `memfd` upon catching the target library `openat` syscall.
* `src/loader/`: The malicious shared object (`loader.so`) injected into the target. It contains the RC4 decryption routine, an in-memory executor, and the `ifunc` stager.
* `include/`: Configuration headers defining the target library (`config.h`), seccomp definitions, and raw syscall wrappers.
* `tools/crypto.py`: A Python script that encrypts the raw shellcode (`payload.bin`) using RC4 and generates a C header (`shellcode.h`) for the loader.
* `Makefile`: Automates the generation of the encrypted shellcode, compilation of the loader, conversion of the loader to a C array (`loader.h`), and final compilation of the injector.

## 🛠️ Prerequisites

* **Linux Kernel >= 5.9**: Required for the `SECCOMP_IOCTL_NOTIF_ADDFD` feature.
* `gcc` and `make`
* `python3` (for payload encryption)
* `xxd` (for converting the loader binary to a header)

## 🚀 Build Instructions

1. **Prepare your shellcode**: Generate your raw shellcode and save it as `payload.bin` in the root of the project. A simple `execve("/bin/sh")` or message printing shellcode works well for testing.
   ```bash
   # Example: Simple shellcode that prints "pwned"
   echo -ne "\x48\x31\xC0\x48\x31\xFF\x48\x31\xD2\xB0\x01\x40\xB7\x01\x48\xBB\x70\x77\x6E\x65\x64\x0A\x00\x00\x53\x48\x89\xE6\xB2\x06\x0F\x05\x48\x31\xC0\xB0\x3C\x48\x31\xFF\x0F\x05" > payload.bin
   ```

2. **Compile the Project:**: Run `make` to execute the build chain.

    ```bash
    make
    ```
This will:

* Encrypt payload.bin to `src/loader/shellcode.h`.
* Compile `loader.so`.
* Convert `loader.so` to a header file (`build/loader.h`).
* Compile the final injector binary.

## 🎯 Usage

Run the injector, providing the path to the target binary you wish to launch and inject into:

    ```bash
    ./build/injector /usr/bin/ls
    ```

The injector will start `/usr/bin/ls` under the seccomp filter, intercept its attempt to load `libc.so.6`, and feed it the malicious loader instead.

## ⚙️ Configuration

You can change the target library being intercepted and the masqueraded name of the memfd by editing `include/config.h`:

```c
#define MASQUERADE_FD_NAME "memfd:pulseaudio"
#define TARGET_LIBRARY_NAME "libc.so.6"
#define TARGET_LIBRARY_PATH "/lib/x86_64-linux-gnu/libc.so.6"
```

## 📚 References & Credits

[Linux Process Injection via Seccomp Notifier - Outflank Blog](https://www.outflank.nl/blog/2025/12/09/seccomp-notify-injection/).

[Linux `seccomp_user_notif`](https://man7.org/linux/man-pages/man2/seccomp_unotify.2.html)

