/*
 * Minimal PID 1 for the local QEMU Linux verification only.
 * Boots an Alpine x86 kernel with this initramfs, runs samp03svr, waits for
 * the plugin log, reads the validator's live bytes through /proc/<pid>/mem,
 * prints a verdict to ttyS0, and powers off the VM.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

static void say(const char *s)
{
    write(1, s, strlen(s));
}

static int contains(const char *haystack, size_t haystack_len, const char *needle)
{
    size_t needle_len = strlen(needle);
    size_t i;
    for (i = 0; i + needle_len <= haystack_len; ++i) {
        if (memcmp(haystack + i, needle, needle_len) == 0) {
            return 1;
        }
    }
    return 0;
}

int main(void)
{
    pid_t pid;
    int i;
    unsigned char bytes[16];
    char path[64];
    char hex[512];
    int patched = 0;
    int server_status = 0;
    int server_exited = 0;

    say("[TESTINIT] booted\n");
    mkdir("/proc", 0555);
    mkdir("/dev", 0755);
    mkdir("/sys", 0555);
    mount("proc", "/proc", "proc", 0, "");
    mount("devtmpfs", "/dev", "devtmpfs", 0, "");
    mount("sysfs", "/sys", "sysfs", 0, "");
    chdir("/samp");

    pid = fork();
    if (pid == 0) {
        char *const argv[] = {"samp03svr", NULL};
        char *const envp[] = {"LD_LIBRARY_PATH=/lib", "PATH=/", NULL};
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        execve("/samp/samp03svr", argv, envp);
        perror("execve samp03svr");
        _exit(111);
    }
    if (pid < 0) {
        perror("fork");
        goto done;
    }
    /* PTRACE_TRACEME stops the child with SIGTRAP at the exec. */
    if (waitpid(pid, &server_status, 0) == pid && WIFSTOPPED(server_status)) {
        ptrace(PTRACE_CONT, pid, NULL, NULL);
    }

    for (i = 0; i < 120; ++i) {
        int fd;
        char buf[16384];
        ssize_t n;

        usleep(250000);
        fd = open("/samp/server_log.txt", O_RDONLY);
        if (fd >= 0) {
            n = read(fd, buf, sizeof(buf));
            close(fd);
            if (n > 0 && contains(buf, (size_t)n, "nickname hook installed")) {
                say("[TESTINIT] saw hook-installed log\n");
                break;
            }
        }
        {
            pid_t waited = waitpid(pid, &server_status, WNOHANG);
            if (waited == pid) {
                if (WIFSTOPPED(server_status)) {
                    struct user_regs_struct regs;
                    ptrace(PTRACE_GETREGS, pid, NULL, &regs);
                    snprintf(hex, sizeof(hex),
                             "[TESTINIT] server stopped: sig=%d eip=0x%08lx eax=0x%08lx "
                             "ebx=0x%08lx ecx=0x%08lx edx=0x%08lx esp=0x%08lx ebp=0x%08lx\n",
                             WSTOPSIG(server_status), (unsigned long)regs.eip,
                             (unsigned long)regs.eax, (unsigned long)regs.ebx,
                             (unsigned long)regs.ecx, (unsigned long)regs.edx,
                             (unsigned long)regs.esp, (unsigned long)regs.ebp);
                    say(hex);
                    break;
                }
                server_exited = 1;
                snprintf(hex, sizeof(hex), "[TESTINIT] server exited early: status=0x%x\n",
                         server_status);
                say(hex);
                break;
            }
        }
    }

    {
        int fd = open("/samp/server_log.txt", O_RDONLY);
        char buf[16384];
        ssize_t n;
        if (fd >= 0) {
            n = read(fd, buf, sizeof(buf));
            close(fd);
            if (n > 0) {
                say("----- server_log.txt -----\n");
                write(1, buf, (size_t)n);
                say("\n----- end server_log.txt -----\n");
            }
        }
    }
    if (server_exited) {
        snprintf(hex, sizeof(hex), "[TESTINIT] SERVER_EXIT=%d\n", server_status);
        say(hex);
    }

    snprintf(path, sizeof(path), "/proc/%d/mem", (int)pid);
    {
        int fd = open(path, O_RDONLY);
        ssize_t n = -1;
        if (fd >= 0) {
            n = pread(fd, bytes, sizeof(bytes), (off_t)0x080d5b30u);
            close(fd);
        }
        if (n >= 10) {
            int j;
            patched = (bytes[0] == 0xe9);
            for (j = 0; j < 10; ++j) {
                snprintf(hex + j * 3, 4, "%02x ", bytes[j]);
            }
            hex[30] = '\n';
            hex[31] = 0;
            say(hex);
            snprintf(hex, sizeof(hex), "[TESTINIT] VALIDATOR_PATCHED=%d\n", patched);
            say(hex);
        } else {
            say("[TESTINIT] could not read validator bytes\n");
        }
    }

    if (!server_exited) {
        ptrace(PTRACE_KILL, pid, NULL, NULL);
        waitpid(pid, NULL, 0);
    }

done:
    say("[TESTINIT] poweroff\n");
    fflush(NULL);
    sync();
    reboot(RB_POWER_OFF);
    for (;;) {
        pause();
    }
}
