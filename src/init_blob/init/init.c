#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <sys/syscall.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#if __FreeBSD__
#include <kenv.h>
#include <libutil.h>
#include <sys/param.h>
#else
#include <sys/statfs.h>
#endif
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>

#include <grp.h>

#if __linux__
#include <linux/reboot.h>
#include <sys/signalfd.h>
#include <linux/vm_sockets.h>
#include <sys/reboot.h>
#endif

#include "dhcp.h"
#include "jsmn.h"

#ifdef SEV
#include "tee/snp_attest.h"
#endif

#define KRUN_EXIT_CODE_IOCTL 0x7602
#define KRUN_WORKLOAD_RAN_IOCTL 0x7603

#define KRUN_MAGIC "KRUN"
#define KRUN_FOOTER_LEN 12
#define CMDLINE_SECRET_PATH "/sfs/secrets/coco/cmdline"
#define CONFIG_FILE_PATH "/.krun_config.json"
#define MAX_PASS_SIZE 512
#define MAX_TOKENS 16384

static int jsoneq(const char *, jsmntok_t *, const char *);

#ifdef SEV
static char *sev_get_luks_passphrase(int *);
static char *snp_get_luks_passphrase(char *, char *, char *, int *);
#endif

char DEFAULT_KRUN_INIT[] = "/bin/sh";

#if __FreeBSD__
static char *get_kenv(const char *name)
{
    static char kenv_value[KENV_MVALLEN + 1];
    if (kenv(KENV_GET, name, kenv_value, KENV_MVALLEN + 1) < 0) {
        return NULL;
    }
    return kenv_value;
}

#define getenv get_kenv

#define _PATH_CONSOLE "/dev/console"
#define _PATH_DEVNULL "/dev/null"
#define _PATH_INITLOG "/init.log"
/*
 * Start a session and allocate a controlling terminal.
 * Only called by children of init after forking.
 */
static void open_console(void)
{
    int fd;

    /*
     * Try to open /dev/console.  Open the device with O_NONBLOCK to
     * prevent potential blocking on a carrier.
     */
    revoke(_PATH_CONSOLE);
    if ((fd = open(_PATH_CONSOLE, O_RDWR | O_NONBLOCK)) != -1) {
        (void)fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK);
        if (login_tty(fd) == 0)
            return;
        close(fd);
    }

    /* No luck.  Log output to file if possible. */
    if ((fd = open(_PATH_DEVNULL, O_RDWR)) == -1) {
        _exit(1);
    }
    if (fd != STDIN_FILENO) {
        dup2(fd, STDIN_FILENO);
        close(fd);
    }
    fd = open(_PATH_INITLOG, O_WRONLY | O_APPEND | O_CREAT, 0644);
    if (fd == -1)
        dup2(STDIN_FILENO, STDOUT_FILENO);
    else if (fd != STDOUT_FILENO) {
        dup2(fd, STDOUT_FILENO);
        close(fd);
    }
    dup2(STDOUT_FILENO, STDERR_FILENO);
}

#define KRUN_CONFIG_ISO_DEV "/dev/iso9660/KRUN_CONFIG"
#define ISO_CONFIG_FILE_PATH "/mnt/krun_config.json"

bool config_file_from_iso(const char **path)
{
    const char *iov_args[] = {"fstype", "cd9660", "fspath",
                              "/mnt",   "from",   KRUN_CONFIG_ISO_DEV};

    const int iovlen = sizeof(iov_args) / sizeof(iov_args[0]);
    struct iovec iov[iovlen];
    int i;

    struct stat st;
    // mkdir can fail with read-only fs error,
    // so we rather check if /mnt exists first
    if (stat("/mnt", &st) != 0) {
        if (errno != ENOENT) {
            perror("stat(/mnt)");
            exit(-1);
        }
        if (mkdir("/mnt", 0755) < 0) {
            perror("mkdir(/mnt)");
            exit(-1);
        }
    }

    for (i = 0; i < iovlen; i++) {
        iov[i].iov_base = (void *)iov_args[i];
        iov[i].iov_len = strlen(iov_args[i]) + 1;
    }

    if (nmount(iov, iovlen, MNT_RDONLY) < 0) {
        *path = NULL;
        return false;
    }
    *path = ISO_CONFIG_FILE_PATH;
    return true;
}

int unmount_config_iso()
{
    return unmount("/mnt", 0);
}
#endif

static void setgid_wrapper(const char *gid)
{
    char *endptr;
    errno = 0;
    unsigned long val = strtoul(gid, &endptr, 10);
    if (errno != 0 || *endptr != '\0' || val > (gid_t)-1) {
        printf("Can't parse GID\n");
        exit(125);
    }
    if (setgroups(0, NULL) != 0 || setgid((gid_t)val) != 0) {
        printf("Can't set GID\n");
        exit(125);
    }
}

static void setuid_wrapper(const char *uid)
{
    char *endptr;
    errno = 0;
    unsigned long val = strtoul(uid, &endptr, 10);
    if (errno != 0 || *endptr != '\0' || val > (uid_t)-1) {
        printf("Can't parse UID\n");
        exit(125);
    }
    if (setuid((uid_t)val) != 0) {
        printf("Can't set UID\n");
        exit(125);
    }
}

static void set_rlimits(const char *rlimits)
{
    unsigned long long int lim_id, lim_cur, lim_max;
    struct rlimit rlim;
    char *item = (char *)rlimits;

    while (1) {
        lim_id = lim_cur = lim_max = ULLONG_MAX;

        lim_id = strtoull(item, &item, 10);
        if (lim_id == ULLONG_MAX) {
            printf("Invalid rlimit ID\n");
            break;
        }

        item++;
        lim_cur = strtoull(item, &item, 10);
        item++;
        lim_max = strtoull(item, &item, 10);

        rlim.rlim_cur = lim_cur;
        rlim.rlim_max = lim_max;
        if (setrlimit(lim_id, &rlim) != 0) {
            printf("Error setting rlimit for ID=%lld\n", lim_id);
        }

        if (*item != '\0') {
            item++;
        } else {
            break;
        }
    }
}

#ifdef SEV
/*
 * The LUKS passphrase is obtained from a KBS attestation server, complete an
 * SNP attestation to get the passphrase.
 */
static char *get_luks_passphrase(int *pass_len)
{
    int fd, ret, num_tokens, wid_found, url_found, tee_found, tee_data_found;
    uint64_t dev_size, tc_size;
    char wid[256], url[256], *tc_json, *tok_start, *tok_end;
    char footer[KRUN_FOOTER_LEN], tee[256], tee_data[256], *return_str;
    jsmn_parser parser;
    jsmntok_t *tokens;
    size_t tok_size;

    return_str = NULL;

    /*
     * If a user registered the TEE config data disk with
     * krun_set_data_disk(), it would appear as /dev/vdb in the guest.
     * Mount this device and read the config.
     */
    if (mkdir("/dev", 0755) < 0 && errno != EEXIST) {
        perror("mkdir(/dev)");
        goto finish;
    }

    if (mount("devtmpfs", "/dev", "devtmpfs", MS_RELATIME, NULL) < 0 &&
        errno != EBUSY) {
        perror("mount(devtmpfs)");

        goto rmdir_dev;
    }

    fd = open("/dev/vda", O_RDONLY);
    if (fd < 0) {
        perror("open(/dev/vda)");

        goto umount_dev;
    }

    ret = ioctl(fd, BLKGETSIZE64, &dev_size);
    if (ret != 0) {
        perror("ioctl(BLKGETSIZE64)");

        goto close_dev;
    }

    if (lseek(fd, dev_size - KRUN_FOOTER_LEN, SEEK_SET) == -1) {
        perror("lseek(END - KRUN_FOOTER_LEN)");

        goto close_dev;
    }

    ret = read(fd, &footer[0], KRUN_FOOTER_LEN);
    if (ret != KRUN_FOOTER_LEN) {
        perror("read(KRUN_FOOTER_LEN)");

        goto close_dev;
    }

    if (memcmp(&footer[0], KRUN_MAGIC, 4) != 0) {
        printf("Couldn't find KRUN footer signature, falling back to SEV\n");
        return_str = sev_get_luks_passphrase(pass_len);

        goto close_dev;
    }

    tc_size = *(uint64_t *)&footer[4];

    if (lseek(fd, dev_size - tc_size - KRUN_FOOTER_LEN, SEEK_SET) == -1) {
        perror("lseek(END - tc_size - KRUN_FOOTER_LEN)");

        goto close_dev;
    }

    tc_json = malloc(tc_size + 1);
    if (tc_json == NULL) {
        perror("malloc(tc_size)");

        goto close_dev;
    }

    ret = read(fd, tc_json, tc_size);
    if (ret != tc_size) {
        perror("read(tc_size)");

        goto free_mem;
    }
    tc_json[tc_size] = '\0';

    /*
     * Parse the TEE config's workload_id and attestation_url field.
     */
    jsmn_init(&parser);

    tokens = (jsmntok_t *)malloc(sizeof(jsmntok_t) * MAX_TOKENS);
    if (tokens == NULL) {
        perror("malloc(jsmntok_t)");

        goto free_mem;
    }

    num_tokens =
        jsmn_parse(&parser, tc_json, strlen(tc_json), tokens, MAX_TOKENS);
    if (num_tokens < 0) {
        printf("Unable to allocate JSON tokens\n");

        goto free_mem;
    } else if (num_tokens < 1 || tokens[0].type != JSMN_OBJECT) {
        printf("Unable to find object in TEE configuration file\n");

        goto free_mem;
    }

    wid_found = url_found = tee_found = tee_data_found = 0;

    for (int i = 1; i < num_tokens - 1; ++i) {
        tok_start = tc_json + tokens[i + 1].start;
        tok_end = tc_json + tokens[i + 1].end;
        tok_size = tok_end - tok_start;
        if (!jsoneq(tc_json, &tokens[i], "workload_id")) {
            strncpy(wid, tok_start, tok_size);
            wid_found = 1;
        } else if (!jsoneq(tc_json, &tokens[i], "attestation_url")) {
            strncpy(url, tok_start, tok_size);
            url_found = 1;
        } else if (!jsoneq(tc_json, &tokens[i], "tee")) {
            strncpy(tee, tok_start, tok_size);
            tee_found = 1;
        } else if (!jsoneq(tc_json, &tokens[i], "tee_data")) {
            strncpy(tee_data, tok_start, tok_size);
            tee_data_found = 1;
        }
    }

    if (!wid_found) {
        printf("Unable to find attestation workload ID\n");

        goto free_mem;
    } else if (!url_found) {
        printf("Unable to find attestation server URL\n");

        goto free_mem;
    } else if (!tee_found) {
        printf("Unable to find TEE generation server URL\n");

        goto free_mem;
    }

    if (strcmp(tee, "snp") == 0) {
        if (tee_data_found == 0) {
            printf("Unable to find SNP generation\n");
            goto free_mem;
        }

        return_str = snp_get_luks_passphrase(url, wid, tee_data, pass_len);
    } else if (strcmp(tee, "sev") == 0) {
        return_str = sev_get_luks_passphrase(pass_len);
    }

free_mem:
    free(tc_json);

close_dev:
    close(fd);

umount_dev:
    umount("/dev");

rmdir_dev:
    rmdir("/dev");

finish:
    return return_str;
}

static char *snp_get_luks_passphrase(char *url, char *wid, char *tee_data,
                                     int *pass_len)
{
    char *pass;

    pass = (char *)malloc(MAX_PASS_SIZE);
    if (pass == NULL) {
        return NULL;
    }

    if (snp_attest(pass, url, wid, tee_data) == 0) {
        *pass_len = strlen(pass);
        return pass;
    }

    free(pass);

    return NULL;
}

static char *sev_get_luks_passphrase(int *pass_len)
{
    char *pass = NULL;
    int len;
    int fd;

    pass = getenv("KRUN_PASS");
    if (pass) {
        *pass_len = strnlen(pass, MAX_PASS_SIZE);
        return pass;
    }
    if (mkdir("/sfs", 0755) < 0 && errno != EEXIST) {
        perror("mkdir(/sfs)");
        return NULL;
    }

    if (mount("securityfs", "/sfs", "securityfs",
              MS_NODEV | MS_NOEXEC | MS_NOSUID | MS_RELATIME, NULL) < 0) {
        perror("mount(/sfs)");
        goto cleanup_dir;
    }

    fd = open(CMDLINE_SECRET_PATH, O_RDONLY);
    if (fd < 0) {
        goto cleanup_sfs;
    }

    pass = malloc(MAX_PASS_SIZE);
    if (!pass) {
        goto cleanup_fd;
    }

    if ((len = read(fd, pass, MAX_PASS_SIZE)) < 0) {
        free(pass);
        pass = NULL;
    } else {
        *pass_len = len;
        unlink(CMDLINE_SECRET_PATH);
    }

cleanup_fd:
    close(fd);
cleanup_sfs:
    umount("/sfs");
cleanup_dir:
    rmdir("/sfs");

    return pass;
}

static int chroot_luks()
{
    char *pass;
    int pass_len;
    int pid;
    int pipefd[2];
    int wstatus;

    pass = get_luks_passphrase(&pass_len);
    if (!pass) {
        printf("Couldn't find LUKS passphrase\n");
        return -1;
    }

    printf("Unlocking LUKS root filesystem\n");

    if (mount("proc", "/proc", "proc",
              MS_NODEV | MS_NOEXEC | MS_NOSUID | MS_RELATIME, NULL) < 0) {
        perror("mount(/proc)");
        return -1;
    }

    pipe(pipefd);

    pid = fork();
    if (pid == 0) {
        close(pipefd[1]);
        dup2(pipefd[0], 0);
        close(pipefd[0]);

        if (execl("/sbin/cryptsetup", "cryptsetup", "open", "/dev/vda",
                  "luksroot", "-", NULL) < 0) {
            perror("execl");
            return -1;
        }
    } else {
        write(pipefd[1], pass, strnlen(pass, pass_len));
        close(pipefd[1]);
        waitpid(pid, &wstatus, 0);
    }

    memset(pass, 0, pass_len);

    printf("Mounting LUKS root filesystem\n");

    if (mount("/dev/mapper/luksroot", "/luksroot", "ext4", 0, NULL) < 0) {
        perror("mount(/luksroot)");
        return -1;
    }

    chdir("/luksroot");

    if (mount(".", "/", NULL, MS_MOVE, NULL)) {
        perror("remount root");
        return -1;
    }
    chroot(".");

    return 0;
}
#endif

static int mount_filesystems()
{
#if __linux__
    char *const DIRS_LEVEL1[] = {"/dev", "/proc", "/sys"};
    char *const DIRS_LEVEL2[] = {"/dev/pts", "/dev/shm"};
    int i;

    for (i = 0; i < 3; ++i) {
        if (mkdir(DIRS_LEVEL1[i], 0755) < 0 && errno != EEXIST) {
            printf("Error creating directory (%s)\n", DIRS_LEVEL1[i]);
            return -1;
        }
    }

    if (mount("devtmpfs", "/dev", "devtmpfs", MS_RELATIME, NULL) < 0 &&
        errno != EBUSY) {
        perror("mount(/dev)");
        return -1;
    }

    /*
     * Best effort loosen /dev/kvm permissions to allow nested virtualization by
     * unprivileged processes inside the microVM (usually a single purpose
     * environment). Log errors but don't log ENOENT since the guest kernel may
     * not support KVM or nested virtualization might not be enabled.
     */
    if (chmod("/dev/kvm", 0666) < 0 && errno != ENOENT) {
        perror("chmod(/dev/kvm)");
    }

    if (mount("proc", "/proc", "proc",
              MS_NODEV | MS_NOEXEC | MS_NOSUID | MS_RELATIME, NULL) < 0 &&
        errno != EBUSY) {
        perror("mount(/proc)");
        return -1;
    }

    if (mount("sysfs", "/sys", "sysfs",
              MS_NODEV | MS_NOEXEC | MS_NOSUID | MS_RELATIME, NULL) < 0 &&
        errno != EBUSY) {
        perror("mount(/sys)");
        return -1;
    }

    if (mount("cgroup2", "/sys/fs/cgroup", "cgroup2",
              MS_NODEV | MS_NOEXEC | MS_NOSUID | MS_RELATIME, NULL) < 0 &&
        errno != EBUSY) {
        perror("mount(/sys/fs/cgroup)");
        return -1;
    }

    for (i = 0; i < 2; ++i) {
        if (mkdir(DIRS_LEVEL2[i], 0755) < 0 && errno != EEXIST) {
            printf("Error creating directory (%s)\n", DIRS_LEVEL2[i]);
            return -1;
        }
    }

    if (mount("devpts", "/dev/pts", "devpts",
              MS_NOEXEC | MS_NOSUID | MS_RELATIME, NULL) < 0 &&
        errno != EBUSY) {
        perror("mount(/dev/pts)");
        return -1;
    }

    if (mount("tmpfs", "/dev/shm", "tmpfs", MS_NOEXEC | MS_NOSUID | MS_RELATIME,
              NULL) < 0 &&
        errno != EBUSY) {
        perror("mount(/dev/shm)");
        return -1;
    }

    /* May fail if already exists and that's fine. */
    symlink("/proc/self/fd", "/dev/fd");
#endif
    return 0;
}

/*
 * hexToDigit, Utf32toUtf8 and parts of unescape_string are taken from libyajl:
 *
 * Copyright (c) 2007-2014, Lloyd Hilaiel <me@lloyd.io>
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
static void hexToDigit(unsigned int *val, const unsigned char *hex)
{
    unsigned int i;
    for (i = 0; i < 4; i++) {
        unsigned char c = hex[i];
        if (c >= 'A')
            c = (c & ~0x20) - 7;
        c -= '0';
        *val = (*val << 4) | c;
    }
}

static void Utf32toUtf8(unsigned int codepoint, char *utf8Buf)
{
    if (codepoint < 0x80) {
        utf8Buf[0] = (char)codepoint;
        utf8Buf[1] = 0;
    } else if (codepoint < 0x0800) {
        utf8Buf[0] = (char)((codepoint >> 6) | 0xC0);
        utf8Buf[1] = (char)((codepoint & 0x3F) | 0x80);
        utf8Buf[2] = 0;
    } else if (codepoint < 0x10000) {
        utf8Buf[0] = (char)((codepoint >> 12) | 0xE0);
        utf8Buf[1] = (char)(((codepoint >> 6) & 0x3F) | 0x80);
        utf8Buf[2] = (char)((codepoint & 0x3F) | 0x80);
        utf8Buf[3] = 0;
    } else if (codepoint < 0x200000) {
        utf8Buf[0] = (char)((codepoint >> 18) | 0xF0);
        utf8Buf[1] = (char)(((codepoint >> 12) & 0x3F) | 0x80);
        utf8Buf[2] = (char)(((codepoint >> 6) & 0x3F) | 0x80);
        utf8Buf[3] = (char)((codepoint & 0x3F) | 0x80);
        utf8Buf[4] = 0;
    } else {
        utf8Buf[0] = '?';
        utf8Buf[1] = 0;
    }
}

/* Do not worry about invalid JSON, it was already parsed by jsmn.  */
static void unescape_string(char *string, int len)
{
    unsigned char *val = (unsigned char *)string;
    unsigned char *end;
    int i = 0;

    end = val + len;
    while (val < end) {
        if (*val != '\\') {
            string[i++] = *val++;
            continue;
        }
        switch (*++val) {
        case 'n':
            string[i++] = '\n';
            val++;
            break;
        case 't':
            string[i++] = '\t';
            val++;
            break;
        case 'r':
            string[i++] = '\r';
            val++;
            break;
        case 'b':
            string[i++] = '\b';
            val++;
            break;
        case 'f':
            string[i++] = '\f';
            val++;
            break;
        case '\\':
            string[i++] = '\\';
            val++;
            break;
        case '\"':
            string[i++] = '\"';
            val++;
            break;
        case '/':
            string[i++] = '/';
            val++;
            break;
        case 'u': {
            const char *unescaped = "?";
            char utf8Buf[5];
            unsigned int codepoint = 0;
            hexToDigit(&codepoint, val++);
            val += 3;
            /* check if this is a surrogate */
            if ((codepoint & 0xFC00) == 0xD800) {
                val++;
                if (val[0] == '\\' && val[1] == 'u') {
                    unsigned int surrogate = 0;
                    hexToDigit(&surrogate, val + 2);
                    codepoint = (((codepoint & 0x3F) << 10) |
                                 ((((codepoint >> 6) & 0xF) + 1) << 16) |
                                 (surrogate & 0x3FF));
                    val += 5;
                } else {
                    unescaped = "?";
                    break;
                }
            }

            Utf32toUtf8(codepoint, utf8Buf);
            unescaped = utf8Buf;

            if (codepoint == 0) {
                memcpy(&string[i++], unescaped, 1);
                continue;
            }
            memcpy(&string[i], unescaped, (unsigned int)strlen(unescaped));
            break;
        }
        }
    }
    string[i] = '\0';
}

static void config_parse_env(char *data, jsmntok_t *token)
{
    jsmntok_t *tenv;
    char *env, *env_val;
    int len;
    int i;

    for (i = 0; i < token->size; i++) {
        tenv = &token[i + 1];

        env = data + tenv->start;
        len = tenv->end - tenv->start;

        unescape_string(env, len);

        env_val = strstr(env, "=");
        if (!env_val) {
            continue;
        }

        env[len] = '\0';
        *env_val = '\0';
        env_val++;

        if ((strcmp(env, "HOME") == 0) || (strcmp(env, "TERM") == 0)) {
            setenv(env, env_val, 1);
        } else {
            setenv(env, env_val, 0);
        }
    }
}

static char **config_parse_args(char *data, jsmntok_t *token)
{
    jsmntok_t *targ;
    char *arg, *value;
    char **argv;
    int len;
    int i;
    const int n_args = token->size;

    argv = malloc((n_args + 1) * sizeof(char *));
    if (!argv) {
        perror("malloc(config_parse_args)");
        return NULL;
    }

    for (i = 0; i < n_args; i++) {
        targ = &token[i + 1];

        value = data + targ->start;
        len = targ->end - targ->start;

        arg = malloc(len + 1);
        if (!arg) {
            perror("malloc(config_parse_args arg)");
            while (--i >= 0)
                free(argv[i]);
            free(argv);
            return NULL;
        }
        memcpy(arg, value, len);
        arg[len] = '\0';

        unescape_string(arg, len);

        argv[i] = arg;
    }

    if (i == 0) {
        free(argv);
        argv = NULL;
    } else {
        argv[i] = NULL;
    }

    return argv;
}

static char *config_parse_string(char *data, jsmntok_t *token)
{
    char *string;
    char *val;
    int len;

    val = data + token->start;
    len = token->end - token->start;
    if (!len) {
        return NULL;
    }

    string = malloc(len + 1);

    if (!string) {
        return NULL;
    }
    memcpy(string, val, len);
    string[len] = '\0';

    unescape_string(string, len);

    return string;
}

static int jsoneq(const char *json, jsmntok_t *tok, const char *s)
{
    if (tok->type == JSMN_STRING && (int)strlen(s) == tok->end - tok->start &&
        strncasecmp(json + tok->start, s, tok->end - tok->start) == 0) {
        return 0;
    }
    return -1;
}

char **concat_entrypoint_argv(char **entrypoint, char **config_argv)
{
    char **argv;
    int i, j;
    int n_args = 0;

    for (i = 0; entrypoint[i]; i++)
        n_args++;
    for (j = 0; config_argv[j]; j++)
        n_args++;

    argv = malloc((n_args + 1) * sizeof(char *));
    if (!argv) {
        perror("malloc(concat_entrypoint_argv)");
        return NULL;
    }

    for (i = 0; entrypoint[i]; i++) {
        argv[i] = entrypoint[i];
    }

    for (j = 0; config_argv[j]; i++, j++) {
        argv[i] = config_argv[j];
    }

    argv[i] = NULL;

    return argv;
}

static int config_parse_file(char ***argv, char **workdir, char **uid,
                             char **gid, const char *config_file)
{
    jsmn_parser parser;
    jsmntok_t *tokens;
    struct stat stat;
    char *data;
    off_t data_len;
    char **config_argv;
    char **entrypoint;
    int parsed_env, parsed_workdir, parsed_args, parsed_entrypoint, parsed_uid,
        parsed_gid;
    int num_tokens;
    int ret = -1;
    int fd;
    int i;

    fd = open(config_file, O_RDONLY);
    if (fd < 0) {
        return ret;
    }

    if (fstat(fd, &stat) != 0) {
        perror("Couldn't stat config file");
        goto cleanup_fd;
    }

    data_len = stat.st_size;
    data = malloc(data_len);
    if (!data) {
        perror("Couldn't allocate memory");
        goto cleanup_fd;
    }

    if (read(fd, data, data_len) < 0) {
        perror("Error reading config file");
        goto cleanup_data;
    }

    tokens = malloc(MAX_TOKENS * sizeof(jsmntok_t));
    if (!tokens) {
        perror("Couldn't allocate memory");
        goto cleanup_data;
    }

    jsmn_init(&parser);
    num_tokens = jsmn_parse(&parser, data, data_len, tokens, MAX_TOKENS);
    if (num_tokens < 0) {
        printf("Error parsing config file\n");
        goto cleanup_tokens;
    }

    if (num_tokens < 1 || tokens[0].type != JSMN_OBJECT) {
        printf("Couldn't find object in config file\n");
        goto cleanup_tokens;
    }

    config_argv = NULL;
    entrypoint = NULL;
    parsed_env = parsed_workdir = parsed_args = parsed_entrypoint = parsed_uid =
        parsed_gid = 0;

    for (i = 1;
         i < num_tokens && (!parsed_env || !parsed_args || !parsed_workdir ||
                            !parsed_entrypoint || !parsed_uid || !parsed_gid);
         i++) {
        if (!parsed_env && jsoneq(data, &tokens[i], "Env") == 0 &&
            (i + 1) < num_tokens && tokens[i + 1].type == JSMN_ARRAY) {
            config_parse_env(data, &tokens[i + 1]);
            parsed_env = 1;
        }

        if (!parsed_args && jsoneq(data, &tokens[i], "args") == 0 &&
            (i + 1) < num_tokens) {
            config_argv = config_parse_args(data, &tokens[i + 1]);
            parsed_args = 1;
        }

        if (!parsed_args && jsoneq(data, &tokens[i], "Cmd") == 0 &&
            (i + 1) < num_tokens) {
            config_argv = config_parse_args(data, &tokens[i + 1]);
            parsed_args = 1;
        }

        if (!parsed_workdir && jsoneq(data, &tokens[i], "WorkingDir") == 0 &&
            (i + 1) < num_tokens) {
            *workdir = config_parse_string(data, &tokens[i + 1]);
            parsed_workdir = 1;
        }

        if (!parsed_workdir && jsoneq(data, &tokens[i], "Cwd") == 0 &&
            (i + 1) < num_tokens) {
            *workdir = config_parse_string(data, &tokens[i + 1]);
            parsed_workdir = 1;
        }

        if (!parsed_entrypoint && jsoneq(data, &tokens[i], "Entrypoint") == 0 &&
            (i + 1) < num_tokens) {
            entrypoint = config_parse_args(data, &tokens[i + 1]);
            parsed_entrypoint = 1;
        }

        if (!parsed_gid && jsoneq(data, &tokens[i], "gid") == 0 &&
            (i + 1) < num_tokens) {
            *gid = config_parse_string(data, &tokens[i + 1]);
            parsed_gid = 1;
        }

        if (!parsed_uid && jsoneq(data, &tokens[i], "uid") == 0 &&
            (i + 1) < num_tokens) {
            *uid = config_parse_string(data, &tokens[i + 1]);
            parsed_uid = 1;
        }
    }

    if (config_argv && entrypoint) {
        *argv = concat_entrypoint_argv(entrypoint, config_argv);
    } else {
        *argv = config_argv;
    }

    ret = 0;

cleanup_tokens:
    free(tokens);
cleanup_data:
    free(data);
cleanup_fd:
    close(fd);

    return ret;
}

#ifdef __TIMESYNC__

#define TSYNC_PORT 123
#define BUFSIZE 8
#define NANOS_IN_SECOND 1000000000
/* Set clock if delta is bigger than 100ms */
#define DELTA_SYNC 100000000

void clock_worker()
{
    int sockfd, n;
    struct sockaddr_vm serveraddr;
    char buf[BUFSIZE];
    struct timespec gtime;
    struct timespec htime;
    uint64_t gtime_ns;
    uint64_t htime_ns;

    sockfd = socket(AF_VSOCK, SOCK_DGRAM, 0);
    if (sockfd < 0) {
        perror("Couldn't create timesync socket");
        return;
    }

    bzero((char *)&serveraddr, sizeof(serveraddr));
    serveraddr.svm_family = AF_VSOCK;
    serveraddr.svm_port = TSYNC_PORT;
    serveraddr.svm_cid = 3;

    bzero(buf, BUFSIZE);

    n = bind(sockfd, (struct sockaddr *)&serveraddr, sizeof(serveraddr));
    if (n < 0) {
        printf("Couldn't bind timesync socket\n");
        return;
    }

    while (1) {
        n = recv(sockfd, buf, BUFSIZE, 0);
        if (n < 0) {
            perror("Error in timesync recv");
            return;
        } else if (n != 8) {
            printf("Ignoring bogus timesync packet\n");
            continue;
        }

        htime_ns = *(uint64_t *)&buf[0];
        clock_gettime(CLOCK_REALTIME, &gtime);
        gtime_ns = gtime.tv_sec * NANOS_IN_SECOND;
        gtime_ns += gtime.tv_nsec;

        if (llabs(htime_ns - gtime_ns) > DELTA_SYNC) {
            htime.tv_sec = htime_ns / NANOS_IN_SECOND;
            htime.tv_nsec = htime_ns % NANOS_IN_SECOND;
            clock_settime(CLOCK_REALTIME, &htime);
        }
    }
}
#endif

int reopen_fd(int fd, char *path, int flags)
{
    int newfd = open(path, flags);
    if (newfd < 0) {
        printf("Failed to open '%s': %s\n", path, strerror(errno));
        return -1;
    }
    if (newfd == fd) {
        return 0;
    }

    close(fd);
    if (dup2(newfd, fd) < 0) {
        perror("dup2");
        close(newfd);
        return -1;
    }
    close(newfd);
    return 0;
}

int setup_redirects()
{
    DIR *ports_dir = opendir("/sys/class/virtio-ports");
    if (ports_dir == NULL) {
        printf("Unable to open ports directory!\n");
        return -4;
    }

    char path[2048];
    char name_buf[1024];

    struct dirent *entry = NULL;
    while ((entry = readdir(ports_dir))) {
        char *port_identifier = entry->d_name;
        int result_len =
            snprintf(path, sizeof(path), "/sys/class/virtio-ports/%s/name",
                     port_identifier);

        // result was truncated
        if (result_len > sizeof(name_buf) - 1) {
            printf("Path buffer too small");
            return -1;
        }

        FILE *port_name_file = fopen(path, "r");
        if (port_name_file == NULL) {
            continue;
        }

        char *port_name = fgets(name_buf, sizeof(name_buf), port_name_file);
        fclose(port_name_file);

        if (port_name != NULL && strcmp(port_name, "krun-stdin\n") == 0) {
            // if previous snprintf didn't fail, this one cannot fail either
            snprintf(path, sizeof(path), "/dev/%s", port_identifier);
            reopen_fd(STDIN_FILENO, path, O_RDONLY);
        } else if (port_name != NULL &&
                   strcmp(port_name, "krun-stdout\n") == 0) {
            snprintf(path, sizeof(path), "/dev/%s", port_identifier);
            reopen_fd(STDOUT_FILENO, path, O_WRONLY);
        } else if (port_name != NULL &&
                   strcmp(port_name, "krun-stderr\n") == 0) {
            snprintf(path, sizeof(path), "/dev/%s", port_identifier);
            reopen_fd(STDERR_FILENO, path, O_WRONLY);
        }
    }

    closedir(ports_dir);
    return 0;
}

#if __linux__
/*
 * nanosandbox: descriptors 0-2 are always open. The kernel starts this init
 * without any when its console is not there yet, as the host adds that while the
 * guest boots. A pipe or a file opened later would get one of these numbers then,
 * and be the workload's stdout: what was meant for it came out there, and what
 * setup_redirects() opened was closed again.
 */
static void open_std_fds(void)
{
    int fd;

    while ((fd = open("/dev/null", O_RDWR)) >= 0) {
        if (fd > STDERR_FILENO) {
            close(fd);
            break;
        }
    }
}

/* How many console ports have a name by now. */
static int named_ports(void)
{
    char path[512], name[64];
    struct dirent *entry;
    int count = 0;
    DIR *dir = opendir("/sys/class/virtio-ports");

    if (dir == NULL) {
        return 0;
    }
    while ((entry = readdir(dir))) {
        FILE *f;

        snprintf(path, sizeof(path), "/sys/class/virtio-ports/%s/name",
                 entry->d_name);
        f = fopen(path, "r");
        if (f == NULL) {
            continue;
        }
        if (fgets(name, sizeof(name), f) != NULL && name[0] != '\n') {
            count++;
        }
        fclose(f);
    }
    closedir(dir);
    return count;
}

#define CONSOLE_PORTS_WAIT_MS 10000

/*
 * nanosandbox: wait for the KRUN_CONSOLE_PORTS ports with a name that the host has
 * for this guest. It adds them while the guest boots; setup_redirects() passes over
 * what is not there, and all that the workload says would be lost. The console was
 * added before them: with `no_console`, descriptors 0-2 are that one from here on.
 */
static void wait_for_console_ports(bool no_console)
{
    const char *spec = getenv("KRUN_CONSOLE_PORTS");
    int want = spec ? atoi(spec) : 0, waited = 0, fd;

    while (named_ports() < want && waited < CONSOLE_PORTS_WAIT_MS) {
        usleep(1000);
        waited++;
    }
    unsetenv("KRUN_CONSOLE_PORTS");
    if (no_console &&
        (fd = open("/dev/console", O_RDWR | O_NOCTTY)) >= 0) {
        dup2(fd, STDIN_FILENO);
        dup2(fd, STDOUT_FILENO);
        dup2(fd, STDERR_FILENO);
        if (fd > STDERR_FILENO) {
            close(fd);
        }
    }
    if (named_ports() < want) {
        printf("nanosandbox: %d of %d console ports are there after %d ms\n",
               named_ports(), want, waited);
    }
}
#endif

int is_virtiofs(const char *path)
{
    struct statfs fs;

    if (statfs(path, &fs) != 0) {
        perror("statfs");
        return -1;
    }

    // virtiofs magic number: 0x65735546
    return (fs.f_type == 0x65735546) ? 1 : 0;
}

void set_exit_code(int code)
{
    int fd;
    int ret;
    int virtiofs_check;

    // Only use the ioctl if virtiofs is used for root filesystem
    virtiofs_check = is_virtiofs("/");
    if (virtiofs_check < 0) {
        printf("Warning: Could not determine filesystem type for root\n");
    }

    if (virtiofs_check == 0) {
        // Root filesystem is not virtiofs, skip the ioctl
        return;
    }

    fd = open("/", O_RDONLY);
    if (fd < 0) {
        perror("Couldn't open root filesystem to report exit code");
        return;
    }

    ret = ioctl(fd, KRUN_EXIT_CODE_IOCTL, code);
    if (ret < 0) {
        perror("Error using the ioctl to set the exit code");
    }

    close(fd);
}

/*
 * nanosandbox: tell the host that the workload's program was executed. Without
 * this a VM that ends may never have run it. Said over the virtiofs root, as
 * the exit code.
 *
 * `fd` is the read end of the close-on-exec pipe whose write end the workload's
 * process has: '1' comes right before execvp(), '0' after it failed, and the
 * end of the file when the program runs or the process is gone. So a process
 * that ends on its way to execvp() (its user, its cgroup) never counts.
 */
static void report_workload_ran(int fd)
{
    char last = '0', c;
    ssize_t n;

    while ((n = read(fd, &c, 1)) > 0 || (n < 0 && errno == EINTR)) {
        if (n > 0) {
            last = c;
        }
    }
    close(fd);
    if (n != 0 || last != '1' || is_virtiofs("/") != 1) {
        return;
    }

    fd = open("/", O_RDONLY);
    if (fd < 0) {
        perror("Couldn't open root filesystem to report that the workload ran");
        return;
    }
    if (ioctl(fd, KRUN_WORKLOAD_RAN_IOCTL, 0) < 0) {
        perror("Error using the ioctl to report that the workload ran");
    }
    close(fd);
}

#if __linux__
int try_mount(const char *source, const char *target, const char *fstype,
              unsigned long mountflags, const void *data)
{
    FILE *f;
    char line[129];
    int mount_status = -1;

    if (fstype) {
        return mount(source, target, fstype, mountflags, data);
    }

    f = fopen("/proc/filesystems", "r");
    if (f == NULL) {
        perror("fopen(/proc/filesystems)");
        return -1;
    }
    while (fgets(line, sizeof(line), f)) {
        char fstype[sizeof(line)];
        if (!strncmp(line, "nodev", 5)) {
            continue;
        }
        if (sscanf(line, "%128s\n", fstype) != 1) {
            continue;
        }

        mount_status = mount(source, target, fstype, mountflags, data);
        if (mount_status == 0) {
            break;
        }
    }
    fclose(f);

    return mount_status;
}
#endif

char *clone_str(const char *str)
{
    if (str == NULL) {
        return NULL;
    }
    return strdup(str);
}

#if __linux__
static bool tsi_enabled()
{
    const char *const option = "tsi_hijack";
    bool enabled = false;
    char *cmdline = NULL;
    size_t cmdline_length = 0;
    FILE *f;
    const char *const delimiters = " \n";
    char *token;

    f = fopen("/proc/cmdline", "r");
    if (f == NULL) {
        perror("fopen(/proc/cmdline)");
        return false;
    }

    if (getline(&cmdline, &cmdline_length, f) < 0) {
        perror("getline(/proc/cmdline)");
        fclose(f);
        goto cleanup;
    }
    fclose(f);

    token = strtok(cmdline, delimiters);
    while (token != NULL) {
        if (strcmp(token, "--") == 0) {
            break;
        }
        if (strcmp(token, option) == 0) {
            enabled = true;
            break;
        }
        token = strtok(NULL, delimiters);
    }

cleanup:
    free(cmdline);

    return enabled;
}

static int enable_dummy_interface()
{
    // See https://www.man7.org/linux/man-pages/man7/netdevice.7.html

    const char *const name = "dummy0";
    struct ifreq ifr;
    int sockfd;
    struct sockaddr_in *addr = (struct sockaddr_in *)&ifr.ifr_addr;
    struct sockaddr_in *netmask = (struct sockaddr_in *)&ifr.ifr_netmask;
    int result = -1;

    if (snprintf(ifr.ifr_name, IFNAMSIZ, "%s", name) >= IFNAMSIZ) {
        printf("dummy interface name too long\n");
        return -1;
    }

    sockfd = socket(PF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) {
        perror("dummy interface socket");
        return -1;
    }

    ifr.ifr_flags = IFF_UP;
    if (ioctl(sockfd, SIOCSIFFLAGS, &ifr) < 0) {
        if (errno == ENODEV) {
            // Most likely not enabled in the kernel, ignore quietly
            result = 0;
            goto close_socket;
        }
        perror("dummy interface up");
        goto close_socket;
    }

    addr->sin_family = AF_INET;
    if (inet_pton(AF_INET, "203.0.113.1", &addr->sin_addr) <= 0) {
        printf("inet_pton address conversion failed\n");
        goto close_socket;
    }
    if (ioctl(sockfd, SIOCSIFADDR, &ifr) < 0) {
        perror("dummy interface address");
        goto close_socket;
    }

    netmask->sin_family = AF_INET;
    if (inet_pton(AF_INET, "255.255.255.0", &netmask->sin_addr) <= 0) {
        printf("inet_pton netmask conversion failed\n");
        goto close_socket;
    }
    if (ioctl(sockfd, SIOCSIFNETMASK, &ifr) < 0) {
        perror("dummy interface mask");
        goto close_socket;
    }

    result = 0;

close_socket:
    close(sockfd);
    return result;
}

/* ── Next-mode: extra virtiofs mounts ──────────────────────────────────── */

/*
 * Recursively create every missing component of `path` (like `mkdir -p`).
 * Extra virtiofs mount targets can be nested (e.g. the agent-state dirs
 * under the guest home), so a plain mkdir() fails when a parent is absent.
 * Returns 0 on success, -1 on error (errno set).
 */
static int mkdir_p(const char *path, mode_t mode)
{
    char *tmp = strdup(path);
    if (!tmp) {
        return -1;
    }

    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, mode) < 0 && errno != EEXIST) {
                free(tmp);
                return -1;
            }
            *p = '/';
        }
    }

    if (mkdir(tmp, mode) < 0 && errno != EEXIST) {
        free(tmp);
        return -1;
    }

    free(tmp);
    return 0;
}

/*
 * Parse KRUN_EXTRA_MOUNTS JSON array and mount each entry.
 * Each entry: {"tag":"<tag>","target":"<path>","readonly":true|false}
 * Returns 0 on success, -1 on error.
 */
static int mount_extra_virtiofs(void)
{
    const char *extra_mounts_env = getenv("KRUN_EXTRA_MOUNTS");
    if (!extra_mounts_env) {
        return 0; /* nothing to do */
    }

    jsmn_parser parser;
    jsmntok_t tokens[256];
    char *data;
    int num_tokens;
    int ret = -1;

    data = strdup(extra_mounts_env);
    if (!data) {
        printf("mount_extra_virtiofs: strdup failed\n");
        return -1;
    }

    jsmn_init(&parser);
    num_tokens = jsmn_parse(&parser, data, strlen(data), tokens, 256);
    if (num_tokens < 1 || tokens[0].type != JSMN_ARRAY) {
        printf("mount_extra_virtiofs: KRUN_EXTRA_MOUNTS must be a JSON array\n");
        goto cleanup;
    }

    /* Iterate over array elements (each is an object) */
    int tok_idx = 1;
    for (int elem = 0; elem < tokens[0].size; elem++) {
        if (tok_idx >= num_tokens || tokens[tok_idx].type != JSMN_OBJECT) {
            printf("mount_extra_virtiofs: expected object at element %d\n", elem);
            goto cleanup;
        }

        char *tag = NULL;
        char *target = NULL;
        int readonly = 0;
        int n_obj_tokens = tokens[tok_idx].size;

        tok_idx++; /* move past the object token */
        /* jsmn reports an object's member count (key/value pairs); each
         * iteration below consumes one pair (2 tokens). */
        for (int prop = 0; prop < n_obj_tokens && tok_idx < num_tokens; prop++) {
            if (jsoneq(data, &tokens[tok_idx], "tag") == 0) {
                tok_idx++;
                int len = tokens[tok_idx].end - tokens[tok_idx].start;
                tag = strndup(data + tokens[tok_idx].start, len);
                tok_idx++;
            } else if (jsoneq(data, &tokens[tok_idx], "target") == 0) {
                tok_idx++;
                int len = tokens[tok_idx].end - tokens[tok_idx].start;
                target = strndup(data + tokens[tok_idx].start, len);
                tok_idx++;
            } else if (jsoneq(data, &tokens[tok_idx], "readonly") == 0) {
                tok_idx++;
                int len = tokens[tok_idx].end - tokens[tok_idx].start;
                if (len == 4 && strncmp(data + tokens[tok_idx].start, "true", 4) == 0) {
                    readonly = 1;
                }
                tok_idx++;
            } else {
                /* Skip unknown key and its value */
                tok_idx += 2;
            }
        }

        if (!tag || !target) {
            printf("mount_extra_virtiofs: mount %d missing 'tag' or 'target'\n", elem);
            free(tag);
            free(target);
            goto cleanup;
        }

        if (mkdir_p(target, 0755) < 0) {
            printf("mount_extra_virtiofs: mkdir -p(%s) failed: %s\n", target, strerror(errno));
            free(tag);
            free(target);
            goto cleanup;
        }

        /* Mount virtiofs */
        unsigned long mountflags = 0;
        if (readonly) {
            mountflags |= MS_RDONLY;
        }

        printf("Mounting virtiofs tag='%s' at '%s' (readonly=%d)\n", tag, target, readonly);
        if (mount(tag, target, "virtiofs", mountflags, NULL) < 0) {
            printf("mount_extra_virtiofs: mount(%s at %s) failed: %s\n",
                   tag, target, strerror(errno));
            free(tag);
            free(target);
            goto cleanup;
        }

        printf("Mounted virtiofs '%s' at '%s'\n", tag, target);
        free(tag);
        free(target);
    }

    ret = 0;

cleanup:
    free(data);
    return ret;
}

#include <linux/route.h>

/* ── Next-mode: out-of-band workload environment ───────────────────────── */

/*
 * The x86 kernel command line is capped at 2048 bytes, and libkrun turns each
 * `KEY=VALUE` cmdline token into an environment variable for this init. A
 * Kubernetes container's environment plus NANOSB_MOUNTS exceeds that cap, so
 * the runtime writes it to NANOSB_ENV_FILE as NUL-separated `KEY=VALUE` pairs.
 * Must run after the agent share is mounted and before the exec agent starts.
 */
static int load_env_file(void)
{
    const char *path = getenv("NANOSB_ENV_FILE");
    FILE *f;
    char *buf, *p, *end;
    long size;

    if (!path || *path == '\0') {
        return 0;
    }

    f = fopen(path, "rb");
    if (!f) {
        printf("Warning: cannot open env file %s: %s\n", path, strerror(errno));
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0 || (size = ftell(f)) < 0 ||
        size > (16 * 1024 * 1024) || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        printf("Warning: cannot size env file %s\n", path);
        return -1;
    }

    buf = malloc((size_t)size + 1);
    if (!buf) {
        fclose(f);
        printf("Warning: out of memory reading env file %s\n", path);
        return -1;
    }
    size = (long)fread(buf, 1, (size_t)size, f);
    fclose(f);
    buf[size] = '\0';

    /*
     * The file carries sandbox secrets and registry credentials in plaintext
     * on a read-write share. Remove it once read so it is not readable in the
     * guest (or, through the share, on the host) for the VM's lifetime. If
     * unlink fails, empty it instead.
     */
    if (unlink(path) < 0) {
        printf("Warning: cannot unlink env file %s: %s\n", path, strerror(errno));
        if (truncate(path, 0) < 0) {
            printf("Warning: cannot truncate env file %s: %s\n", path,
                   strerror(errno));
        }
    }

    p = buf;
    end = buf + size;
    while (p < end) {
        char *eq;
        size_t len = strlen(p);

        if (len == 0) {
            p++;
            continue;
        }
        eq = strchr(p, '=');
        if (eq) {
            *eq = '\0';
            setenv(p, eq + 1, 1);
        }
        p += len + 1;
    }

    free(buf);
    return 0;
}

/*
 * Unset, in the PID-1 workload only, the comma-separated variable names in
 * KRUN_SCRUB_ENV (e.g. NANOSB_DOCKER_AUTH), plus the boot-only
 * NANOSB_ENV_FILE / KRUN_SCRUB_ENV themselves. Runs after the exec agent was
 * spawned, so the agent still inherits them.
 */
static void scrub_workload_env(void)
{
    const char *spec = getenv("KRUN_SCRUB_ENV");

    if (spec && *spec != '\0') {
        char *list = strdup(spec);
        char *save = NULL;
        char *name;

        if (!list) {
            printf("Warning: out of memory scrubbing the workload env\n");
        } else {
            for (name = strtok_r(list, ",", &save); name;
                 name = strtok_r(NULL, ",", &save)) {
                if (*name != '\0') {
                    unsetenv(name);
                }
            }
            free(list);
        }
    }
    unsetenv("KRUN_SCRUB_ENV");
    unsetenv("NANOSB_ENV_FILE");
}

/* ── Next-mode: activity-monitoring kernel-sensor relay ────────────────── */

/*
 * Exit code init reports when it stops the VM because the kernel-sensor
 * relay is not running: it never became ready, it exited while the VM ran,
 * or it did not drain its records at the end. The nanosandbox host
 * (`runtime::MONITOR_STOP_EXIT`) reads it as a monitoring failure, never as
 * the workload's own status. Keep both sides in sync.
 */
#define MONITOR_STOP_EXIT 122

/* How long init waits for the relay's ready byte (the host's own deadline
 * for the relay's hello and first heartbeat is 30 s from the VM's start). */
#define MONITOR_READY_MS 30000

/* How long init waits, at the end, for the relay to drain its records (the
 * relay waits at most 2 s of it for the host's Ack of its final heartbeat). */
#define MONITOR_DRAIN_MS 5000

/* How long init waits, at the end, for every other process to be gone. */
#define MONITOR_REAP_MS 3000

/* The relay's bytes on the control socket, and init's request. */
#define MONITOR_READY_BYTE '1'
#define MONITOR_END_BYTE 'E'
#define MONITOR_DRAINED_BYTE 'D'
/* The relay's liveness tick (every 100 ms) and its graceful-stop request. */
#define MONITOR_TICK_BYTE 'T'
#define MONITOR_STOP_BYTE 'S'

/* Without any byte from the relay over this many checks, at least 100 ms
 * apart (about 2.5 s), the relay is frozen, starved or stuck: init stops
 * the VM. Counted per check, not by elapsed time, so a paused and resumed
 * VM (whose clock jumps) is not taken for a stalled relay; 2.5 s leaves a
 * host that deschedules one vCPU for a while room, well inside the host's
 * own 6 s heartbeat gap. */
#define MONITOR_TICK_CHECKS 25

/* A graceful stop (the relay's 'S'): the workload gets SIGTERM, then
 * SIGKILL after this long; init's own drain follows as at any end. */
#define MONITOR_STOP_GRACE_MS 3000

/* The running relay (0: monitoring is off) and init's end of its control
 * socket. */
static pid_t monitor_pid = 0;
static int monitor_ctl = -1;
/* `/proc` as init mounted it, opened before anything can move it: in disk
 * mode `exec-agent boot` moves that mount into the image's root, and init's
 * own `/proc` is then an empty directory. */
static int monitor_proc = -1;

static long monotonic_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

/*
 * Read one byte from `fd` within `timeout_ms`. Returns the byte, -1 on
 * EOF/error (the relay closed its end: it exited), -2 on timeout.
 */
static int read_byte_within(int fd, int timeout_ms)
{
    long deadline = monotonic_ms() + timeout_ms;
    for (;;) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        long left = deadline - monotonic_ms();
        int r;
        unsigned char c;
        ssize_t n;

        if (left < 0) {
            left = 0;
        }
        r = poll(&pfd, 1, (int)left);
        if (r < 0 && errno == EINTR) {
            continue;
        }
        if (r < 0) {
            return -1;
        }
        if (r == 0) {
            return -2;
        }
        n = read(fd, &c, 1);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        return n == 1 ? (int)c : -1;
    }
}

/*
 * Stop the VM because monitoring is not running: no workload process may
 * go on unrecorded. Kills every process, reports MONITOR_STOP_EXIT and
 * powers off. Never returns.
 */
static void monitor_stop_vm(const char *why)
{
    printf("nanosandbox: kernel-sensor relay %s: stopping the VM\n", why);
    fflush(stdout);
    kill(-1, SIGKILL);
    set_exit_code(MONITOR_STOP_EXIT);
    sync();
    reboot(LINUX_REBOOT_CMD_RESTART);
    _exit(MONITOR_STOP_EXIT);
}

/*
 * Parse KRUN_MONITOR ("<path>[:<port>]", default port 1025) and start the
 * guest kernel-sensor relay (`<path> monitor <port> <ctl-fd>`, nanosandbox
 * eBPF kernel-sensor design §4.4) as root, before the exec agent and the
 * workload exist. <ctl-fd> is the relay's end of a unix socket pair. The
 * relay dials the host on vsock <port> (the host accepts exactly one relay
 * connection per boot), loads and attaches the sensor and writes one byte
 * on <ctl-fd>.
 *
 * KRUN_MONITOR set means the sensor is on, and init fails closed:
 * - no workload process runs before that byte: if the relay exits first,
 *   or the byte does not come within MONITOR_READY_MS, init stops the VM;
 * - the relay is PID 1's child: if it exits while the VM runs, init stops
 *   the VM at once (main's reaper loop, monitor_reaped());
 * - at the workload's end, init asks the relay to drain (monitor_drain())
 *   before it powers off.
 * The VM's exit code is then MONITOR_STOP_EXIT. Init never respawns the
 * relay. Without KRUN_MONITOR nothing changes.
 */
static void spawn_monitor_relay(void)
{
    const char *spec = getenv("KRUN_MONITOR");
    char path[PATH_MAX];
    const char *port = "1025";
    char *colon;
    char fdarg[16];
    int sv[2];
    pid_t pid;
    int devnull;
    int ready;

    if (!spec || *spec == '\0') {
        return;
    }
    if (strlen(spec) >= sizeof(path)) {
        monitor_stop_vm("not started (KRUN_MONITOR too long)");
    }
    monitor_proc = open("/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (monitor_proc < 0) {
        printf("nanosandbox: open /proc: %s\n", strerror(errno));
        monitor_stop_vm("not started");
    }
    strncpy(path, spec, sizeof(path) - 1);
    path[sizeof(path) - 1] = '\0';
    unsetenv("KRUN_MONITOR");

    colon = strrchr(path, ':');
    if (colon) {
        *colon = '\0';
        port = colon + 1;
    }

    /* Close-on-exec: neither the exec agent nor the workload inherits it. */
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) < 0) {
        printf("nanosandbox: relay socketpair: %s\n", strerror(errno));
        monitor_stop_vm("not started");
    }

    pid = fork();
    if (pid < 0) {
        printf("nanosandbox: relay fork: %s\n", strerror(errno));
        monitor_stop_vm("not started");
    }
    if (pid == 0) {
        close(sv[0]);
        /* The relay keeps its end across exec. */
        fcntl(sv[1], F_SETFD, 0);
        setsid();
        devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        snprintf(fdarg, sizeof(fdarg), "%d", sv[1]);
        execl(path, path, "monitor", port, fdarg, (char *)NULL);
        _exit(127);
    }

    close(sv[1]);
    monitor_pid = pid;
    monitor_ctl = sv[0];
    ready = read_byte_within(monitor_ctl, MONITOR_READY_MS);
    if (ready == -2) {
        monitor_stop_vm("not ready within 30 s");
    }
    if (ready != MONITOR_READY_BYTE) {
        monitor_stop_vm("exited before it was ready");
    }
}

/*
 * The workload's cgroup (cgroup v2): every process init starts for the
 * workload (the workload itself, the exec agent and so its exec sessions,
 * and what Docker or runc create under them) lives under
 * /sys/fs/cgroup/nanosb-workload, in a cgroup namespace rooted there with
 * its own cgroup2 mount at /sys/fs/cgroup. The sensor refuses writes to the
 * root cgroup's cgroup.procs and cgroup.threads to everyone but init and
 * the relay, so no other process can move init (in the root) or the relay
 * (in /nanosb-relay): every such move has the root as common ancestor.
 * Inside the namespace the workload's processes sit in /init, so its root
 * (nanosb-workload) stays empty and Docker can enable controllers there.
 */
#define MONITOR_WL "nanosb-workload"
static int monitor_cg = -1; /* the real /sys/fs/cgroup (-1: not in use) */

static int write_at(int dirfd, const char *path, const char *text)
{
    int fd = openat(dirfd, path, O_WRONLY | O_CLOEXEC);
    ssize_t n;
    if (fd < 0) {
        return -1;
    }
    n = write(fd, text, strlen(text));
    if (n != (ssize_t)strlen(text)) {
        int err = n < 0 ? errno : EIO;
        close(fd);
        errno = err;
        return -1;
    }
    close(fd);
    return 0;
}

/* Whether `name` is in the comma-separated `list`. */
static int monitor_listed(const char *list, const char *name)
{
    size_t len = strlen(name);
    const char *p = list;

    while (p && *p) {
        const char *end = strchr(p, ',');
        size_t n = end ? (size_t)(end - p) : strlen(p);
        if (n == len && strncmp(p, name, len) == 0) {
            return 1;
        }
        p = end ? end + 1 : NULL;
    }
    return 0;
}

static void monitor_prepare_cgroups(void)
{
    char ctrls[512];
    ssize_t n;
    int fd;
    char *tok, *save = NULL;
    /*
     * KRUN_MONITOR_CGROUPS: the controllers to enable for the workload's
     * cgroups, comma-separated ("" = none). Unset (an older runtime, or a
     * sandbox that needs them all, e.g. with Docker): every controller the
     * kernel lists, cpu included. An enabled controller accounts for every
     * process of the workload, used or not (memory and io together: about
     * one point of run time on a disk root; cpu: 7 to 17 % of exec output
     * throughput on x86_64), so the runtime lists only what the sandbox
     * needs: cpu only for Docker (user decision 2026-12-24, "cpu only with
     * Docker"). Without cpu the relay holds no cpu.weight; its tick thread
     * stays SCHED_FIFO. Not passed on to the workload.
     */
    char *want = getenv("KRUN_MONITOR_CGROUPS");
    char want_buf[256];

    if (want) {
        snprintf(want_buf, sizeof(want_buf), "%s", want);
        want = want_buf;
        unsetenv("KRUN_MONITOR_CGROUPS");
    }

    if (monitor_pid <= 0 || access("/sys/fs/cgroup/cgroup.controllers", F_OK) != 0) {
        return;
    }
    monitor_cg = open("/sys/fs/cgroup", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (monitor_cg < 0) {
        monitor_stop_vm("not usable (no /sys/fs/cgroup)");
    }
    /*
     * The cpu controller first when it is wanted, and then it must come on:
     * the relay holds its own cpu.weight with it, and the workload
     * (Docker's --cpus) needs it.
     * The relay's tick thread is realtime by now (it switches before its
     * ready byte), so a kernel with CONFIG_RT_GROUP_SCHED refuses this
     * write (EINVAL: a realtime task outside the root cgroup). The
     * firmware's activity overlay keeps that option off; a kernel that has
     * it cannot run the relay as designed, so the start is refused.
     */
    if ((!want || monitor_listed(want, "cpu")) &&
        write_at(monitor_cg, "cgroup.subtree_control", "+cpu") < 0) {
        printf("nanosandbox: cgroup controller cpu not enabled: %s%s\n", strerror(errno),
               errno == EINVAL ? " (a guest kernel with CONFIG_RT_GROUP_SCHED? "
                                 "it needs the firmware's activity overlay)"
                               : "");
        monitor_stop_vm("not usable (no cpu controller for its cgroup and the workload's)");
    }
    /* The other controllers for the workload's cgroups (Docker's
     * included): those the runtime listed, or all. One that cannot be
     * enabled is named on the console; the workload then runs without
     * it. */
    fd = openat(monitor_cg, "cgroup.controllers", O_RDONLY | O_CLOEXEC);
    n = fd >= 0 ? read(fd, ctrls, sizeof(ctrls) - 1) : -1;
    if (fd >= 0) {
        close(fd);
    }
    if (n <= 0) {
        printf("nanosandbox: cgroup.controllers not readable: only cpu is enabled\n");
    } else {
        ctrls[n] = '\0';
        for (tok = strtok_r(ctrls, " \n", &save); tok; tok = strtok_r(NULL, " \n", &save)) {
            char plus[64];
            if (strcmp(tok, "cpu") == 0 || (want && !monitor_listed(want, tok))) {
                continue;
            }
            snprintf(plus, sizeof(plus), "+%s", tok);
            if (write_at(monitor_cg, "cgroup.subtree_control", plus) < 0) {
                printf("nanosandbox: cgroup controller %s not enabled: %s\n", tok,
                       strerror(errno));
            }
        }
    }
    if ((mkdirat(monitor_cg, MONITOR_WL, 0755) < 0 && errno != EEXIST) ||
        (mkdirat(monitor_cg, MONITOR_WL "/init", 0755) < 0 && errno != EEXIST)) {
        printf("nanosandbox: workload cgroup: %s\n", strerror(errno));
        monitor_stop_vm("not usable (no workload cgroup)");
    }
}

/* Init's side after forking a workload process: put it into the
 * workload's cgroup, then let it go on (`go` is the pipe's write end). */
static void monitor_place(pid_t pid, int go)
{
    char num[16];

    if (monitor_cg < 0) {
        return;
    }
    snprintf(num, sizeof(num), "%d", (int)pid);
    if (write_at(monitor_cg, MONITOR_WL "/cgroup.procs", num) < 0) {
        printf("nanosandbox: workload cgroup: %s\n", strerror(errno));
        kill(pid, SIGKILL);
        monitor_stop_vm("not usable (cannot place the workload)");
    }
    if (write(go, "g", 1) != 1) {
        kill(pid, SIGKILL);
    }
    close(go);
}

/* The child's side, before exec: wait for init, enter the cgroup namespace
 * rooted at nanosb-workload, move into its /init and mount the namespace's
 * own cgroup2 view over /sys/fs/cgroup. */
static int monitor_enter(int wait_fd)
{
    char c;

    if (monitor_cg < 0) {
        return 0;
    }
    if (read(wait_fd, &c, 1) != 1) {
        return -1;
    }
    close(wait_fd);
    /* unshare(CLONE_NEWCGROUP); the libc wrapper needs _GNU_SOURCE. */
    if (syscall(SYS_unshare, 0x02000000) < 0 ||
        write_at(monitor_cg, MONITOR_WL "/init/cgroup.procs", "0") < 0) {
        return -1;
    }
    close(monitor_cg);
    /* The kernel refuses the same superblock on top of itself: detach the
     * view below first (init keeps its directory fd; nothing else needs
     * the root's view, and it stays out of the workload's reach). */
    if (umount2("/sys/fs/cgroup", MNT_DETACH) < 0 ||
        mount("cgroup2", "/sys/fs/cgroup", "cgroup2",
              MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_RELATIME, NULL) < 0) {
        return -1;
    }
    return 0;
}

/* A pipe for monitor_place / monitor_enter (both ends -1 when unused). */
static void monitor_go_pipe(int p[2])
{
    p[0] = p[1] = -1;
    if (monitor_cg >= 0) {
        if (pipe(p) < 0) {
            monitor_stop_vm("not usable (pipe)");
        }
        fcntl(p[0], F_SETFD, FD_CLOEXEC);
        fcntl(p[1], F_SETFD, FD_CLOEXEC);
    }
}

/* Main's reaper saw `pid` exit: the relay's end stops the VM. */
static void monitor_reaped(pid_t pid)
{
    if (monitor_pid > 0 && pid == monitor_pid) {
        monitor_stop_vm("exited while the VM runs");
    }
}

/*
 * PID 1's reaper while the relay runs: waits for `child` (the workload) and
 * returns its status, but stops the VM as soon as the relay is ending.
 *
 * A dying relay can take seconds to be reapable: its exit releases ~120
 * eBPF links, and each trampoline detach waits for an RCU grace period, so
 * waitpid() alone would let the workload run on meanwhile. The end of the
 * control socket is the signal instead: the relay keeps it as its highest
 * fd, and an exiting task releases its files last-closed first, so the
 * socket ends first on every death, an uncatchable SIGKILL included (the
 * relay also shuts it down itself on every exit path it can catch). Init
 * polls the socket together with a signalfd for SIGCHLD (blocked in PID 1
 * from here on; every child is already forked).
 */
static int monitor_wait_workload(pid_t child)
{
    sigset_t chld;
    int sfd;

    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    sigprocmask(SIG_BLOCK, &chld, NULL);
    sfd = signalfd(-1, &chld, SFD_CLOEXEC | SFD_NONBLOCK);
    if (sfd < 0) {
        printf("nanosandbox: signalfd: %s\n", strerror(errno));
        monitor_stop_vm("cannot be watched");
    }

    long last_check = monotonic_ms();
    int idle = 0;     /* checks without a byte from the relay */
    long kill_at = 0; /* a graceful stop's SIGKILL time (0: none) */

    for (;;) {
        struct pollfd pfd[2] = {
            { .fd = monitor_ctl, .events = POLLIN },
            { .fd = sfd, .events = POLLIN },
        };
        struct signalfd_siginfo si;
        pid_t reaped;
        int st;
        long now;

        while ((reaped = waitpid(-1, &st, WNOHANG)) > 0) {
            if (reaped == child) {
                close(sfd);
                return st;
            }
            monitor_reaped(reaped);
        }
        if (poll(pfd, 2, 100) < 0 && errno != EINTR) {
            continue;
        }
        now = monotonic_ms();
        if (pfd[0].revents) {
            unsigned char b[64];
            ssize_t n = recv(monitor_ctl, b, sizeof(b), MSG_DONTWAIT);
            if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) {
                monitor_stop_vm("exited while the VM runs");
            }
            for (ssize_t i = 0; i < n; i++) {
                idle = 0;
                last_check = now;
                if (b[i] == MONITOR_STOP_BYTE && kill_at == 0) {
                    /* The host stops the sandbox gracefully. */
                    printf("nanosandbox: graceful stop: ending the workload\n");
                    kill(child, SIGTERM);
                    kill_at = now + MONITOR_STOP_GRACE_MS;
                }
            }
        }
        if (now - last_check >= 100) {
            last_check = now;
            if (++idle >= MONITOR_TICK_CHECKS) {
                monitor_stop_vm("stalled (no tick for about 2.5 s)");
            }
        }
        if (kill_at != 0 && now >= kill_at) {
            kill(child, SIGKILL);
            kill_at = -1;
        }
        while (read(sfd, &si, sizeof(si)) == sizeof(si)) {
            /* Drained; the reaper above runs next. */
        }
    }
}

/*
 * Just before the workload starts: the relay must still run (it may have
 * died after its ready byte, while init set up the env file, the exec agent
 * and the network).
 */
static void monitor_check_alive(void)
{
    struct pollfd pfd = { .fd = monitor_ctl, .events = POLLIN };
    int st;

    if (monitor_pid <= 0) {
        return;
    }
    if (waitpid(monitor_pid, &st, WNOHANG) == monitor_pid) {
        monitor_stop_vm("exited before the workload started");
    }
    if (poll(&pfd, 1, 0) > 0) {
        unsigned char c;
        ssize_t n = recv(monitor_ctl, &c, 1, MSG_DONTWAIT);
        if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) {
            monitor_stop_vm("exited before the workload started");
        }
    }
}

/*
 * One pass over `/proc` (init's own mount, `monitor_proc`): SIGKILL every
 * process but init, the relay and kernel threads. Returns how many
 * processes are not gone yet (killed now, or zombies still to be reaped).
 */
static pid_t monitor_last_left = 0;
static char monitor_last_state = '?';

static int monitor_kill_pass(void)
{
    int dfd = dup(monitor_proc);
    DIR *dir;
    struct dirent *ent;
    int left = 0;

    if (dfd < 0) {
        return -1;
    }
    dir = fdopendir(dfd);
    if (!dir) {
        close(dfd);
        return -1;
    }
    rewinddir(dir);
    while ((ent = readdir(dir)) != NULL) {
        char *tail;
        char path[32];
        char stat[512];
        long p = strtol(ent->d_name, &tail, 10);
        int fd;
        ssize_t n;
        char *close_paren;
        char state;
        long ppid;

        if (*tail != '\0' || p <= 2 || p == monitor_pid) {
            continue;
        }
        snprintf(path, sizeof(path), "%ld/stat", p);
        fd = openat(monitor_proc, path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            continue; /* gone meanwhile */
        }
        n = read(fd, stat, sizeof(stat) - 1);
        close(fd);
        if (n <= 0) {
            continue;
        }
        stat[n] = '\0';
        /* "pid (comm) S ppid ...": comm may hold spaces and parentheses. */
        close_paren = strrchr(stat, ')');
        if (!close_paren || sscanf(close_paren + 1, " %c %ld", &state, &ppid) != 2) {
            continue;
        }
        if (ppid == 2) {
            continue; /* a kernel thread */
        }
        left++;
        monitor_last_left = (pid_t)p;
        monitor_last_state = state;
        if (state != 'Z' && state != 'X') {
            kill((pid_t)p, SIGKILL);
        }
    }
    closedir(dir);
    return left;
}

/*
 * The workload ended. First every other process is killed and reaped, so
 * nothing runs during or after the drain (orphans are PID 1's, and a
 * process inside a syscall finishes it before it dies: its records reach
 * the ring before the drain starts). Then init sends 'E' and a nonce; the
 * relay sends every record still in its ring and a final heartbeat, waits
 * for the host's Ack of it, and answers 'D' and the same nonce. Returns
 * only when it did; any other outcome stops the VM as a monitoring failure.
 */
static void monitor_drain(void)
{
    unsigned char req[2];
    unsigned char junk[16];
    long deadline;
    int d, n2;

    if (monitor_pid <= 0) {
        return;
    }
    deadline = monotonic_ms() + MONITOR_REAP_MS;
    for (;;) {
        int left = monitor_kill_pass();
        pid_t r;
        int st;

        if (left < 0) {
            monitor_stop_vm("could not end the workload's processes (no /proc)");
        }
        while ((r = waitpid(-1, &st, WNOHANG)) > 0) {
            if (r == monitor_pid) {
                monitor_stop_vm("exited at the workload's end");
            }
        }
        if (left == 0) {
            break;
        }
        if (monotonic_ms() > deadline) {
            printf("nanosandbox: pid %d (state %c) did not end within 3 s\n",
                   (int)monitor_last_left, monitor_last_state);
            monitor_stop_vm("ran on: the workload's processes did not end within 3 s");
        }
        usleep(2000);
    }

    /* Nothing is left that could have written to the socket; drop any
     * bytes already waiting (no stale answer can pass for this one). */
    for (;;) {
        ssize_t n = recv(monitor_ctl, junk, sizeof(junk), MSG_DONTWAIT);
        if (n > 0) {
            continue;
        }
        if (n == 0) {
            monitor_stop_vm("gone at the workload's end");
        }
        break;
    }

    req[0] = MONITOR_END_BYTE;
    req[1] = (unsigned char)((monotonic_ms() * 2654435761UL) >> 13);
    if (send(monitor_ctl, req, 2, MSG_NOSIGNAL) != 2) {
        monitor_stop_vm("gone at the workload's end");
    }
    {
        long until = monotonic_ms() + MONITOR_DRAIN_MS;
        do {
            long left = until - monotonic_ms();
            d = read_byte_within(monitor_ctl, left > 0 ? (int)left : 0);
            /* Ticks and a late stop request go on meanwhile. */
        } while (d == MONITOR_TICK_BYTE || d == MONITOR_STOP_BYTE);
    }
    if (d == -2) {
        monitor_stop_vm("did not drain within 5 s of the workload's end");
    }
    n2 = read_byte_within(monitor_ctl, 1000);
    if (d != MONITOR_DRAINED_BYTE || n2 != req[1]) {
        monitor_stop_vm("did not drain at the workload's end");
    }
}

/* ── Next-mode: background workload exec agent ─────────────────────────── */

/*
 * Parse KRUN_EXEC_AGENT ("<path>[:<port>]", default port 1024) and
 * background-spawn the in-guest exec agent so it runs *alongside* the PID-1
 * workload. The workload stays PID 1 (preserving the exit-code, stdio, and
 * signal contract); the agent only serves the host vsock exec channel.
 *
 * Runs in the next-mode parent, so PID 1's `waitpid(-1)` reaper collects the
 * agent if it ever dies. The child detaches from PID 1's session and silences
 * its stdio so it never pollutes the workload console or steals its stdin.
 * Returns 0 on success/no-op, -1 on spawn failure (non-fatal to the workload).
 */
static int spawn_exec_agent(void)
{
    const char *spec = getenv("KRUN_EXEC_AGENT");
    char path[PATH_MAX];
    const char *port = "1024";
    char *colon;
    pid_t pid;
    int devnull;

    if (!spec || *spec == '\0') {
        return 0;
    }

    if (strlen(spec) >= sizeof(path)) {
        printf("Warning: KRUN_EXEC_AGENT too long (ignored)\n");
        return -1;
    }
    strncpy(path, spec, sizeof(path) - 1);
    path[sizeof(path) - 1] = '\0';

    colon = strrchr(path, ':');
    if (colon) {
        *colon = '\0';
        port = colon + 1;
    }

    int go[2];
    monitor_go_pipe(go);
    pid = fork();
    if (pid < 0) {
        printf("Warning: exec agent fork failed: %s\n", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        if (go[1] >= 0) {
            close(go[1]);
        }
        if (monitor_enter(go[0]) < 0) {
            _exit(127);
        }
        /* Detach from PID 1's session/controlling terminal. */
        setsid();
        devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        execl(path, path, port, (char *)NULL);
        _exit(127);
    }
    if (go[0] >= 0) {
        close(go[0]);
        monitor_place(pid, go[1]);
    }

    return 0;
}

/* ── Next-mode: static network bring-up ────────────────────────────────── */

/*
 * Parse KRUN_NET_CONFIG JSON object and configure eth0 statically.
 * Format: {"ip":"192.168.127.2/24","gateway":"192.168.127.1","dns":["8.8.8.8"]}
 * Returns 0 on success, -1 on error.
 */
static int configure_static_network(void)
{
    const char *net_config_env = getenv("KRUN_NET_CONFIG");
    if (!net_config_env) {
        return 0; /* nothing to do */
    }

    jsmn_parser parser;
    jsmntok_t tokens[128];
    char *data;
    int num_tokens;
    int ret = -1;
    char *ip_cidr = NULL;
    char *gateway = NULL;
    char *dns_servers = NULL;

    data = strdup(net_config_env);
    if (!data) {
        printf("configure_static_network: strdup failed\n");
        return -1;
    }

    jsmn_init(&parser);
    num_tokens = jsmn_parse(&parser, data, strlen(data), tokens, 128);
    if (num_tokens < 1 || tokens[0].type != JSMN_OBJECT) {
        printf("configure_static_network: KRUN_NET_CONFIG must be a JSON object\n");
        goto cleanup;
    }

    for (int i = 1; i < num_tokens; i += 2) {
        if (jsoneq(data, &tokens[i], "ip") == 0 && (i + 1) < num_tokens) {
            int len = tokens[i + 1].end - tokens[i + 1].start;
            ip_cidr = strndup(data + tokens[i + 1].start, len);
        } else if (jsoneq(data, &tokens[i], "gateway") == 0 && (i + 1) < num_tokens) {
            int len = tokens[i + 1].end - tokens[i + 1].start;
            gateway = strndup(data + tokens[i + 1].start, len);
        } else if (jsoneq(data, &tokens[i], "dns") == 0 && (i + 1) < num_tokens) {
            /* DNS is an array of strings — join with space for resolv.conf */
            if (tokens[i + 1].type == JSMN_ARRAY) {
                int arr_start = i + 2;
                int arr_end = arr_start + tokens[i + 1].size;
                size_t total = 0;
                for (int j = arr_start; j < arr_end && j < num_tokens; j++) {
                    int len = tokens[j].end - tokens[j].start;
                    total += len + 1; /* space or null */
                }
                dns_servers = calloc(1, total + 1);
                if (dns_servers) {
                    size_t pos = 0;
                    for (int j = arr_start; j < arr_end && j < num_tokens; j++) {
                        int len = tokens[j].end - tokens[j].start;
                        if (pos > 0) dns_servers[pos++] = ' ';
                        memcpy(dns_servers + pos, data + tokens[j].start, len);
                        pos += len;
                    }
                }
                i += tokens[i + 1].size;
            }
        }
    }

    if (!ip_cidr) {
        printf("configure_static_network: missing 'ip' field\n");
        goto cleanup;
    }

    /* Parse IP/CIDR */
    char ip_str[64];
    int prefix_len = 24;
    char *slash = strchr(ip_cidr, '/');
    if (slash) {
        *slash = '\0';
        strncpy(ip_str, ip_cidr, sizeof(ip_str) - 1);
        prefix_len = atoi(slash + 1);
    } else {
        strncpy(ip_str, ip_cidr, sizeof(ip_str) - 1);
    }
    ip_str[sizeof(ip_str) - 1] = '\0';

    /* Compute netmask from prefix length */
    struct in_addr netmask_addr;
    uint32_t mask = prefix_len ? ~((1 << (32 - prefix_len)) - 1) : 0;
    netmask_addr.s_addr = htonl(mask);

    /* Open a socket for ioctl */
    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) {
        perror("configure_static_network: socket");
        goto cleanup;
    }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, "eth0", IFNAMSIZ);

    /* Bring eth0 up */
    if (ioctl(sockfd, SIOCGIFFLAGS, &ifr) == 0) {
        ifr.ifr_flags |= IFF_UP;
        if (ioctl(sockfd, SIOCSIFFLAGS, &ifr) < 0) {
            perror("configure_static_network: SIOCSIFFLAGS");
            close(sockfd);
            goto cleanup;
        }
    }

    /* Set IP address */
    struct sockaddr_in *addr = (struct sockaddr_in *)&ifr.ifr_addr;
    addr->sin_family = AF_INET;
    if (inet_pton(AF_INET, ip_str, &addr->sin_addr) <= 0) {
        printf("configure_static_network: invalid IP '%s'\n", ip_str);
        close(sockfd);
        goto cleanup;
    }
    if (ioctl(sockfd, SIOCSIFADDR, &ifr) < 0) {
        perror("configure_static_network: SIOCSIFADDR");
        close(sockfd);
        goto cleanup;
    }

    /* Set netmask */
    struct sockaddr_in *nm = (struct sockaddr_in *)&ifr.ifr_netmask;
    nm->sin_family = AF_INET;
    nm->sin_addr = netmask_addr;
    if (ioctl(sockfd, SIOCSIFNETMASK, &ifr) < 0) {
        perror("configure_static_network: SIOCSIFNETMASK");
        close(sockfd);
        goto cleanup;
    }

    close(sockfd);

    /* Set default gateway via route ioctl */
    if (gateway) {
        int rt_sockfd = socket(AF_INET, SOCK_DGRAM, 0);
        if (rt_sockfd >= 0) {
            struct rtentry route;
            memset(&route, 0, sizeof(route));

            struct sockaddr_in *rt_dst = (struct sockaddr_in *)&route.rt_dst;
            rt_dst->sin_family = AF_INET;
            rt_dst->sin_addr.s_addr = INADDR_ANY;

            struct sockaddr_in *rt_gw = (struct sockaddr_in *)&route.rt_gateway;
            rt_gw->sin_family = AF_INET;
            inet_pton(AF_INET, gateway, &rt_gw->sin_addr);

            struct sockaddr_in *rt_mask = (struct sockaddr_in *)&route.rt_genmask;
            rt_mask->sin_family = AF_INET;
            rt_mask->sin_addr.s_addr = INADDR_ANY;

            route.rt_flags = RTF_UP | RTF_GATEWAY;
            route.rt_dev = "eth0";

            if (ioctl(rt_sockfd, SIOCADDRT, &route) < 0) {
                /* EEXIST means route already exists — not an error */
                if (errno != EEXIST) {
                    perror("configure_static_network: SIOCADDRT");
                }
            }
            close(rt_sockfd);
        }
    }

    /* Write /etc/resolv.conf */
    if (dns_servers) {
        if (mkdir("/etc", 0755) < 0 && errno != EEXIST) {
            perror("configure_static_network: mkdir(/etc)");
            goto cleanup;
        }

        FILE *resolv = fopen("/etc/resolv.conf", "w");
        if (resolv) {
            fprintf(resolv, "# Generated by libkrun init (next-mode)\n");
            char *dns_token = strtok(dns_servers, " ");
            while (dns_token) {
                fprintf(resolv, "nameserver %s\n", dns_token);
                dns_token = strtok(NULL, " ");
            }
            fclose(resolv);
            printf("configure_static_network: wrote /etc/resolv.conf\n");
        } else {
            perror("configure_static_network: fopen(/etc/resolv.conf)");
        }
    }

    printf("configure_static_network: eth0 configured with IP %s\n", ip_cidr);
    ret = 0;

cleanup:
    free(data);
    free(ip_cidr);
    free(gateway);
    free(dns_servers);
    return ret;
}
#endif

int main(int argc, char **argv)
{
    struct ifreq ifr;
    int sockfd;
    int status;
    int saved_errno;
    bool init_pid1 = false;
    char localhost[] = "localhost\0";
    char *hostname;
    char *krun_home;
    char *krun_term;
    char *krun_init;
#if __linux__
    char *krun_dhcp;
    int fd;
    char *krun_root;
    char *krun_root_fstype;
    char *krun_root_options;
#endif
    char *env_init_pid1;
    char *config_workdir, *env_workdir;
    char *rlimits;
    char *config_uid, *config_gid;
    char **config_argv, **exec_argv;
    const char *config_file;
#if __FreeBSD__
    bool config_file_mounted = false;

    open_console();
#endif

#ifdef TDX
    if (mkdir("/tmp", 0755) < 0 && errno != EEXIST) {
        perror("mkdir(/tmp)");
        exit(-1);
    }
    if (mkdir("/tmp/vda", 0755) < 0 && errno != EEXIST) {
        perror("mkdir(/tmp/vda)");
        exit(-1);
    }
    if (mount("/dev/vda", "/tmp/vda", "ext4", MS_RELATIME, NULL) < 0) {
        perror("mount(/dev/vda)");
        exit(-1);
    }
    chdir("/tmp/vda");
    if (mount(".", "/", NULL, MS_MOVE, NULL) < 0) {
        perror("remount root");
        exit(-1);
    }
    chroot(".");

#endif

#ifdef SEV
    if (chroot_luks() < 0) {
        printf("Couldn't switch to LUKS volume, bailing out\n");
        exit(-1);
    }
#endif
#if __linux__
    bool no_console = fcntl(STDOUT_FILENO, F_GETFD) < 0;
    // (Where the root has no /dev yet, again once it has.)
    open_std_fds();
#endif
    if (mount_filesystems() < 0) {
        printf("Couldn't mount filesystems, bailing out\n");
        // nanosandbox: without a code the host takes this for a success.
        set_exit_code(125);
        exit(-2);
    }

#if __linux__
    open_std_fds();
    wait_for_console_ports(no_console);
    krun_root = clone_str(getenv("KRUN_BLOCK_ROOT_DEVICE"));
    if (krun_root) {
        if (mkdir("/newroot", 0755) < 0 && errno != EEXIST) {
            perror("mkdir(/newroot)");
            set_exit_code(125);
            exit(-1);
        }

        krun_root_fstype = clone_str(getenv("KRUN_BLOCK_ROOT_FSTYPE"));
        krun_root_options = clone_str(getenv("KRUN_BLOCK_ROOT_OPTIONS"));

        if (try_mount(krun_root, "/newroot", krun_root_fstype, 0,
                      krun_root_options) < 0) {
            perror("mount KRUN_BLOCK_ROOT_DEVICE");
            set_exit_code(125);
            exit(-1);
        }
        free(krun_root);
        free(krun_root_fstype);
        free(krun_root_options);

        // nanosandbox: the virtiofs root, to report a failure after the switch.
        int old_root = open("/", O_RDONLY | O_CLOEXEC);

        chdir("/newroot");

        if (mount(".", "/", NULL, MS_MOVE, NULL) < 0) {
            perror("remount root");
            set_exit_code(125);
            exit(-1);
        }
        chroot(".");

        // we must mount filesystems again after chrooting
        if (mount_filesystems() < 0) {
            printf("Couldn't mount filesystems, bailing out\n");
            if (ioctl(old_root, KRUN_EXIT_CODE_IOCTL, 125) < 0) {
                perror("Error using the ioctl to set the exit code");
            }
            exit(-2);
        }
        if (old_root >= 0) {
            close(old_root);
        }
    }

    if (mount(NULL, "/", NULL, MS_REC | MS_SHARED, NULL) < 0) {
        perror("Couldn't set shared propagation on the root mount");
        set_exit_code(125);
        exit(-1);
    }
#endif

    /* ── Next-mode: extra virtiofs mounts ────────────────────────────── */
#if __linux__
    {
        char *next_mode = getenv("KRUN_NEXT_MODE");
        if (next_mode && strcmp(next_mode, "1") == 0) {
            if (mount_extra_virtiofs() < 0) {
                printf("Warning: extra virtiofs mounts failed (continuing)\n");
            }
            /* Before the env file: the relay never inherits workload
             * secrets. Fails closed (stops the VM) when it cannot run. */
            spawn_monitor_relay();
            monitor_prepare_cgroups();
            if (load_env_file() < 0) {
                printf("Warning: env file load failed (continuing)\n");
            }
            if (spawn_exec_agent() < 0) {
                printf("Warning: exec agent launch failed (continuing)\n");
            }
        }
    }
#endif

    setsid();
    ioctl(0, TIOCSCTTY, 1);

#if __FreeBSD__
    setlogin("root");
#endif

    sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd >= 0) {
        memset(&ifr, 0, sizeof ifr);
        strncpy(ifr.ifr_name, "lo", IFNAMSIZ);
        ifr.ifr_flags |= IFF_UP;
        ioctl(sockfd, SIOCSIFFLAGS, &ifr);

#if __linux__
        krun_dhcp = getenv("KRUN_DHCP");
        if (krun_dhcp && strcmp(krun_dhcp, "1") == 0) {
            memset(&ifr, 0, sizeof ifr);
            strncpy(ifr.ifr_name, "eth0", IFNAMSIZ);
            if (ioctl(sockfd, SIOCGIFFLAGS, &ifr) == 0) {
                /* eth0 exists, bring it up first */
                ifr.ifr_flags |= IFF_UP;
                ioctl(sockfd, SIOCSIFFLAGS, &ifr);

                /* Configure eth0 with DHCP */
                if (do_dhcp("eth0") != 0) {
                    printf("Warning: DHCP configuration for eth0 failed\n");
                }
            }
        }

        /* ── Next-mode: static network bring-up ──────────────────────── */
        {
            char *next_mode = getenv("KRUN_NEXT_MODE");
            if (next_mode && strcmp(next_mode, "1") == 0) {
                if (configure_static_network() < 0) {
                    printf("Warning: static network configuration failed (continuing)\n");
                }
            }
        }
#endif

        close(sockfd);
    }

#if __linux__
    if (tsi_enabled()) {
        if (enable_dummy_interface() < 0) {
            printf("Warning: Couldn't enable dummy interface\n");
        }
    }
#endif

    config_argv = NULL;
    config_workdir = NULL;
    config_uid = NULL;
    config_gid = NULL;

    config_file = getenv("KRUN_CONFIG");

#if __FreeBSD__
    if (!config_file) {
        config_file_mounted = config_file_from_iso(&config_file);
    }
#endif

    if (!config_file) {
        config_file = CONFIG_FILE_PATH;
    }

    config_parse_file(&config_argv, &config_workdir, &config_uid, &config_gid,
                      config_file);

#if __linux__
    /*
     * nanosandbox: the host writes the workload-user file (KRUN_CONFIG,
     * `/.nanosb_user.json`) into the shared rootfs, where it may show the
     * host user's uid, which can be the workload's own. The root exec agent
     * reads it to pick the uid for exec sessions, so the workload must never
     * be able to rewrite it: make it root-owned and read-only before any
     * workload process exists (activity-monitoring design §6.6, item 3).
     */
    if (getenv("KRUN_NEXT_MODE") && config_uid) {
        if (chown(config_file, 0, 0) != 0 || chmod(config_file, 0444) != 0) {
            printf("Warning: cannot make %s root-owned: %s\n", config_file,
                   strerror(errno));
        }
    }
#endif

#if __FreeBSD__
    if (config_file_mounted) {
        unmount_config_iso();
    }
#endif

    krun_home = getenv("KRUN_HOME");
    if (krun_home) {
        setenv("HOME", krun_home, 1);
    }

    krun_term = getenv("KRUN_TERM");
    if (krun_term) {
        setenv("TERM", krun_term, 1);
    }

    hostname = getenv("HOSTNAME");
    if (hostname) {
        sethostname(hostname, strlen(hostname));
    } else {
        sethostname(&localhost[0], strlen(localhost));
    }

    rlimits = getenv("KRUN_RLIMITS");
    if (rlimits) {
        set_rlimits(rlimits);
    }

    env_workdir = getenv("KRUN_WORKDIR");
    if (env_workdir) {
        chdir(env_workdir);
    } else if (config_workdir) {
        chdir(config_workdir);
    }

    exec_argv = argv;
    krun_init = getenv("KRUN_INIT");
    if (krun_init) {
        exec_argv[0] = clone_str(krun_init);
    } else if (config_argv) {
        exec_argv = config_argv;
    } else {
        exec_argv[0] = &DEFAULT_KRUN_INIT[0];
    }

    env_init_pid1 = getenv("KRUN_INIT_PID1");
    if (env_init_pid1 && *env_init_pid1 == '1') {
        init_pid1 = true;
    }

#ifdef __TIMESYNC__
    if (fork() == 0) {
#if __linux__
        /* nanosandbox: no copy of the relay's control socket or /proc fd. */
        if (monitor_ctl >= 0) {
            close(monitor_ctl);
        }
        if (monitor_proc >= 0) {
            close(monitor_proc);
        }
#endif
        clock_worker();
        _exit(1);
    }
#endif

#if __linux__
    /* With the relay running, PID 1 stays init: it supervises the relay. */
    if (init_pid1 && monitor_pid > 0) {
        printf("nanosandbox: KRUN_INIT_PID1 ignored while the kernel-sensor relay runs\n");
        init_pid1 = false;
    }
#endif
    // nanosandbox: see report_workload_ran(). Not as PID 1: nobody is left to
    // report it.
    int ran[2] = { -1, -1 };
    if (init_pid1) {
        goto exec_init;
    }

#if __linux__
    // nanosandbox: the relay must still run when the workload starts.
    monitor_check_alive();
#endif

    int wl_go[2] = { -1, -1 };
#if __linux__
    monitor_go_pipe(wl_go);
#endif
    if (pipe(ran) == 0) {
        fcntl(ran[0], F_SETFD, FD_CLOEXEC);
        fcntl(ran[1], F_SETFD, FD_CLOEXEC);
    } else {
        perror("pipe");
        ran[0] = ran[1] = -1;
    }
    // We need to fork ourselves, because pid 1 cannot doesn't receive SIGINT
    // signal
    int child = fork();
    if (child < 0) {
        perror("fork");
        set_exit_code(125);
        exit(125);
    }
    if (child == 0) { // child
#if __linux__
        if (wl_go[1] >= 0) {
            close(wl_go[1]);
        }
        if (monitor_enter(wl_go[0]) < 0) {
            printf("nanosandbox: cannot enter the workload's cgroup: %s\n", strerror(errno));
            exit(125);
        }
#endif
    exec_init:
#if __FreeBSD__
        open_console();
#else
        if (setup_redirects() < 0) {
            exit(125);
        }
#endif
        scrub_workload_env();

        // Set group first as otherwise we don't have permission to set user
        if (config_gid) {
            setgid_wrapper(config_gid);
        }
        if (config_uid) {
            setuid_wrapper(config_uid);
        }

        if (ran[1] >= 0 && write(ran[1], "1", 1) != 1) {
            perror("write");
        }
        if (execvp(exec_argv[0], exec_argv) < 0) {
            saved_errno = errno;
            printf("Couldn't execute '%s' inside the vm: %s\n", exec_argv[0],
                   strerror(errno));
            if (ran[1] >= 0 && write(ran[1], "0", 1) != 1) {
                perror("write");
            }
            // Use the same exit code as chroot and podman do.
            if (saved_errno == ENOENT) {
                exit(127);
            } else {
                exit(126);
            }
        }
    } else { // parent
#if __linux__
        if (wl_go[0] >= 0) {
            close(wl_go[0]);
            monitor_place(child, wl_go[1]);
        }
#endif
        if (ran[1] >= 0) {
            close(ran[1]);
            report_workload_ran(ran[0]);
        }
        // Wait until the workload's entrypoint has exited, ignoring any other
        // children.
#if __linux__
        // nanosandbox: with the kernel-sensor relay running, its end stops
        // the VM (monitor_wait_workload); without it, as before.
        if (monitor_pid > 0) {
            status = monitor_wait_workload(child);
            // The relay sends what the workload did last first.
            monitor_drain();
        } else
#endif
        while (waitpid(-1, &status, 0) != child) {
            // Not the first child, ignore it.
        };

        // The workload's entrypoint has exited, record its exit code and exit
        // ourselves.
        if (WIFEXITED(status)) {
            set_exit_code(WEXITSTATUS(status));
        } else if (WIFSIGNALED(status)) {
            set_exit_code(WTERMSIG(status) + 128);
        }

        sync();
#if __linux__
        reboot(LINUX_REBOOT_CMD_RESTART);
#endif
    }

    return 0;
}
