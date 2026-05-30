#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

static void usage(const char *argv0)
{
    fprintf(stderr, "usage: %s <old-dir> [count] [file-size]\n", argv0);
}

static int raise_nofile(size_t wanted)
{
    struct rlimit lim;
    rlim_t target;

    if (getrlimit(RLIMIT_NOFILE, &lim) != 0) {
        perror("getrlimit");
        return -1;
    }
    target = (rlim_t)(wanted + 64);
    if (lim.rlim_max != RLIM_INFINITY && target > lim.rlim_max) {
        target = lim.rlim_max;
    }
    if (lim.rlim_cur < target) {
        lim.rlim_cur = target;
        if (setrlimit(RLIMIT_NOFILE, &lim) != 0) {
            perror("setrlimit");
        }
    }
    return 0;
}

static int write_full(int fd, const void *buf, size_t len)
{
    const uint8_t *p = buf;
    size_t done = 0;

    while (done < len) {
        ssize_t n = write(fd, p + done, len - done);
        if (n <= 0) {
            return -1;
        }
        done += (size_t)n;
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *old_dir;
    size_t count = 1024;
    size_t file_size = 4096;
    uint8_t *buf;
    size_t created = 0;

    if (argc < 2 || argc > 4) {
        usage(argv[0]);
        return 2;
    }
    old_dir = argv[1];
    if (argc >= 3) {
        count = strtoull(argv[2], NULL, 0);
    }
    if (argc >= 4) {
        file_size = strtoull(argv[3], NULL, 0);
    }
    if (!count || !file_size) {
        usage(argv[0]);
        return 2;
    }
    (void)raise_nofile(128);
    if (mkdir(old_dir, 0700) != 0 && errno != EEXIST) {
        perror("mkdir old_dir");
        return 1;
    }
    buf = malloc(file_size);
    if (!buf) {
        perror("malloc");
        return 1;
    }
    for (size_t i = 0; i < count; i++) {
        char path[1024];
        int fd;

        memset(buf, 'F', file_size);
        if (file_size >= 32) {
            snprintf((char *)buf, 32, "HFSFILE%08zu", i);
        }
        snprintf(path, sizeof(path), "%s/blob_%08zu", old_dir, i);
        fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
        if (fd < 0) {
            printf("[!] open idx=%zu errno=%d (%s)\n", i, errno, strerror(errno));
            break;
        }
        if (write_full(fd, buf, file_size) != 0) {
            printf("[!] write idx=%zu errno=%d (%s)\n", i, errno, strerror(errno));
            close(fd);
            break;
        }
        (void)fsync(fd);
        close(fd);
        created++;
        if (i < 8 || ((i + 1) % 128) == 0) {
            printf("[*] created idx=%zu path=%s\n", i, path);
        }
    }
    free(buf);
    printf("[*] oldfile-prepare summary created=%zu\n", created);
    return created == count ? 0 : 1;
}
