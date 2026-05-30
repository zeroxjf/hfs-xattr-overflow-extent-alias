#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <unistd.h>

static void usage(const char *prog) {
    fprintf(stderr, "usage: %s <get|set|remove|list> <path> [attr] [len] [fill_byte]\n", prog);
}

static int parse_fill_byte(const char *text) {
    if (!text) {
        return -1;
    }
    char *end = NULL;
    errno = 0;
    unsigned long value = strtoul(text, &end, 0);
    if (errno || end == text || *end || value > 0xff) {
        fprintf(stderr, "invalid fill_byte: %s\n", text);
        return -2;
    }
    return (int)value;
}

static void fill_pattern(unsigned char *buf, size_t len, int fill_byte) {
    if (fill_byte >= 0) {
        memset(buf, fill_byte, len);
        return;
    }
    for (size_t i = 0; i < len; i++) {
        buf[i] = (unsigned char)('A' + (i % 26));
    }
}

static void dump_prefix(const unsigned char *buf, size_t len) {
    size_t n = len < 32 ? len : 32;
    printf("prefix=");
    for (size_t i = 0; i < n; i++) {
        printf("%02x", buf[i]);
    }
    printf("\n");
    if (len > 32) {
        const unsigned char *tail = buf + len - n;
        printf("suffix=");
        for (size_t i = 0; i < n; i++) {
            printf("%02x", tail[i]);
        }
        printf("\n");
    }
    if (len > 0x10000) {
        size_t off = 0x10000;
        n = len - off < 32 ? len - off : 32;
        printf("at_0x10000=");
        for (size_t i = 0; i < n; i++) {
            printf("%02x", buf[off + i]);
        }
        printf("\n");
    }
}

int main(int argc, char **argv) {
    if (argc < 3) {
        usage(argv[0]);
        return 2;
    }

    const char *mode = argv[1];
    const char *path = argv[2];
    const char *attr = argc > 3 ? argv[3] : NULL;
    size_t len = argc > 4 ? strtoull(argv[4], NULL, 0) : 0x10000;
    int fill_byte = parse_fill_byte(argc > 5 ? argv[5] : NULL);
    if (fill_byte == -2) {
        return 2;
    }

    if (strcmp(mode, "list") == 0) {
        printf("begin_list path=%s\n", path);
        fflush(stdout);
        errno = 0;
        ssize_t need = listxattr(path, NULL, 0, 0);
        printf("listxattr_size=%zd errno=%d (%s)\n", need, errno, strerror(errno));
        if (need <= 0) {
            return need < 0;
        }
        char *names = calloc(1, (size_t)need + 1);
        if (!names) {
            perror("calloc");
            return 1;
        }
        errno = 0;
        ssize_t got = listxattr(path, names, (size_t)need, 0);
        printf("listxattr=%zd errno=%d (%s)\n", got, errno, strerror(errno));
        for (ssize_t off = 0; got > 0 && off < got;) {
            const char *name = names + off;
            printf("name=%s\n", name);
            off += (ssize_t)strlen(name) + 1;
        }
        free(names);
        return got < 0;
    }

    if (!attr) {
        usage(argv[0]);
        return 2;
    }

    if (strcmp(mode, "get") == 0) {
        printf("begin_get path=%s attr=%s len=%zu\n", path, attr, len);
        fflush(stdout);
        errno = 0;
        ssize_t need = getxattr(path, attr, NULL, 0, 0, 0);
        printf("getxattr_size=%zd errno=%d (%s)\n", need, errno, strerror(errno));
        unsigned char *buf = calloc(1, len ? len : 1);
        if (!buf) {
            perror("calloc");
            return 1;
        }
        errno = 0;
        ssize_t got = getxattr(path, attr, buf, len, 0, 0);
        printf("getxattr=%zd len=%zu errno=%d (%s)\n", got, len, errno, strerror(errno));
        if (got > 0) {
            dump_prefix(buf, (size_t)got);
        }
        free(buf);
        return got < 0;
    }

    if (strcmp(mode, "set") == 0) {
        unsigned char *buf = malloc(len ? len : 1);
        if (!buf) {
            perror("malloc");
            return 1;
        }
        fill_pattern(buf, len, fill_byte);
        printf("begin_set path=%s attr=%s len=%zu\n", path, attr, len);
        fflush(stdout);
        errno = 0;
        int rc = setxattr(path, attr, buf, len, 0, 0);
        printf("setxattr=%d len=%zu errno=%d (%s)\n", rc, len, errno, strerror(errno));
        free(buf);
        return rc != 0;
    }

    if (strcmp(mode, "remove") == 0) {
        printf("begin_remove path=%s attr=%s\n", path, attr);
        fflush(stdout);
        errno = 0;
        int rc = removexattr(path, attr, 0);
        printf("removexattr=%d errno=%d (%s)\n", rc, errno, strerror(errno));
        return rc != 0;
    }

    usage(argv[0]);
    return 2;
}
