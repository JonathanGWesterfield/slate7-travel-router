/* One IPv4 DNS query through an explicitly bound Linux interface. */
#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static unsigned number(const unsigned char *p)
{
    return ((unsigned)p[0] << 8) | p[1];
}

static size_t skip_name(const unsigned char *packet, size_t pos, size_t length)
{
    while (pos < length) {
        unsigned size = packet[pos++];
        if (size == 0)
            return pos;
        if ((size & 0xc0) == 0xc0)
            return pos < length ? pos + 1 : 0;
        if (size > 63 || size > length - pos)
            return 0;
        pos += size;
    }
    return 0;
}

static size_t encode_question(unsigned char *query, const char *name)
{
    size_t pos = 12;
    while (*name) {
        size_t size = strcspn(name, ".");
        if (size == 0 || size > 63 || pos + 1 + size > 266)
            return 0;
        query[pos++] = (unsigned char)size;
        memcpy(query + pos, name, size);
        pos += size;
        name += size;
        if (*name == '.')
            name++;
    }
    query[pos++] = 0;
    query[pos++] = 0;
    query[pos++] = 1; /* A */
    query[pos++] = 0;
    query[pos++] = 1; /* IN */
    return pos;
}

int main(int argc, char **argv)
{
    struct sockaddr_in resolver = {.sin_family = AF_INET, .sin_port = htons(53)};
    if (argc != 4 || inet_pton(AF_INET, argv[2], &resolver.sin_addr) != 1)
        return 2;
    struct timespec now = {0};
    clock_gettime(CLOCK_MONOTONIC, &now);
    unsigned id = ((unsigned)now.tv_nsec ^ (unsigned)getpid()) & 0xffff;
    unsigned char query[512] = {(unsigned char)(id >> 8), (unsigned char)id, 1, 0, 0, 1};
    size_t len = encode_question(query, argv[3]);
    if (!len)
        return 2;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    const struct timeval timeout = {.tv_sec = 1};
    if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, argv[1], strlen(argv[1]) + 1) < 0 ||
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0 ||
        connect(fd, (struct sockaddr *)&resolver, sizeof(resolver)) < 0 || send(fd, query, len, 0) != (ssize_t)len) {
        perror("bound DNS setup or send");
        return 1;
    }
    unsigned char response[512];
    ssize_t received = recv(fd, response, sizeof(response), 0);
    int receive_error = errno;
    close(fd);
    if (received < 0) {
        fprintf(stderr, "bound DNS receive: %s\n", strerror(receive_error));
        return 1;
    }
    if (received < 12 || number(response) != id || !(response[2] & 0x80) || number(response + 4) != 1)
        return 1;
    size_t size = (size_t)received;
    size_t pos = skip_name(response, 12, size);
    if (!pos || pos + 4 > size)
        return 1;
    printf("rcode=%u\n", response[3] & 15);
    pos += 4;
    for (unsigned i = 0; i < number(response + 6); i++) {
        pos = skip_name(response, pos, size);
        if (!pos || pos + 10 > size)
            return 1;
        unsigned type = number(response + pos);
        unsigned klass = number(response + pos + 2);
        unsigned data_len = number(response + pos + 8);
        pos += 10;
        if (pos + data_len > size)
            return 1;
        if (type == 1 && klass == 1 && data_len == 4) {
            char answer[INET_ADDRSTRLEN];
            if (inet_ntop(AF_INET, response + pos, answer, sizeof(answer)))
                puts(answer);
        }
        pos += data_len;
    }
    return 0;
}
