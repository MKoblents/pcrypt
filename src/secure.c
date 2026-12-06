#include "pcrypt/secure.h"

#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

int secure_random(uint8_t *buffer, size_t size)
{
    if (!buffer && size != 0) {
        return 0;
    }

    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        return 0;
    }

    size_t offset = 0;
    while (offset < size) {
        ssize_t received = read(fd, buffer + offset, size - offset);
        if (received < 0 && errno == EINTR) {
            continue;
        }
        if (received <= 0) {
            close(fd);
            return 0;
        }
        offset += (size_t)received;
    }

    if (close(fd) != 0) {
        return 0;
    }
    return 1;
}

void secure_zero(void *buffer, size_t size)
{
    volatile uint8_t *p = (volatile uint8_t *)buffer;
    while (size-- != 0) {
        *p++ = 0;
    }
}

int secure_equal(const uint8_t *left, const uint8_t *right, size_t size)
{
    uint8_t difference = 0;
    for (size_t i = 0; i < size; ++i) {
        difference |= (uint8_t)(left[i] ^ right[i]);
    }
    return difference == 0;
}
