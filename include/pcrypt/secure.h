#ifndef PCRYPT_SECURE_H
#define PCRYPT_SECURE_H

#include <stddef.h>
#include <stdint.h>

int secure_random(uint8_t *buffer, size_t size);
void secure_zero(void *buffer, size_t size);
int secure_equal(const uint8_t *left, const uint8_t *right, size_t size);

#endif
