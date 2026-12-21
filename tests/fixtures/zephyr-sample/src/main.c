/* Minimal application: hashes a message with mbed TLS and prints the
 * version of the vendored JSON library. Only used to produce recorded
 * build outputs for cra-kit tests. */
#include <stdio.h>
#include <string.h>
#include <zephyr/kernel.h>
#include <mbedtls/sha256.h>
#include "cJSON.h"

int main(void)
{
	const char msg[] = "cra-kit";
	unsigned char digest[32];

	mbedtls_sha256((const unsigned char *)msg, strlen(msg), digest, 0);
	printf("sha256[0]=%02x cJSON %s\n", digest[0], cJSON_Version());
	return 0;
}
