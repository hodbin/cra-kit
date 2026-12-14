/* Minimal application: hashes a message with the PSA Crypto API provided
 * by mbed TLS and prints the version of the vendored JSON library. Only
 * used to produce recorded build outputs for cra-kit tests. */
#include <stdio.h>
#include <string.h>
#include <zephyr/kernel.h>
#include <psa/crypto.h>
#include "cJSON.h"

int main(void)
{
	const char msg[] = "cra-kit";
	uint8_t digest[32];
	size_t len = 0;

	if (psa_crypto_init() != PSA_SUCCESS) {
		return 1;
	}
	psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)msg, strlen(msg),
			 digest, sizeof(digest), &len);
	printf("sha256[0]=%02x cJSON %s\n", digest[0], cJSON_Version());
	return 0;
}
