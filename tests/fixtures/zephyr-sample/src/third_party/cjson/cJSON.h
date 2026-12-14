/* Stub of the vendored cJSON library (https://github.com/DaveGamble/cJSON).
 * Only the version macros and one function are kept: enough for cra-kit
 * fixtures, not a usable JSON parser. */
#ifndef cJSON__h
#define cJSON__h

#define CJSON_VERSION_MAJOR 1
#define CJSON_VERSION_MINOR 7
#define CJSON_VERSION_PATCH 18

const char *cJSON_Version(void);

#endif
