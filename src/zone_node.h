#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// wait_ms is how long the caller waits for discoLookup; 0 keeps the shim's own wait.
char* rln_zone_node_call(const char* method, const char* args_json, int64_t wait_ms);
void rln_zone_node_free(char* reply);

#ifdef __cplusplus
}
#endif
