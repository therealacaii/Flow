#ifndef FLOW_POLICY_H
#define FLOW_POLICY_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    FLOW_POLICY_MAX_INPUT = 1048576,
    FLOW_POLICY_OUTPUT_CAPACITY = 256,
    FLOW_ROUTES_MAX_INPUT = 262144,
    FLOW_POLICY_INVALID_ARGUMENT = -1,
    FLOW_POLICY_INVALID_REQUEST = -2,
    FLOW_POLICY_SHORT_BUFFER = -3,
    FLOW_POLICY_INTERNAL_ERROR = -4
};

/* UTF-8 {"policy":{"rules":[],"fallback":"proxy"},"query":{}}.
 * Caller owns both buffers. Pass len readable bytes and capacity writable
 * bytes. Returns the positive byte count of the UTF-8 decision (no trailing
 * NUL), or a negative error code with output unchanged. No pointers retained.
 * Synchronous preview only; check cancellation before calling and before
 * consuming the decision. Never apply a route on error or uncertainty. */
int32_t flow_policy_preview_v1(const uint8_t *input, size_t len,
                               uint8_t *output, size_t capacity);

/* Strict validation before showing a local mapping UI. Zero means valid;
 * a negative code rejects the entire document. No pointers retained. */
int32_t flow_routes_validate_v1(const uint8_t *input, size_t len);

#ifdef __cplusplus
}
#endif
#endif
