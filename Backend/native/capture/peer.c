// The signed Network Extension creates both the control connection and the
// per-flow sockets. A PID or a pathname alone cannot identify that process.
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <mach/message.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>

_Static_assert(sizeof(audit_token_t) == 8 * sizeof(uint32_t), "unexpected audit token size");

bool flow_capture_token(int socket, uint32_t out[8]) {
    audit_token_t token = {0};
    socklen_t size = sizeof(token);
    if (getsockopt(socket, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &size) != 0 ||
        size != sizeof(token)) return false;
    memcpy(out, &token, sizeof(token));
    return true;
}

bool flow_capture_verify(const uint32_t token[8]) {
    const CFStringRef expression = CFSTR("anchor apple generic and "
        "identifier \"org.mitmproxy.macos-redirector.network-extension\" and "
        "certificate leaf[subject.OU] = \"S8XHQB96PW\"");
    bool valid = false;
    SecCodeRef code = NULL;
    SecRequirementRef requirement = NULL;
    CFDataRef audit = CFDataCreate(NULL, (const UInt8 *)token, sizeof(audit_token_t));
    if (!audit) return false;
    const void *keys[] = { kSecGuestAttributeAudit };
    const void *values[] = { audit };
    CFDictionaryRef attributes = CFDictionaryCreate(NULL, keys, values, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (attributes &&
        SecCodeCopyGuestWithAttributes(NULL, attributes, kSecCSDefaultFlags, &code) == errSecSuccess &&
        SecRequirementCreateWithString(expression, kSecCSDefaultFlags, &requirement) == errSecSuccess) {
        valid = SecCodeCheckValidity(code, kSecCSDefaultFlags, requirement) == errSecSuccess;
    }
    if (requirement) CFRelease(requirement);
    if (code) CFRelease(code);
    if (attributes) CFRelease(attributes);
    CFRelease(audit);
    return valid;
}
