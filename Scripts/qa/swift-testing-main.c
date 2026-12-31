// SwiftPM's installed test launcher can be arm64-only. Load the project's
// own x86_64 test bundle in an x86_64 process, never in the app or helper.
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int matches(const char *path, const char *suffix) {
    size_t n = strlen(path), m = strlen(suffix);
    return n > m && !strcmp(path + n - m, suffix);
}

int main(int argc, char **argv) {
    const char *path = getenv("FLOW_QA_BUNDLE");
    if (!path || *path != '/' ||
        !(matches(path, "/FlowMeterTests.xctest/Contents/MacOS/FlowMeterTests") ||
          matches(path, "/FlowMeterPackageTests.xctest/Contents/MacOS/FlowMeterPackageTests"))) return 2;
    void *bundle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!bundle) {
        fprintf(stderr, "%s\n", dlerror());
        return 2;
    }
    int (*entry)(int, char **) = dlsym(bundle, "main");
    if (!entry || entry == main) return 2;
    return entry(argc, argv);
}
