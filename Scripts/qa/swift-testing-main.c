// SwiftPM's installed test launcher can be arm64-only. Load the project's
// own x86_64 test bundle in an x86_64 process, never in the app or helper.
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    const char *path = getenv("FLOW_QA_BUNDLE");
    const char suffix[] = "/FlowMeterTests.xctest/Contents/MacOS/FlowMeterTests";
    if (!path || *path != '/' || strlen(path) <= strlen(suffix) ||
        strcmp(path + strlen(path) - strlen(suffix), suffix)) return 2;
    void *bundle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!bundle) {
        fprintf(stderr, "%s\n", dlerror());
        return 2;
    }
    int (*entry)(int, char **) = dlsym(bundle, "main");
    if (!entry || entry == main) return 2;
    return entry(argc, argv);
}
