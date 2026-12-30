#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Scripted per test through files beside the image:
 *   <image>.<plugin>.fail   exit 1, as a crashed plugin does
 *   <image>.<plugin>.jsonl  printed verbatim as the plugin's rows */
static FILE* beside(const char* image, const char* plugin, const char* ext) {
    char path[4096];
    snprintf(path, sizeof path, "%s.%s.%s", image, plugin, ext);
    return fopen(path, "rb");
}

int main(int argc, char** argv) {
    /* Detect plugin id anywhere in argv. */
    int is_info = 0;
    const char* image = NULL;
    for (int i = 1; i < argc; i++) {
        if (strstr(argv[i], "windows.info.Info") != NULL) { is_info = 1; }
        if (strcmp(argv[i], "-f") == 0 && i + 1 < argc) { image = argv[i + 1]; }
    }
    if (image != NULL) {
        const char* plugin = argv[argc - 1];
        FILE* f = beside(image, plugin, "fail");
        if (f != NULL) {
            fclose(f);
            fprintf(stderr, "scripted failure\n");
            return 1;
        }
        f = beside(image, plugin, "jsonl");
        if (f != NULL) {
            char buf[4096];
            size_t n;
            while ((n = fread(buf, 1, sizeof buf, f)) > 0) { fwrite(buf, 1, n, stdout); }
            fclose(f);
            return 0;
        }
    }
    if (is_info) {
        printf("{\"Variable\":\"NtBuildLab\",\"Value\":\"22621.1.amd64fre.ni_release.220506-1250\"}\n");
        printf("{\"Variable\":\"NtMajorVersion\",\"Value\":\"10\"}\n");
        printf("{\"Variable\":\"NtMinorVersion\",\"Value\":\"0\"}\n");
        fflush(stdout);
    } else {
        /* Empty success for any other plugin. */
    }
    return 0;
}
