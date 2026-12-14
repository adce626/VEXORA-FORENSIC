#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char** argv) {
    /* Detect plugin id anywhere in argv. */
    int is_info = 0;
    for (int i = 1; i < argc; i++) {
        if (strstr(argv[i], "windows.info.Info") != NULL) { is_info = 1; }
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
