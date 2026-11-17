/* cpp-command-injection: argv → system / popen */
#include <stdlib.h>
#include <stdio.h>

int main(int argc, char **argv) {
    if (argc < 2) {
        return 1;
    }
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "ls %s", argv[1]);
    system(cmd);
    return 0;
}
