/* cpp-integer-truncation-alloc: argv 长度（污点算术）→ malloc */
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc < 2) {
        return 1;
    }
    long len = (long)strlen(argv[1]) * 2;
    char *copy = (char *)malloc(len);
    if (copy == NULL) {
        return 1;
    }
    memcpy(copy, argv[1], strlen(argv[1]));
    free(copy);
    return 0;
}
