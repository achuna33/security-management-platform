/* cpp-use-after-free: free 后继续读 */
#include <stdlib.h>
#include <stdio.h>

void process(void) {
    char *buf = (char *)malloc(64);
    if (buf == NULL) {
        return;
    }
    snprintf(buf, 64, "hello");
    printf("%s\n", buf);
    free(buf);
    printf("%s\n", buf);
}
