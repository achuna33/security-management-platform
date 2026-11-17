/* cpp-buffer-overflow: QUERY_STRING → strcpy 定长缓冲 */
#include <string.h>
#include <stdlib.h>

void handle_request(void) {
    char name[32];
    const char *qs = getenv("QUERY_STRING");
    if (qs != NULL) {
        strcpy(name, qs);
    }
}
