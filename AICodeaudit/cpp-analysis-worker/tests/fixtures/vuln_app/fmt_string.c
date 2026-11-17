/* cpp-format-string: getenv(QUERY_STRING) → printf(user) */
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    const char *qs = getenv("QUERY_STRING");
    if (qs == NULL) {
        return 1;
    }
    printf(qs);
    return 0;
}
