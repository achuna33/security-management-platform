/* cpp-dangerous-api: gets 无长度上限 */
#include <stdio.h>

int main(void) {
    char line[64];
    gets(line);
    printf("%s\n", line);
    return 0;
}
