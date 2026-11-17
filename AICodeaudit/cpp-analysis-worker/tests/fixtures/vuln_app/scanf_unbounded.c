/* cpp-scanf-unbounded: scanf("%s") 无宽度 */
#include <stdio.h>

int main(void) {
    char username[32];
    printf("user: ");
    scanf("%s", username);
    return 0;
}
