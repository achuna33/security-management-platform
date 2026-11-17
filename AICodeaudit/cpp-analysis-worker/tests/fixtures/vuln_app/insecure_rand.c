/* cpp-insecure-random: rand() → 会话令牌 */
#include <stdlib.h>
#include <stdio.h>
#include <time.h>

void new_session(void) {
    srand(time(NULL));
    int session_token = rand();
    printf("%d\n", session_token);
}
