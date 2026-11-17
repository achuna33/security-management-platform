/* 过程间链：main(argv) → run_cmd(user) → system —— 轮1 摘要出跨函数 PROVEN 链 */
#include <stdlib.h>

static int run_cmd(const char *user) {
    return system(user);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        return 1;
    }
    return run_cmd(argv[1]);
}
