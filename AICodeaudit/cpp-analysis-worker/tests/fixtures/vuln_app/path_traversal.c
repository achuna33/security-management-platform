/* cpp-path-traversal: stdin 文件名 → fopen */
#include <stdio.h>

void open_user_file(void) {
    char path[128];
    fgets(path, sizeof(path), stdin);
    FILE *fp = fopen(path, "r");
    if (fp != NULL) {
        fclose(fp);
    }
}
