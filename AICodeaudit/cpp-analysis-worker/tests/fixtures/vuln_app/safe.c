/* 零误报门禁：全部安全形态，任何规则命中即测试失败 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_BUF 64

/* 常量命令不报 */
void list_files(void) {
    system("ls -la /var/log");
}

/* 字面量格式串安全 */
void greet(const char *name) {
    printf("%s\n", name);
}

/* snprintf 常量上限 + 白名单校验后使用 */
void bounded_copy(const char *src) {
    char buf[MAX_BUF];
    const char *allowed[] = {"alice", "bob", "carol"};
    int ok = 0;
    for (int i = 0; i < 3; i++) {
        if (strcmp(src, allowed[i]) == 0) {
            ok = 1;
        }
    }
    if (!ok) {
        return;
    }
    snprintf(buf, sizeof(buf), "%s", src);
    printf("%s\n", buf);
}

/* scanf 宽度限制 */
void read_name(void) {
    char username[32];
    scanf("%31s", username);
}

/* 参数化 SQL */
#include <sqlite3.h>
void find_user_safe(sqlite3 *db, const char *uid) {
    sqlite3_stmt *stmt = NULL;
    sqlite3_prepare_v2(db, "SELECT * FROM users WHERE id = ?", -1, &stmt, NULL);
    sqlite3_bind_text(stmt, 1, uid, -1, SQLITE_STATIC);
}

/* rand 用于非安全场景（游戏骰子）不报 */
int roll_dice(void) {
    return rand() % 6;
}

/* free 后置空再判断不报 */
void cleanup(void) {
    char *p = (char *)malloc(16);
    if (p != NULL) {
        free(p);
        p = NULL;
    }
}

/* realpath 校验后的路径 */
void open_checked(const char *user_path) {
    char resolved[256];
    if (realpath(user_path, resolved) == NULL) {
        return;
    }
    FILE *fp = fopen(resolved, "r");
    if (fp != NULL) {
        fclose(fp);
    }
}

/* 普通常量与命名不含敏感模式 */
static const char *version = "1.2.3";
