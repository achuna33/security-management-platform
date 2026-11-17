/* cpp-sql-injection: CGI 输入 → sprintf 拼 SQL → mysql_query */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <mysql/mysql.h>

void find_user(MYSQL *conn) {
    char sql[512];
    const char *uid = getenv("QUERY_STRING");
    if (uid == NULL) {
        return;
    }
    sprintf(sql, "SELECT * FROM users WHERE id = '%s'", uid);
    mysql_query(conn, sql);
}
