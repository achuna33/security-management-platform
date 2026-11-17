/* cpp-insecure-temp-file: mktemp 竞态 */
#include <unistd.h>

void write_report(void) {
    char template[] = "/tmp/reportXXXXXX";
    mktemp(template);
}
