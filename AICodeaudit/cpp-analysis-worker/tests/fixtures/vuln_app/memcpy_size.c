/* cpp-memory-copy-tainted-size: recv 长度 → memcpy size */
#include <string.h>
#include <sys/socket.h>

void read_frame(int sock) {
    char header[8];
    char body[512];
    char *p = header;
    long n = recv(sock, header, sizeof(header), 0);
    if (n <= 0) {
        return;
    }
    long len = *(long *)header;
    memcpy(body, p + 8, len);
}
