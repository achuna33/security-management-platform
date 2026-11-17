/* cpp-weak-crypto: MD5 做口令摘要 */
#include <openssl/md5.h>
#include <string.h>

void store_password(const char *plain) {
    unsigned char digest[16];
    MD5((const unsigned char *)plain, strlen(plain), digest);
}
