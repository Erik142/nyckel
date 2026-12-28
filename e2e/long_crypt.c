/* Test fixture: lets sshd-pw check the 1023-byte password of longuser (SC-83).
 *
 * Debian's libcrypt refuses phrases of 512 bytes or more, so no hash of that password exists.
 * This library is preloaded in the container. It hashes a longer phrase in pieces of up to 256
 * bytes, each together with the hash of the previous pieces, so every byte still counts. Shorter
 * phrases go to libcrypt unchanged. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

typedef char *(*crypt_r_fn)(const char *, const char *, void *);

/* perl calls this one. */
char *crypt_r(const char *phrase, const char *setting, void *data)
{
    static crypt_r_fn next;
    char piece[512] = "";
    char *hash;

    if (!next)
        next = (crypt_r_fn)dlsym(RTLD_NEXT, "crypt_r");
    if (strlen(phrase) < sizeof piece)
        return next(phrase, setting, data);
    do {
        snprintf(piece + strlen(piece), 257, "%s", phrase);
        phrase += strnlen(phrase, 256);
        hash = next(piece, setting, data);
        if (!hash || hash[0] == '*')
            return hash;
        snprintf(piece, sizeof piece, "%s", hash);
    } while (*phrase);
    return hash;
}

/* sshd calls this one. The buffer has the size of libcrypt's struct crypt_data. */
char *crypt(const char *phrase, const char *setting)
{
    static _Alignas(16) char data[32768];

    return crypt_r(phrase, setting, data);
}
