#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* MSVC 没有 memmem，补一个 */
static void *memmem(const void *h, size_t hl, const void *n, size_t nl)
{
    const unsigned char *b = (const unsigned char *)h;
    size_t i;
    if (!nl) return (void *)h;
    if (nl > hl) return NULL;
    for (i = 0; i + nl <= hl; i++)
        if (!memcmp(b + i, n, nl)) return (void *)(b + i);
    return NULL;
}

int get_payload_configuration(int cpid, char *identifier, unsigned char **payload, size_t *payload_len);

int main(int argc, char **argv)
{
    unsigned char *p = NULL;
    size_t n = 0;
    const char *ident = (argc > 1) ? argv[1] : "iPhone6,2";
    FILE *f;
    if (get_payload_configuration(0x8960, (char *)ident, &p, &n) != 0) {
        printf("generate failed\n");
        return 1;
    }
    f = fopen("a7_payload.bin", "wb");
    if (!f) { printf("open failed\n"); return 1; }
    fwrite(p, 1, n, f);
    fclose(f);
    printf("ok: %s  %zu bytes\n", ident, n);
    return 0;
}
