/* encrypt.c - controlled AES-128-CBC research fixture generator.
 * Deliberately weak experimental key generation; never use for real security.
 * One local PDF input, two new output files; no input modification.
 * Build: gcc -std=c17 -O2 -Wall -Wextra -Wpedantic src/encrypt.c -o bin/encrypt -lcrypto
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <inttypes.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <gnu/libc-version.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <openssl/crypto.h>

#define CHUNK 65536
#define KEY_LEN 16
#define IV_LEN 16
#define MIN_PDF 100000
#define MAX_PDF 20000000

static int ends_with(const char *s, const char *suffix) {
    size_t a = strlen(s), b = strlen(suffix);

    return a >= b && strcasecmp(s + a - b, suffix) == 0;
}

static int valid_id(const char *s) {
    size_t n = strlen(s);

    if (n == 0 || n > 100) return 0;

    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (
            !(
                (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                (c >= '0' && c <= '9') || (c == '_' || c == '-')
            )
        ) return 0;
    }
    return 1;
}

static void hex_encode(const unsigned char *p, size_t n, char *out) {
    static const char hex[] = "0123456789abcdef";

    for (size_t i = 0; i < n; ++i) {
        out[2*i] = hex[p[i] >> 4];
        out[2*i+1] = hex[p[i] & 15];
    }
    out[2*n] = '\0';
}

/* Exclusive creation: refuse to overwrite any existing file. */
static FILE *new_file(const char *path, int *created) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);

    if (fd < 0) return NULL;

    *created = 1;
    FILE *fp = fdopen(fd, "wb");

    if (!fp) { 
        int saved = errno; close(fd); errno = saved; 
    }

    return fp;
}

static int write_all(FILE *fp, const unsigned char *p, size_t n) {
    return fwrite(p, 1, n, fp) == n;
}

static int pdf_header(FILE *fp) {
    unsigned char h[1024];
    size_t n = fread(h, 1, sizeof h, fp);

    if (ferror(fp)) return 0;

    int found = 0;
    for (size_t i = 0; i + 5 <= n; ++i){
        if (memcmp(h+i, "%PDF-", 5) == 0) { 
            found = 1; break; 
        }
    }
    return fseeko(fp, 0, SEEK_SET) == 0 && found;
}

int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "Usage: %s INPUT.pdf OUTPUT.enc GROUND_TRUTH.json TRIAL_ID\n", argv[0]);
        return EXIT_FAILURE;
    }

    const char *input = argv[1], *output = argv[2], *truth = argv[3], *id = argv[4];

    if (!ends_with(input, ".pdf") || !ends_with(output, ".enc") || !ends_with(truth, ".json") || !valid_id(id)) {
        fprintf(stderr, "Expected .pdf, .enc, .json paths and a simple trial ID.\n");
        return EXIT_FAILURE;
    }

    FILE *in = NULL, *out = NULL, *gt = NULL;
    EVP_CIPHER_CTX *cipher = NULL;
    EVP_MD_CTX *md = NULL;

    unsigned char key[KEY_LEN] = {0}, iv[IV_LEN] = {0};
    unsigned char buf[CHUNK], enc[CHUNK + EVP_MAX_BLOCK_LENGTH], hash[EVP_MAX_MD_SIZE];
    char key_hex[KEY_LEN*2+1], hash_hex[65], iv_hex[IV_LEN*2+1];
    struct stat st, enc_st;
    uint64_t bytes = 0, enc_bytes = 0;
    unsigned int hash_len = 0, seed = 0;
    int nout = 0, made_out = 0, made_gt = 0, rc = EXIT_FAILURE;
    time_t generated;

    in = fopen(input, "rb");
    if (!in) { perror("open input"); goto done; }
    if (fstat(fileno(in), &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < MIN_PDF || st.st_size > MAX_PDF || !pdf_header(in)
    ){
        fprintf(stderr, "Input must be a regular PDF in the agreed 100 KB-20 MB range.\n");
        goto done;
    }

    out = new_file(output, &made_out);
    if (!out) { 
        perror("create encrypted file (no overwrite)"); 
        goto done; 
    }

    gt = new_file(truth, &made_gt);
    if (!gt) { 
        perror("create ground truth (no overwrite)"); 
        goto done; 
    }

    cipher = EVP_CIPHER_CTX_new();
    md = EVP_MD_CTX_new();

    if (!cipher || !md || EVP_DigestInit_ex(md, EVP_sha256(), NULL) != 1 ||  RAND_bytes(iv, IV_LEN) != 1) 
        goto crypto_error;

    /* Time recorded immediately before the deliberately weak generator. */
    generated = time(NULL);
    if (generated == (time_t)-1) { 
        perror("time"); goto done; 
    }

    seed = (unsigned int)generated;
    srand(seed);

    for (size_t i = 0; i < KEY_LEN; ++i){ 
        key[i] = (unsigned char)(rand() % 256);
    }

    if (EVP_EncryptInit_ex2(cipher, EVP_aes_128_cbc(), key, iv, NULL) != 1 || 
        EVP_CIPHER_CTX_set_padding(cipher, 1) != 1){
        goto crypto_error;
    }

    if (!write_all(out, iv, IV_LEN)) { 
        perror("write IV"); goto done; 
    }

    enc_bytes = IV_LEN;
    size_t n;

    while ((n = fread(buf, 1, sizeof buf, in)) > 0) {
        bytes += n;

        if (bytes > MAX_PDF) { 
            fprintf(stderr, "Input grew during read.\n"); 
            goto done; 
        }

        if (EVP_DigestUpdate(md, buf, n) != 1 || EVP_EncryptUpdate(cipher, enc, &nout, buf, (int)n) != 1) 
            goto crypto_error;

        if (!write_all(out, enc, (size_t)nout)) { 
            perror("write ciphertext"); 
            goto done; 
        }

        enc_bytes += (uint64_t)nout;
    }
    if (ferror(in) || bytes != (uint64_t)st.st_size) {
        fprintf(stderr, "Input read failed or input size changed.\n"); goto done;
    }

    if (EVP_EncryptFinal_ex(cipher, enc, &nout) != 1 || 
        EVP_DigestFinal_ex(md, hash, &hash_len) != 1 || hash_len != 32){ 
        goto crypto_error;
    }
        
    if (!write_all(out, enc, (size_t)nout)) { 
        perror("write final block"); goto done; 
    }

    enc_bytes += (uint64_t)nout;

    if (fflush(out) != 0 || fsync(fileno(out)) != 0 || fstat(fileno(out), &enc_st) != 0) {
        perror("flush/stat encrypted file"); goto done;
    }

    if ((uint64_t)enc_st.st_size != enc_bytes || enc_bytes != IV_LEN + (bytes/16+1)*16) {
        fprintf(stderr, "Unexpected encrypted file length.\n"); goto done;
    }

    if (fclose(out) != 0) { 
        out = NULL; perror("close encrypted file"); goto done; 
    }
    out = NULL;

    /* Read actual filesystem timestamp after closing; never set or adjust mtime. */
    if (stat(output, &enc_st) != 0) { 
        perror("stat encrypted file"); 
        goto done; 
    }

    hex_encode(key, KEY_LEN, key_hex);
    hex_encode(iv, IV_LEN, iv_hex);
    hex_encode(hash, 32, hash_hex);

    if (fprintf(gt,
        "{\n"
        "  \"schema_version\": 1,\n"
        "  \"trial_id\": \"%s\",\n"
        "  \"file_size_bytes\": %" PRIu64 ",\n"
        "  \"encrypted_size_bytes\": %" PRIu64 ",\n"
        "  \"key_generation_time\": %" PRIdMAX ",\n"
        "  \"seed\": %u,\n"
        "  \"key_hex\": \"%s\",\n"
        "  \"iv_hex\": \"%s\",\n"
        "  \"sha256_original\": \"%s\",\n"
        "  \"last_modified\": %" PRIdMAX ",\n"
        "  \"last_modified_nsec\": %ld,\n"
        "  \"time_difference_sec\": %" PRIdMAX ",\n"
        "  \"glibc_version\": \"%s\",\n"
        "  \"openssl_version\": \"%s\"\n"
        "}\n", id, bytes, enc_bytes, (intmax_t)generated, seed, key_hex, iv_hex,
        hash_hex, (intmax_t)enc_st.st_mtim.tv_sec, enc_st.st_mtim.tv_nsec,
        (intmax_t)enc_st.st_mtim.tv_sec - (intmax_t)generated,
        gnu_get_libc_version(), OpenSSL_version(OPENSSL_VERSION)) < 0 ||
        fflush(gt) != 0 || fsync(fileno(gt)) != 0
    ){
        perror("write ground truth"); goto done;
    }

    if (fclose(gt) != 0) { 
        gt = NULL; perror("close ground truth"); 
        goto done; 
    }

    gt = NULL;
    printf("OK %s: %" PRIu64 " input bytes, %" PRIu64 " encrypted bytes.\n", id, bytes, enc_bytes);
    rc = EXIT_SUCCESS;
    goto done;

    crypto_error:
        fprintf(stderr, "OpenSSL operation failed.\n");
        ERR_print_errors_fp(stderr);

    done:
        if (in) fclose(in);
        if (out) fclose(out);
        if (gt) fclose(gt);

        EVP_CIPHER_CTX_free(cipher);
        EVP_MD_CTX_free(md);
        OPENSSL_cleanse(key, sizeof key);
        OPENSSL_cleanse(key_hex, sizeof key_hex);
        OPENSSL_cleanse(buf, sizeof buf);

        if (rc != EXIT_SUCCESS) {
            if (made_out && unlink(output) != 0) 
                perror("cleanup encrypted file");
                
            if (made_gt && unlink(truth) != 0) 
                perror("cleanup ground truth");
        }
    return rc;
}
