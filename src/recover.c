/* recover.c - controlled experiment, for locally generated research fixtures only.
 * Build: gcc -std=c17 -O2 -Wall -Wextra -Wpedantic src/recover.c -o bin/recover -lcrypto
 * Usage: recover INPUT.enc OUTPUT.pdf TRIAL_ID
 * JSON result on stdout; diagnostic messages on stderr. No ground truth input.
 * Exit 0: experiment completed (even if no candidate passed); exit 1: technical error.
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
#include <sys/wait.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/crypto.h>

#define WINDOW 3600
#define BLOCK 16
#define HEADER 1024
#define MIN_PDF 100000
#define MAX_PDF 20000000

typedef struct {
    int tested, accepted;
    intmax_t mtime, timestamp;
    unsigned char key[BLOCK];
    double ms;
} Result;

static int suffix(const char *s, const char *ext) {
    size_t a = strlen(s), b = strlen(ext);
    return a >= b && strcasecmp(s+a-b, ext) == 0;
}

static int header_ok(const unsigned char *p, size_t n) {
    for (size_t i=0; i+5<=n; ++i){
        if (memcmp(p+i, "%PDF-", 5)==0) return 1;
    }
    return 0;
}

static void hex_encode(const unsigned char *p, char out[33]) {
    static const char h[]="0123456789abcdef";
    for (size_t i=0;i<BLOCK;++i) { out[2*i]=h[p[i]>>4]; out[2*i+1]=h[p[i]&15]; }
    out[32]=0;
}

/* pdfinfo uses the same basic readability criterion as dataset collection.
 * Return 1 for successful parser exit, 0 for rejection, -1 for infrastructure error.
 */
static int pdf_readable(const char *path) {
    pid_t pid = fork();
    if (pid < 0) return -1;

    if (pid == 0) {
        int fd=open("/dev/null", O_WRONLY);
        if (fd<0 || dup2(fd, STDOUT_FILENO)<0 || dup2(fd, STDERR_FILENO)<0) _exit(126);

        if (fd>STDERR_FILENO) close(fd);

        if (setenv("LC_ALL", "C", 1)!=0) _exit(126);

        execlp("pdfinfo", "pdfinfo", path, (char *)NULL);
        _exit(127);
    }

    int status; pid_t got;
    do { 
        got=waitpid(pid,&status,0); 
    } while (got<0 && errno==EINTR);

    if (got<0 || !WIFEXITED(status)) return -1;

    int code=WEXITSTATUS(status);
    if (code==126 || code==127) return -1;

    return code==0;
}

/* Every pass uses the same candidate checks. Only the stopping rule differs.
 * The first 1024 plaintext bytes screen the PDF signature (same window as encrypt.c).
 * A surviving candidate undergoes full CBC/PKCS#7 decryption and pdfinfo validation.
 * Header screening is counted in both timings, including failed candidates.
 */
static int run_pass(const char *input, const char *output, int exhaustive, Result *r) {
    struct timespec start,end;
    struct stat st;
    FILE *in=NULL, *fp=NULL;
    EVP_CIPHER_CTX *ctx=NULL;
    unsigned char *enc=NULL,*plain=NULL;
    unsigned char key[BLOCK]={0}, head[HEADER+EVP_MAX_BLOCK_LENGTH];
    char *temp=NULL;
    int temp_created=0, fd=-1, n=0, tail=0, rc=-1;
    size_t enc_size=0, cipher_size=0;
    memset(r,0,sizeof *r);

    if (clock_gettime(CLOCK_MONOTONIC,&start)!=0) { 
        perror("clock start"); goto done; 
    }

    in=fopen(input,"rb");
    if (!in) { 
        perror("open encrypted input"); 
        goto done; 
    }

    if (fstat(fileno(in),&st)!=0 || !S_ISREG(st.st_mode) ||
        st.st_size < BLOCK+(MIN_PDF/BLOCK+1)*BLOCK ||
        st.st_size > BLOCK+(MAX_PDF/BLOCK+1)*BLOCK ||
        (st.st_size-BLOCK)%BLOCK!=0 || st.st_mtim.tv_sec < WINDOW
    ) {
        fprintf(stderr,"Invalid fixture size, format or modification timestamp.\n"); 
        goto done;
    }
    
    r->mtime=(intmax_t)st.st_mtim.tv_sec;
    enc_size=(size_t)st.st_size; cipher_size=enc_size-BLOCK;
    enc=malloc(enc_size); plain=malloc(cipher_size+EVP_MAX_BLOCK_LENGTH);
    ctx=EVP_CIPHER_CTX_new();
    temp=malloc(strlen(output)+sizeof ".candidate.XXXXXX");

    if (!enc || !plain || !ctx || !temp) { 
        fprintf(stderr,"Allocation failed.\n"); 
        goto done; 
    }

    if (fread(enc,1,enc_size,in)!=enc_size || fgetc(in)!=EOF || ferror(in)) {
        fprintf(stderr,"Input read failed or size changed.\n"); goto done;
    }

    if (fclose(in)!=0) { 
        in=NULL; perror("close input"); 
        goto done; 
    }

    in=NULL;

    for (int offset=0;offset<=WINDOW;++offset) {
        intmax_t timestamp=r->mtime-offset;
        srand((unsigned int)timestamp);
        for (size_t i=0;i<BLOCK;++i) key[i]=(unsigned char)(rand()%256);
        ++r->tested;

        if (EVP_DecryptInit_ex2(ctx,EVP_aes_128_cbc(),key,enc,NULL)!=1 ||
            EVP_CIPHER_CTX_set_padding(ctx,0)!=1 ||
            EVP_DecryptUpdate(ctx,head,&n,enc+BLOCK,HEADER)!=1 || n!=HEADER
        ) {
            goto crypto_error;
        }

        if (!header_ok(head,HEADER)) continue;

        if (EVP_DecryptInit_ex2(ctx,EVP_aes_128_cbc(),key,enc,NULL)!=1 ||
            EVP_CIPHER_CTX_set_padding(ctx,1)!=1 ||
            EVP_DecryptUpdate(ctx,plain,&n,enc+BLOCK,(int)cipher_size)!=1
        ) {
            goto crypto_error;
        }

        if (EVP_DecryptFinal_ex(ctx,plain+n,&tail)!=1) { 
            ERR_clear_error(); 
            continue; 
        }

        size_t size=(size_t)n+(size_t)tail;
        if (size<MIN_PDF || size>MAX_PDF) continue;
        sprintf(temp,"%s.candidate.XXXXXX",output);
        fd=mkstemp(temp);

        if (fd<0) { 
            perror("create temporary PDF"); 
            goto done; 
        }

        temp_created=1;
        fp=fdopen(fd,"wb");
        if (!fp) { perror("fdopen"); goto done; }
        fd=-1;

        if (fwrite(plain,1,size,fp)!=size) { 
            perror("write PDF"); goto done; 
        }

        if (fclose(fp)!=0) { 
            fp=NULL; perror("close PDF"); 
            goto done; 
        }

        fp=NULL;
        int readable=pdf_readable(temp);
        if (readable<0) { 
            fprintf(stderr,"Cannot execute pdfinfo or parser terminated abnormally.\n"); 
            goto done; 
        }

        if (readable) {
            if (r->accepted==0) { 
                r->timestamp=timestamp; 
                memcpy(r->key,key,BLOCK); 
            }
            ++r->accepted;

            if (!exhaustive && link(temp,output)!=0) { 
                perror("publish recovered PDF (no overwrite)"); 
                goto done; 
            }
        }

        if (unlink(temp)!=0) { 
            perror("remove temporary PDF"); 
            goto done; 
        }

        temp_created=0;
        if (readable && !exhaustive) break;
    }
    if (clock_gettime(CLOCK_MONOTONIC,&end)!=0) { 
        perror("clock end"); 
        goto done; 
    }

    r->ms=(double)(end.tv_sec-start.tv_sec)*1000.0+(double)(end.tv_nsec-start.tv_nsec)/1000000.0;
    rc=0; goto done;

    crypto_error:
        fprintf(stderr,"OpenSSL operation failed.\n"); 
        ERR_print_errors_fp(stderr);

    done:
        if (in) fclose(in);
        if (fp) fclose(fp);
        if (fd>=0) close(fd);

        if (temp_created && unlink(temp)!=0) 
            perror("cleanup candidate");

        EVP_CIPHER_CTX_free(ctx);
        OPENSSL_cleanse(key,sizeof key);

        if (plain) 
            OPENSSL_cleanse(plain,cipher_size+EVP_MAX_BLOCK_LENGTH);

        free(plain); free(enc); free(temp);
        return rc;
}
/* Identitas administratif saja; tidak digunakan dalam proses pemulihan. */
static int valid_trial_id(const char *id) {
    if (strlen(id)!=7 || id[0]<'A' || id[0]>'E' || id[3]!='_' || id[4]!='R') return 0;
    if (id[1]<'0' || id[1]>'9' || id[2]<'0' || id[2]>'9' ||
        id[5]<'0' || id[5]>'9' || id[6]<'0' || id[6]>'9') return 0;
    int file=(id[1]-'0')*10+id[2]-'0';
    int rep=(id[5]-'0')*10+id[6]-'0';
    return file>=1 && file<=20 && rep>=1 && rep<=30;
}
int main(int argc,char **argv) {
    if (argc!=4 || !suffix(argv[1],".enc") || !suffix(argv[2],".pdf") || !valid_trial_id(argv[3])) {
        fprintf(stderr,"Usage: %s INPUT.enc OUTPUT.pdf TRIAL_ID\n",argv[0]); return 1;
    }

    struct stat st;
    if (lstat(argv[2],&st)==0 || errno!=ENOENT) {
        fprintf(stderr,"Output path must not exist.\n"); return 1;
    }

    Result actual,full;
    if (run_pass(argv[1],argv[2],0,&actual)!=0) return 1;
    if (run_pass(argv[1],argv[2],1,&full)!=0) return 1;

    if (actual.mtime!=full.mtime || (actual.accepted>0)!=(full.accepted>0) ||
        (actual.accepted && (actual.timestamp!=full.timestamp || memcmp(actual.key,full.key,BLOCK)!=0))) {
        fprintf(stderr,"Passes disagree; check fixture stability.\n"); return 1;
    }

    printf("{\n  \"schema_version\": 1,\n  \"trial_id\": \"%s\",\n  \"last_modified\": %" PRIdMAX ",\n",argv[3],actual.mtime);
    printf("  \"candidates_tested\": %d,\n  \"exhaustive_candidates_tested\": %d,\n",actual.tested,full.tested);
    printf("  \"recovery_time_ms\": %.6f,\n  \"exhaustive_time_ms\": %.6f,\n",actual.ms,full.ms);
    printf("  \"pdf_readable\": %s,\n  \"exhaustive_readable_candidates\": %d,\n",actual.accepted?"true":"false",full.accepted);
    
    if (actual.accepted) {
        char hex[33]; hex_encode(actual.key,hex);
        printf("  \"recovered_timestamp\": %" PRIdMAX ",\n  \"recovered_key_hex\": \"%s\"\n",actual.timestamp,hex);
        OPENSSL_cleanse(hex,sizeof hex);
    } 
    else {
        printf("  \"recovered_timestamp\": null,\n  \"recovered_key_hex\": null\n");
    }

    printf("}\n");
    OPENSSL_cleanse(actual.key,sizeof actual.key); OPENSSL_cleanse(full.key,sizeof full.key);
    return 0;
}
