/* Separate UART-controlled client wolfCrypt benchmark. No TLS handshake here. */
#include "crypto_bench.h"
#include "lab_energy.h"
#include <wolfssl/wolfcrypt/settings.h>
#if LAB_RUN_TLS13 == 15
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/curve25519.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#include <wolfssl/wolfcrypt/wc_slhdsa.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/sha3.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include "crypto_bench_vectors.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BENCH_BATCHES 10u
#define BENCH_IDLE_MS 100u
#define BENCH_CORE_COUNT 11u
#define BENCH_SHAKE_FIRST (BENCH_CORE_COUNT + LAB_CRYPTO_BENCH_VECTOR_COUNT)
#define BENCH_SHAKE_VARIANTS 3u
#define BENCH_ECC_CHECK_FIRST (BENCH_SHAKE_FIRST + BENCH_SHAKE_VARIANTS)
#define BENCH_ECC_PROFILE_COUNT 3u
#define BENCH_ECC_IMPORT_CHECK_FIRST (BENCH_ECC_CHECK_FIRST + BENCH_ECC_PROFILE_COUNT)
#define BENCH_ECC_VARIANTS (2u * BENCH_ECC_PROFILE_COUNT)
#define BENCH_COUNT (BENCH_ECC_CHECK_FIRST + BENCH_ECC_VARIANTS)

typedef struct { uint32_t tick, cycle; } BenchPoint;
static struct {
    WC_RNG rng;
    curve25519_key xkey, xpeer;
    MlKemKey kem;
    ecc_key ecc;
    wc_MlDsaKey mldsa;
    SlhDsaKey slh;
    Aes aes;
    Hmac hmac;
    byte input[512], output[512], expected[512];
    byte tag[16], expected_tag[16], key[16], iv[12];
    byte digest[64], ct[WC_ML_KEM_768_CIPHER_TEXT_SIZE], ss[WC_ML_KEM_SS_SZ];
    byte ecc_point[133];
    word32 ecc_point_len;
    byte expected_ss[WC_ML_KEM_SS_SZ];
    word32 out_len;
    const LabCryptoBenchVector *vector;
    int variant, valid;
    uint8_t rng_ready, xkey_ready, xpeer_ready, kem_ready, ecc_ready;
    uint8_t mldsa_ready, slh_ready, aes_ready;
    unsigned ecc_profile;
} ctx;
static volatile uint32_t bench_sink;
static const char *const core_name[BENCH_CORE_COUNT] = {
    "x25519_keygen", "x25519_shared_secret", "mlkem_keygen", "mlkem_decaps",
    "aes128gcm_encrypt", "aes128gcm_decrypt", "sha256", "sha384", "sha512",
    "hmac_sha256", "hkdf_sha256"
};
static const char *const core_variant[BENCH_CORE_COUNT] = {
    "X25519", "X25519", "ML-KEM-768", "ML-KEM-768",
    "512B", "512B", "512B", "512B", "512B", "512B", "42B"
};
static const char *const ecc_profile_name[BENCH_ECC_PROFILE_COUNT] = {
    "P-256", "P-384", "P-521"
};
static const int bench_ecc_curve_ids[BENCH_ECC_PROFILE_COUNT] = {
    ECC_SECP256R1, ECC_SECP384R1, ECC_SECP521R1
};
static const char *const signature_variant[LAB_CRYPTO_BENCH_VECTOR_COUNT] = {
    "P-256-SHA-256", "P-384-SHA-384", "P-521-SHA-512",
    "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
    "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-256s"
};
static void send_line(UART_HandleTypeDef *uart, const char *line)
{
    (void)HAL_UART_Transmit(uart, (uint8_t*)line, (uint16_t)strlen(line), 3000u);
}
static int read_line(UART_HandleTypeDef *uart, char *out, unsigned capacity)
{
    unsigned used=0;uint8_t ch;
    for (;;) {
        if (HAL_UART_Receive(uart,&ch,1u,HAL_MAX_DELAY)!=HAL_OK)return -1;
        if (ch=='\n') {out[used]=0;return 0;}
        if (ch=='\r')continue;
        if (used+1u>=capacity)return -1;
        out[used++]=(char)ch;
    }
}
static BenchPoint point(void)
{
    BenchPoint p;p.tick=HAL_GetTick();p.cycle=DWT->CYCCNT;return p;
}
static void report_window(UART_HandleTypeDef *uart,unsigned id,unsigned batch,
                          const char *phase,unsigned calls,BenchPoint start,
                          BenchPoint end,int result)
{
    char line[180];
    static const char *const shake_variant[BENCH_SHAKE_VARIANTS] = {
        "512B-to-16B", "512B-to-24B", "512B-to-32B"
    };
    const char *name; const char *variant;
    if(id<BENCH_CORE_COUNT) { name=core_name[id]; variant=core_variant[id]; }
    else if(id<BENCH_SHAKE_FIRST) { name="signature_verify"; variant=signature_variant[id-BENCH_CORE_COUNT]; }
    else if(id<BENCH_ECC_CHECK_FIRST) { name="shake256"; variant=shake_variant[id-BENCH_SHAKE_FIRST]; }
    else if(id<BENCH_ECC_IMPORT_CHECK_FIRST) { name="ec_public_key_check"; variant=ecc_profile_name[id-BENCH_ECC_CHECK_FIRST]; }
    else { name="ec_public_key_import_check"; variant=ecc_profile_name[id-BENCH_ECC_IMPORT_CHECK_FIRST]; }
    (void)snprintf(line,sizeof(line),"W,%u,%s,%s,%u,%s,%u,%lu,%lu,%lu,%lu,%d\n",
                   id,name,variant,batch,phase,calls,(unsigned long)start.tick,
                   (unsigned long)start.cycle,(unsigned long)end.tick,
                   (unsigned long)end.cycle,result);
    send_line(uart,line);
}
static void cleanup(void)
{
    if(ctx.aes_ready)wc_AesFree(&ctx.aes);
    if(ctx.slh_ready)wc_SlhDsaKey_Free(&ctx.slh);
    if(ctx.mldsa_ready)wc_MlDsaKey_Free(&ctx.mldsa);
    if(ctx.ecc_ready)(void)wc_ecc_free(&ctx.ecc);
    if(ctx.kem_ready)wc_MlKemKey_Free(&ctx.kem);
    if(ctx.xpeer_ready)wc_curve25519_free(&ctx.xpeer);
    if(ctx.xkey_ready)wc_curve25519_free(&ctx.xkey);
    if(ctx.rng_ready)(void)wc_FreeRng(&ctx.rng);
    memset(&ctx,0,sizeof(ctx));
}
static enum SlhDsaParam slh_param(unsigned profile)
{
    static const enum SlhDsaParam params[]={
        SLHDSA_SHA2_128S,SLHDSA_SHA2_192S,SLHDSA_SHA2_256S,
        SLHDSA_SHAKE128S,SLHDSA_SHAKE192S,SLHDSA_SHAKE256S};
    return params[(profile-6u)/2u];
}
static int setup(unsigned id)
{
    int ret=0;word32 index=0;
    memset(&ctx,0,sizeof(ctx));
    for(unsigned i=0;i<sizeof(ctx.input);++i)ctx.input[i]=(byte)i;
    if(id<=3u || id>=BENCH_CORE_COUNT) {
        ret=wc_InitRng(&ctx.rng);if(ret)return ret;ctx.rng_ready=1u;
    }
    if(id<=1u) {
        ret=wc_curve25519_init(&ctx.xkey);if(ret)return ret;ctx.xkey_ready=1u;
        if(id==1u) {
            ret=wc_curve25519_init(&ctx.xpeer);if(ret)return ret;ctx.xpeer_ready=1u;
            ret=wc_curve25519_make_key(&ctx.rng,32,&ctx.xkey);if(ret)return ret;
            ret=wc_curve25519_make_key(&ctx.rng,32,&ctx.xpeer);if(ret)return ret;
            ctx.out_len=32u;
            ret=wc_curve25519_shared_secret_ex(&ctx.xkey,&ctx.xpeer,
                    ctx.expected,&ctx.out_len,EC25519_LITTLE_ENDIAN);
        }
    } else if(id<=3u) {
        ret=wc_MlKemKey_Init(&ctx.kem,WC_ML_KEM_768,NULL,INVALID_DEVID);
        if(ret)return ret;
        ctx.kem_ready=1u;
        if(id==3u) {
            ret=wc_MlKemKey_MakeKey(&ctx.kem,&ctx.rng);if(ret)return ret;
            ret=wc_MlKemKey_Encapsulate(&ctx.kem,ctx.ct,ctx.expected_ss,&ctx.rng);
        }
    } else if(id==4u || id==5u) {
        ret=wc_AesInit(&ctx.aes,NULL,INVALID_DEVID);if(ret)return ret;ctx.aes_ready=1u;
        ret=wc_AesGcmSetKey(&ctx.aes,ctx.key,sizeof(ctx.key));if(ret)return ret;
        ret=wc_AesGcmEncrypt(&ctx.aes,ctx.expected,ctx.input,sizeof(ctx.input),
                ctx.iv,sizeof(ctx.iv),ctx.expected_tag,sizeof(ctx.expected_tag),NULL,0);
    } else if(id>=BENCH_CORE_COUNT && id<BENCH_SHAKE_FIRST) {
        unsigned pos=id-BENCH_CORE_COUNT;
        ctx.vector=&lab_crypto_bench_vectors[pos];
        unsigned profile=ctx.vector->profile;
        if(profile<3u) {
            static const enum wc_HashType hashes[]={WC_HASH_TYPE_SHA256,WC_HASH_TYPE_SHA384,WC_HASH_TYPE_SHA512};
            static const word32 sizes[]={32u,48u,64u};
            ret=wc_ecc_init(&ctx.ecc);if(ret)return ret;ctx.ecc_ready=1u;
            ret=wc_EccPublicKeyDecode(ctx.vector->key,&index,&ctx.ecc,ctx.vector->key_len);
            if(ret)return ret;
            ret=wc_ecc_set_rng(&ctx.ecc,&ctx.rng);if(ret)return ret;
            ret=wc_Hash(hashes[profile],ctx.vector->message,ctx.vector->message_len,
                        ctx.digest,sizes[profile]);
        } else if(profile<6u) {
            ret=wc_MlDsaKey_Init(&ctx.mldsa,NULL,INVALID_DEVID);if(ret)return ret;ctx.mldsa_ready=1u;
            ret=wc_MlDsaKey_SetParams(&ctx.mldsa,(byte)(profile==3u?2u:profile==4u?3u:5u));
            if(ret)return ret;
            ret=wc_MlDsaKey_PublicKeyDecode(&ctx.mldsa,ctx.vector->key,
                                             ctx.vector->key_len,&index);
        } else {
            ret=wc_SlhDsaKey_Init(&ctx.slh,slh_param(profile),NULL,INVALID_DEVID);
            if(ret)return ret;
            ctx.slh_ready=1u;
            ret=wc_SlhDsaKey_ImportPublic(&ctx.slh,ctx.vector->key,ctx.vector->key_len);
        }
    } else if(id>=BENCH_ECC_CHECK_FIRST) {
        unsigned profile=id<BENCH_ECC_IMPORT_CHECK_FIRST?
            id-BENCH_ECC_CHECK_FIRST:id-BENCH_ECC_IMPORT_CHECK_FIRST;
        word32 point_len=sizeof(ctx.ecc_point);
        ctx.ecc_profile=profile;
        ctx.vector=&lab_crypto_bench_vectors[profile];
        ret=wc_ecc_init(&ctx.ecc);if(ret)return ret;ctx.ecc_ready=1u;
        ret=wc_EccPublicKeyDecode(ctx.vector->key,&index,&ctx.ecc,ctx.vector->key_len);
        if(ret)return ret;
        ret=wc_ecc_set_rng(&ctx.ecc,&ctx.rng);if(ret)return ret;
        if(id>=BENCH_ECC_IMPORT_CHECK_FIRST) {
            ret=wc_ecc_export_x963(&ctx.ecc,ctx.ecc_point,&point_len);
            if(ret)return ret;
            ctx.ecc_point_len=point_len;
            (void)wc_ecc_free(&ctx.ecc);ctx.ecc_ready=0u;
            (void)wc_FreeRng(&ctx.rng);ctx.rng_ready=0u;
        }
    }
    return ret;
}
static int ecc_import_check(void)
{
    WC_RNG rng; ecc_key key; int rng_ready=0,key_ready=0,ret;
    ret=wc_InitRng(&rng);if(ret)return ret;rng_ready=1;
    ret=wc_ecc_init(&key);if(ret)goto done;key_ready=1;
    ret=wc_ecc_import_x963_ex(ctx.ecc_point,ctx.ecc_point_len,&key,
                               bench_ecc_curve_ids[ctx.ecc_profile]);
    if(ret)goto done;
    ret=wc_ecc_set_rng(&key,&rng);if(ret)goto done;
    ret=wc_ecc_check_key(&key);
done:
    if(key_ready)(void)wc_ecc_free(&key);
    if(rng_ready)(void)wc_FreeRng(&rng);
    return ret;
}
static int call(unsigned id)
{
    int ret=0;word32 length=32u;
    if(id==0u)ret=wc_curve25519_make_key(&ctx.rng,32,&ctx.xkey);
    else if(id==1u) {
        ret=wc_curve25519_shared_secret_ex(&ctx.xkey,&ctx.xpeer,ctx.output,
                                            &length,EC25519_LITTLE_ENDIAN);
        if(!ret&&(length!=ctx.out_len||memcmp(ctx.output,ctx.expected,length)))ret=-22001;
    } else if(id==2u)ret=wc_MlKemKey_MakeKey(&ctx.kem,&ctx.rng);
    else if(id==3u) {
        ret=wc_MlKemKey_Decapsulate(&ctx.kem,ctx.ss,ctx.ct,sizeof(ctx.ct));
        if(!ret&&memcmp(ctx.ss,ctx.expected_ss,sizeof(ctx.ss)))ret=-22002;
    } else if(id==4u) {
        ret=wc_AesGcmEncrypt(&ctx.aes,ctx.output,ctx.input,sizeof(ctx.input),ctx.iv,sizeof(ctx.iv),
                             ctx.tag,sizeof(ctx.tag),NULL,0);
        if(!ret&&(memcmp(ctx.output,ctx.expected,sizeof(ctx.input))||
                  memcmp(ctx.tag,ctx.expected_tag,sizeof(ctx.tag))))ret=-22003;
    } else if(id==5u) {
        ret=wc_AesGcmDecrypt(&ctx.aes,ctx.output,ctx.expected,sizeof(ctx.input),ctx.iv,sizeof(ctx.iv),
                             ctx.expected_tag,sizeof(ctx.expected_tag),NULL,0);
        if(!ret&&memcmp(ctx.output,ctx.input,sizeof(ctx.input)))ret=-22004;
    } else if(id>=6u&&id<=8u) {
        static const enum wc_HashType hashes[]={WC_HASH_TYPE_SHA256,WC_HASH_TYPE_SHA384,WC_HASH_TYPE_SHA512};
        static const word32 sizes[]={32u,48u,64u};
        ret=wc_Hash(hashes[id-6u],ctx.input,sizeof(ctx.input),ctx.digest,sizes[id-6u]);
        if(!ret)bench_sink^=ctx.digest[0];
    } else if(id==9u) {
        ret=wc_HmacInit(&ctx.hmac,NULL,INVALID_DEVID);
        if(ret)return ret;
        ret=wc_HmacSetKey(&ctx.hmac,WC_SHA256,ctx.key,sizeof(ctx.key));
        if(!ret)ret=wc_HmacUpdate(&ctx.hmac,ctx.input,sizeof(ctx.input));
        if(!ret)ret=wc_HmacFinal(&ctx.hmac,ctx.digest);
        wc_HmacFree(&ctx.hmac);
        if(!ret)bench_sink^=ctx.digest[0];
    } else if(id==10u) {
        ret=wc_HKDF(WC_SHA256,ctx.input,32u,ctx.key,sizeof(ctx.key),
                    ctx.input+32u,10u,ctx.output,42u);
        if(!ret)bench_sink^=ctx.output[0];
    } else if(id>=BENCH_SHAKE_FIRST && id<BENCH_ECC_CHECK_FIRST) {
        wc_Shake shake;
        word32 output_len=16u+8u*(id-BENCH_SHAKE_FIRST);
        ret=wc_InitShake256(&shake,NULL,INVALID_DEVID);
        if(ret)return ret;
        ret=wc_Shake256_Update(&shake,ctx.input,sizeof(ctx.input));
        if(!ret)ret=wc_Shake256_Final(&shake,ctx.digest,output_len);
        wc_Shake256_Free(&shake);
        if(!ret)bench_sink^=ctx.digest[0];
    } else if(id>=BENCH_ECC_CHECK_FIRST && id<BENCH_ECC_IMPORT_CHECK_FIRST) {
        ret=wc_ecc_check_key(&ctx.ecc);
    } else if(id>=BENCH_ECC_IMPORT_CHECK_FIRST) {
        ret=ecc_import_check();
    } else {
        unsigned profile=ctx.vector->profile;
        if(profile<3u) {
            static const word32 sizes[]={32u,48u,64u};
            ctx.valid=0;
            ret=wc_ecc_verify_hash(ctx.vector->signature,ctx.vector->signature_len,
                                   ctx.digest,sizes[profile],&ctx.valid,&ctx.ecc);
            if(!ret&&ctx.valid!=1)ret=-22005;
        } else if(profile<6u) {
            ctx.valid=0;
            ret=wc_MlDsaKey_VerifyCtx(&ctx.mldsa,ctx.vector->signature,
                    ctx.vector->signature_len,NULL,0,ctx.vector->message,
                    ctx.vector->message_len,&ctx.valid);
            if(!ret&&ctx.valid!=1)ret=-22006;
        } else {
            ret=wc_SlhDsaKey_Verify(&ctx.slh,NULL,0,ctx.vector->message,
                    ctx.vector->message_len,ctx.vector->signature,ctx.vector->signature_len);
        }
    }
    return ret;
}
static unsigned calls_per_batch(unsigned id)
{
    if(id>=BENCH_ECC_CHECK_FIRST)return 10u;
    if(id>=BENCH_SHAKE_FIRST)return 1000u;
    if(id>=BENCH_CORE_COUNT && lab_crypto_bench_vectors[id-BENCH_CORE_COUNT].profile>=6u)return 10u;
    if(id>=BENCH_CORE_COUNT || id<=3u)return 10u;
    return 1000u; /* Short AES/hash/HMAC/HKDF bursts exceed sample resolution. */
}
static int benchmark(UART_HandleTypeDef *uart,unsigned id)
{
    char line[180];int ret;BenchPoint origin,start,end;
    unsigned calls=calls_per_batch(id);
    if(id>=BENCH_COUNT)return -22010;
    ret=setup(id);if(ret){cleanup();return ret;}
    for(unsigned i=0;i<5u;++i){ret=call(id);if(ret){cleanup();return ret;}}
    send_line(uart,"START\n");
    /* The first PF13 edge starts the meter. Leave it high until host STOP. */
    lab_energy_handshake_level(1u);
    origin=point();
    (void)snprintf(line,sizeof(line),"A,%lu,%lu,%lu,%u\n",
                   (unsigned long)origin.tick,(unsigned long)origin.cycle,
                   (unsigned long)SystemCoreClock,id);
    send_line(uart,line);
    for(unsigned batch=0;batch<BENCH_BATCHES;++batch) {
        start=point();uint32_t idle_start=HAL_GetTick();
        while((uint32_t)(HAL_GetTick()-idle_start)<BENCH_IDLE_MS){__NOP();}
        end=point();report_window(uart,id,batch,"idle",0u,start,end,0);
        start=point();
        for(unsigned i=0;i<calls;++i){ret=call(id);if(ret)break;}
        end=point();report_window(uart,id,batch,"active",ret?0u:calls,start,end,ret);
        if(ret)break;
        HAL_Delay(20u);
    }
    cleanup();
    send_line(uart,ret?"FAIL\n":"DONE\n");
    return ret;
}
int lab_crypto_bench_run(UART_HandleTypeDef *uart)
{
    char line[64],reply[80];unsigned id;int ret;
    CoreDebug->DEMCR|=CoreDebug_DEMCR_TRCENA_Msk;
    DWT->CTRL|=DWT_CTRL_CYCCNTENA_Msk;
    lab_energy_init();
    lab_energy_handshake_level(0u);
    for(;;) {
        (void)snprintf(reply,sizeof(reply),"READY,crypto-bench-v1,%u\n",(unsigned)BENCH_COUNT);
        send_line(uart,reply);
        if(read_line(uart,line,sizeof(line)))return -22020;
        if(strcmp(line,"PING")==0)continue;
        if(sscanf(line,"GO %u",&id)!=1 || id>=BENCH_COUNT){send_line(uart,"ERROR,selection\n");continue;}
        ret=benchmark(uart,id);
        if(ret) { (void)snprintf(reply,sizeof(reply),"ERROR,%d\n",ret);send_line(uart,reply); }
        if(read_line(uart,line,sizeof(line)))return -22021;
        if(strcmp(line,"STOP"))return -22022;
        lab_energy_handshake_level(0u);
    }
}
#else
int lab_crypto_bench_run(UART_HandleTypeDef *uart) { (void)uart;return -1; }
#endif
