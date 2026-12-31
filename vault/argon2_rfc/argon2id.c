#include <argon2.h>
#include <stddef.h>
#include <stdint.h>

int32_t seirei_argon2id(uint8_t *password, size_t password_len, uint8_t *salt, size_t salt_len,
                        uint8_t *secret, size_t secret_len, uint8_t *ad, size_t ad_len,
                        uint32_t mem_kib, uint32_t iterations, uint32_t parallelism,
                        uint8_t *out, size_t out_len) {
    argon2_context context = {
        .out = out,
        .outlen = (uint32_t)out_len,
        .pwd = password,
        .pwdlen = (uint32_t)password_len,
        .salt = salt,
        .saltlen = (uint32_t)salt_len,
        .secret = secret,
        .secretlen = (uint32_t)secret_len,
        .ad = ad,
        .adlen = (uint32_t)ad_len,
        .t_cost = iterations,
        .m_cost = mem_kib,
        .lanes = parallelism,
        .threads = 1,
        .version = ARGON2_VERSION_13,
        .flags = ARGON2_DEFAULT_FLAGS,
    };
    return argon2id_ctx(&context);
}
