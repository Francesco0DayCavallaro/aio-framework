#ifndef AIO_SHELLCODE_H
#define AIO_SHELLCODE_H

/**
 * @file shellcode.h
 * @brief Shellcode Encoder/Decoder Kit
 *
 * Encoders: XOR, ADD, ROL, ROR, POLY (polymorphic)
 * Templates: execve, bind, reverse (per architecture)
 * Features: Bad byte avoidance, key finding, decoder stub generation
 */

#include <aio/aio.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Encoder Types
 * ==========================================================================*/
typedef enum {
    AIO_SC_ENC_XOR  = 0,  // byte ^ key
    AIO_SC_ENC_ADD  = 1,  // byte + key
    AIO_SC_ENC_ROL  = 2,  // rotl8(byte, key & 7)
    AIO_SC_ENC_ROR  = 3,  // rotr8(byte, key & 7)
    AIO_SC_ENC_POLY = 4,  // rotl8(byte ^ key, key & 7) + key (4-layer)
} aio_sc_encoder_type_t;

/* ============================================================================
 * Encoder Context
 * ==========================================================================*/
typedef struct {
    uint8_t *data;              // Shellcode buffer (modified in-place)
    size_t len;                 // Length of shellcode
    uint8_t key;                // Encoder key (0 = auto-find)
    aio_sc_encoder_type_t type; // Encoder type
    const uint8_t *bad_bytes;   // Bytes to avoid (NULL = none)
    size_t bad_bytes_len;       // Length of bad_bytes
} aio_sc_encoder_ctx_t;

/* ============================================================================
 * Encoder API
 * ==========================================================================*/

/**
 * Encode shellcode in-place.
 *
 * @param ctx Encoder context (data/len must be set, key=0 for auto-find)
 * @return AIO_OK on success, AIO_ERR_INVAL if bad byte unavoidable
 */
aio_error_t aio_sc_encode(aio_sc_encoder_ctx_t *ctx);

/**
 * Decode shellcode in-place (reverses aio_sc_encode).
 *
 * @param ctx Encoder context (data/len/key/type must match encoding)
 * @return AIO_OK on success
 */
aio_error_t aio_sc_decode(aio_sc_encoder_ctx_t *ctx);

/**
 * Find a key that produces no bad bytes.
 *
 * @param data Shellcode to encode
 * @param len Length of shellcode
 * @param type Encoder type
 * @param bad_bytes Bytes to avoid (optional)
 * @param bad_bytes_len Length of bad_bytes
 * @param out_key Output key (1-254)
 * @return AIO_OK on success, AIO_ERR_NOTFOUND if no key works
 */
aio_error_t aio_sc_find_key(const uint8_t *data, size_t len,
                             aio_sc_encoder_type_t type,
                             const uint8_t *bad_bytes, size_t bad_bytes_len,
                             uint8_t *out_key);

/**
 * Polymorphic encoding: 4 layers with different keys.
 *
 * @param data Input shellcode
 * @param len Length
 * @param bad_bytes Bytes to avoid
 * @param bad_bytes_len Length of bad_bytes
 * @param out_data Output buffer (must be >= len)
 * @param out_len Output length (set to len)
 * @return AIO_OK on success
 */
aio_error_t aio_sc_polymorphic(const uint8_t *data, size_t len,
                                const uint8_t *bad_bytes, size_t bad_bytes_len,
                                uint8_t *out_data, size_t *out_len);

/* ============================================================================
 * Shellcode Templates
 * ==========================================================================*/
typedef enum {
    AIO_SC_TEMPLATE_EXECVE   = 1,  // execve("/bin/sh", 0, 0)
    AIO_SC_TEMPLATE_BIND     = 2,  // bind shell on port
    AIO_SC_TEMPLATE_REVERSE  = 3,  // reverse shell to IP:port
} aio_sc_template_t;

typedef struct {
    aio_arch_t arch;            // Target architecture
    aio_sc_template_t type;     // Template type
    uint16_t port;              // Port (for bind/reverse)
    const char *ip;             // IP address (for reverse)
    const char *cmd;            // Command (for execve, default "/bin/sh")
} aio_sc_template_config_t;

/**
 * Generate shellcode from template.
 *
 * @param config Template configuration
 * @param out_data Output buffer (caller allocates, or NULL to get size)
 * @param out_len Input: buffer size / Output: actual size
 * @return AIO_OK on success, AIO_ERR_NOMEM if buffer too small (out_len=required)
 */
aio_error_t aio_sc_template_generate(const aio_sc_template_config_t *config,
                                      uint8_t *out_data, size_t *out_len);

/**
 * Get decoder stub for encoded shellcode.
 *
 * @param arch Target architecture
 * @param type Encoder type used
 * @param key Encoder key
 * @param out_data Output buffer (or NULL to get size)
 * @param out_len Input: buffer size / Output: actual size
 * @return AIO_OK on success
 */
aio_error_t aio_sc_decoder_stub(aio_arch_t arch,
                                 aio_sc_encoder_type_t type,
                                 uint8_t key,
                                 uint8_t *out_data, size_t *out_len);

/* ============================================================================
 * Common Bad Byte Sets
 * ==========================================================================*/
extern const uint8_t aio_sc_bad_bytes_default[];     // 0x00, 0x0a, 0x0d
extern const size_t aio_sc_bad_bytes_default_len;
extern const uint8_t aio_sc_bad_bytes_http[];        // + 0x2f, 0x3a, 0x3b, 0x3f, 0x40
extern const size_t aio_sc_bad_bytes_http_len;
extern const uint8_t aio_sc_bad_bytes_strict[];      // All non-alphanumeric
extern const size_t aio_sc_bad_bytes_strict_len;

/* ============================================================================
 * Version
 * ==========================================================================*/
const char *aio_sc_version(void);

#ifdef __cplusplus
}
#endif

#endif /* AIO_SHELLCODE_H */