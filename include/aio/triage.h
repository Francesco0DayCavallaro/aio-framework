#ifndef AIO_TRIAGE_H
#define AIO_TRIAGE_H

/**
 * @file triage.h
 * @brief Ghidra Headless Triage Wrapper
 *
 * C API wrapper around Ghidra's analyzeHeadless + Jython triage script.
 * Requires GHIDRA_INSTALL_DIR environment variable set.
 */

#include <aio/aio.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Configuration
 * ==========================================================================*/
typedef struct {
    const char *binary_path;    // Input binary to analyze
    const char *output_dir;     // Output directory for reports (default: cwd)
    const char *ghidra_install; // GHIDRA_INSTALL_DIR (default: env var)
    int delete_project;         // Delete temp project after (default: 1)
    int timeout_sec;            // Analysis timeout (default: 300)
} aio_triage_config_t;

/* ============================================================================
 * Results (JSON-serializable structures)
 * ==========================================================================*/
typedef struct {
    char *architecture;
    char *endianness;
    char *entry_point;
} aio_triage_metadata_t;

typedef struct {
    char *name;
    uint64_t start;
    uint64_t end;
    uint64_t size;
    int read;
    int write;
    int execute;
} aio_triage_segment_t;

typedef struct {
    char *name;
    uint64_t address;
} aio_triage_import_t;

typedef struct {
    char *target_function;
    uint64_t call_address;
    char *caller_function;
} aio_triage_call_site_t;

typedef struct {
    uint64_t address;
    char *value;
} aio_triage_suspicious_string_t;

typedef struct {
    aio_triage_metadata_t metadata;
    aio_triage_segment_t *segments;
    size_t segments_count;
    aio_triage_import_t *imports;
    size_t imports_count;
    aio_triage_call_site_t *call_sites;
    size_t call_sites_count;
    aio_triage_suspicious_string_t *suspicious_strings;
    size_t suspicious_strings_count;
} aio_triage_result_t;

/* ============================================================================
 * API
 * ==========================================================================*/

/**
 * Run Ghidra headless triage on a binary.
 *
 * @param config Configuration (binary_path required, others optional)
 * @param result Output result structure (must be freed with aio_triage_result_free)
 * @return AIO_OK on success, error code on failure
 */
aio_error_t aio_triage_run(const aio_triage_config_t *config,
                            aio_triage_result_t **result);

/**
 * Run triage and write JSON + Markdown reports to files.
 *
 * @param config Configuration
 * @param json_path Output JSON path (or NULL for default)
 * @param md_path Output Markdown path (or NULL for default)
 * @return AIO_OK on success
 */
aio_error_t aio_triage_run_to_files(const aio_triage_config_t *config,
                                     const char *json_path,
                                     const char *md_path);

/** Free triage result */
void aio_triage_result_free(aio_triage_result_t *result);

/** Default configuration initializer */
#define AIO_TRIAGE_CONFIG_DEFAULT { \
    .binary_path = NULL, \
    .output_dir = ".", \
    .ghidra_install = NULL, \
    .delete_project = 1, \
    .timeout_sec = 300 \
}

#ifdef __cplusplus
}
#endif

#endif /* AIO_TRIAGE_H */