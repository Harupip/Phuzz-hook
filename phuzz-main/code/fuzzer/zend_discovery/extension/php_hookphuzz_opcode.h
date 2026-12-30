#ifndef PHP_HOOKPHUZZ_OPCODE_H
#define PHP_HOOKPHUZZ_OPCODE_H

extern zend_module_entry hookphuzz_opcode_module_entry;
#define phpext_hookphuzz_opcode_ptr &hookphuzz_opcode_module_entry

#define PHP_HOOKPHUZZ_OPCODE_VERSION "0.15.0"
#define HOOKPHUZZ_OPCODE_MAX_EVENTS 65536
#define HOOKPHUZZ_CMPLOG_MAX_EVENTS 1024
#define HOOKPHUZZ_CMPLOG_MAX_VALUE_BYTES 256
#define HOOKPHUZZ_MAX_REGISTRY_BYTES (1024 * 1024)
#define HOOKPHUZZ_MAX_TARGETS 512
#define HOOKPHUZZ_MAX_CALLBACK_BYTES 255
#define HOOKPHUZZ_OPCODE_PHASE5_MAX_EVENTS HOOKPHUZZ_OPCODE_MAX_EVENTS
#define HOOKPHUZZ_MAX_REQUEST_COPIES 64
#define HOOKPHUZZ_MAX_REQUEST_COPY_BYTES (8 * 1024 * 1024)

typedef enum {
    HOOKPHUZZ_SOURCE_GET,
    HOOKPHUZZ_SOURCE_POST,
    HOOKPHUZZ_SOURCE_REQUEST,
    HOOKPHUZZ_SOURCE_COOKIE,
    HOOKPHUZZ_SOURCE_REST
} hookphuzz_source;

typedef struct _hookphuzz_path_key {
    zend_uchar type;
    zend_long int_value;
    zend_string *string_value;
} hookphuzz_path_key;

typedef struct _hookphuzz_provenance {
    const zend_execute_data *frame;
    uint32_t result_var;
    hookphuzz_source source;
    uint32_t depth;
    hookphuzz_path_key *path;
    /* Only for a whole WP_REST_Request array; see hookphuzz_rest_array_is_current(). */
    zend_bool rest_array;
    /* The value is input that a function of hookphuzz_text_functions cleaned. */
    zend_bool cleaned;
    /* The call that returned the value, when only its own result may use the mark. */
    const zend_op *call;
} hookphuzz_provenance;

typedef struct _hookphuzz_element_provenance {
    HashTable *array;
    zend_uchar key_type;
    zend_long int_key;
    zend_string *string_key;
    hookphuzz_source source;
    uint32_t depth;
    hookphuzz_path_key *path;
} hookphuzz_element_provenance;

/* The result of a known copying function called on a request array. */
typedef struct _hookphuzz_request_copy {
    zend_array *array;            /* one reference is held until request shutdown */
    hookphuzz_source source;
    uint32_t depth;
    hookphuzz_path_key *path;
    zend_bool deep;               /* stripslashes_deep of input only: nested arrays are request input too */
} hookphuzz_request_copy;

typedef struct _hookphuzz_event {
    hookphuzz_source source;
    uint32_t depth;
    hookphuzz_path_key *path;
    zend_string *filename;
    zend_string *function_name;
    zend_string *class_name;
    zend_string *root_callback;
    zend_string *current_function;
    zend_bool attributed;
    uint32_t callback_depth;
    zend_long line;
    const char *operation;
} hookphuzz_event;

#define HOOKPHUZZ_GUARD_MAX_ALLOWED_VALUES 32
#define HOOKPHUZZ_GUARD_MAX_CANDIDATE_PATHS 4

typedef struct _hookphuzz_link_path {
    hookphuzz_source source;
    uint32_t depth;
    hookphuzz_path_key *path;
} hookphuzz_link_path;

typedef struct _hookphuzz_comparison_event {
    hookphuzz_source source;
    uint32_t depth;
    hookphuzz_path_key *path;
    const char *opcode;
    const char *provenance_operand;
    zend_string *runtime_value;
    zend_string *comparison_value;
    zend_bool comparison_is_null;
    zend_string *root_callback;
    zend_string *current_function;
    zend_bool attributed;
    uint32_t callback_depth;
    zend_long line;
    /* FUNCTION_GUARD only (function == NULL for opcode comparisons). */
    const char *function;
    const char *link;
    uint32_t candidate_path_count;
    hookphuzz_link_path *candidate_paths;
    zval allowed_values;
    zend_bool allowed_values_truncated;
    int strict;
    zval result;
} hookphuzz_comparison_event;

typedef struct _hookphuzz_context_frame {
    const zend_execute_data *execute_data;
    zend_string *root_callback;
    zend_string *current_function;
    uint32_t depth;
} hookphuzz_context_frame;

ZEND_BEGIN_MODULE_GLOBALS(hookphuzz_opcode)
    zend_long dropped_event_count;
    uint32_t event_count;
    hookphuzz_event *events;
    zend_long dropped_comparison_event_count;
    uint32_t comparison_event_count;
    hookphuzz_comparison_event *comparison_events;
    uint32_t provenance_count;
    hookphuzz_provenance *provenance;
    uint32_t element_provenance_count;
    hookphuzz_element_provenance *element_provenance;
    uint32_t request_copy_count;
    size_t request_copy_bytes;
    hookphuzz_request_copy request_copies[HOOKPHUZZ_MAX_REQUEST_COPIES];
    zend_string *request_id;
    zend_string *request_method;
    zend_string *request_uri;
    zend_bool artifact_enabled;
    zend_bool artifact_flushed;
    uint32_t context_count;
    hookphuzz_context_frame *contexts;
    char *target_callbacks_ini;
    char *target_callbacks_file_ini;
    zend_string **target_callbacks;
    uint32_t target_callback_count;
    uint32_t static_target_count;
    uint32_t file_target_count;
    uint32_t requested_target_count;
    uint32_t target_duplicate_count;
    uint32_t target_rejected_count;
    uint32_t target_capacity_exhausted_count;
    zend_long registry_schema_version;
    zend_string *target_load_status;
    zend_bool file_targets_loaded;
ZEND_END_MODULE_GLOBALS(hookphuzz_opcode)

ZEND_EXTERN_MODULE_GLOBALS(hookphuzz_opcode)
#define HOOKPHUZZ_G(v) ZEND_MODULE_GLOBALS_ACCESSOR(hookphuzz_opcode, v)
#define HOOKPHUZZ_PHASE5_G(v) HOOKPHUZZ_G(v)

#endif
