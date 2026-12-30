#ifdef HAVE_CONFIG_H
# include "config.h"
#endif

#include "php.h"
#include "php_hookphuzz_opcode.h"
#include "ext/json/php_json.h"
#include "ext/standard/info.h"
#include "main/SAPI.h"
#include "main/php_variables.h"
#include "Zend/zend_compile.h"
#include "Zend/zend_execute.h"
#include "Zend/zend_observer.h"
#include "Zend/zend_smart_str.h"
#include "Zend/zend_type_info.h"
#include "Zend/zend_vm_opcodes.h"

#include <errno.h>
#include <ctype.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define HOOKPHUZZ_ARTIFACT_DIR "/shared/opcode-events"

ZEND_DECLARE_MODULE_GLOBALS(hookphuzz_opcode)

PHP_INI_BEGIN()
    STD_PHP_INI_ENTRY("hookphuzz_opcode.target_callbacks", "", PHP_INI_SYSTEM, OnUpdateString,
        target_callbacks_ini, zend_hookphuzz_opcode_globals, hookphuzz_opcode_globals)
    STD_PHP_INI_ENTRY("hookphuzz_opcode.target_callbacks_file", "", PHP_INI_SYSTEM, OnUpdateString,
        target_callbacks_file_ini, zend_hookphuzz_opcode_globals, hookphuzz_opcode_globals)
PHP_INI_END()

typedef enum {
    HOOKPHUZZ_TARGET_ADDED,
    HOOKPHUZZ_TARGET_DUPLICATE,
    HOOKPHUZZ_TARGET_INVALID,
    HOOKPHUZZ_TARGET_CAPACITY_EXHAUSTED
} hookphuzz_target_add_result;

static const char *hookphuzz_source_name(hookphuzz_source source)
{
    switch (source) {
        case HOOKPHUZZ_SOURCE_GET: return "GET";
        case HOOKPHUZZ_SOURCE_POST: return "POST";
        case HOOKPHUZZ_SOURCE_REQUEST: return "REQUEST";
        case HOOKPHUZZ_SOURCE_COOKIE: return "COOKIE";
        case HOOKPHUZZ_SOURCE_REST: return "REST";
    }
    return "UNKNOWN";
}

static void hookphuzz_release_path(hookphuzz_path_key *path, uint32_t depth)
{
    uint32_t index;

    if (path == NULL) return;
    for (index = 0; index < depth; index++) {
        if (path[index].string_value != NULL) zend_string_release(path[index].string_value);
    }
    efree(path);
}

static hookphuzz_path_key *hookphuzz_copy_path(const hookphuzz_path_key *path, uint32_t depth)
{
    hookphuzz_path_key *copy;
    uint32_t index;

    if (depth == 0) return NULL;
    copy = ecalloc(depth, sizeof(*copy));
    for (index = 0; index < depth; index++) {
        copy[index].type = path[index].type;
        copy[index].int_value = path[index].int_value;
        if (path[index].string_value != NULL) copy[index].string_value = zend_string_copy(path[index].string_value);
    }
    return copy;
}

static hookphuzz_path_key *hookphuzz_append_path(const hookphuzz_provenance *provenance, const zval *key)
{
    uint32_t old_depth = provenance->depth;
    hookphuzz_path_key *path = ecalloc(old_depth + 1, sizeof(*path));
    uint32_t index;

    for (index = 0; index < old_depth; index++) {
        path[index].type = provenance->path[index].type;
        path[index].int_value = provenance->path[index].int_value;
        if (provenance->path[index].string_value != NULL) path[index].string_value = zend_string_copy(provenance->path[index].string_value);
    }
    path[old_depth].type = Z_TYPE_P(key);
    if (Z_TYPE_P(key) == IS_STRING) path[old_depth].string_value = zend_string_copy(Z_STR_P(key));
    else path[old_depth].int_value = Z_LVAL_P(key);
    return path;
}

static zend_string *hookphuzz_copy_filename(const zend_execute_data *execute_data)
{
    if (execute_data != NULL && execute_data->func != NULL
        && ZEND_USER_CODE(execute_data->func->type)
        && execute_data->func->op_array.filename != NULL) {
        return zend_string_copy(execute_data->func->op_array.filename);
    }
    return zend_string_init("{unknown}", sizeof("{unknown}") - 1, 0);
}

static zend_string *hookphuzz_copy_function_name(const zend_execute_data *execute_data)
{
    if (execute_data != NULL && execute_data->func != NULL
        && execute_data->func->common.function_name != NULL) {
        return zend_string_copy(execute_data->func->common.function_name);
    }
    return NULL;
}

static zend_string *hookphuzz_copy_class_name(const zend_execute_data *execute_data)
{
    if (execute_data != NULL && execute_data->func != NULL
        && execute_data->func->common.scope != NULL
        && execute_data->func->common.scope->name != NULL) {
        return zend_string_copy(execute_data->func->common.scope->name);
    }
    return NULL;
}

static zend_string *hookphuzz_normalize_function(const zend_execute_data *execute_data)
{
    zend_function *function;

    if (execute_data == NULL || (function = execute_data->func) == NULL
        || !ZEND_USER_CODE(function->type) || function->common.function_name == NULL) return NULL;
    if (function->common.scope != NULL && function->common.scope->name != NULL) {
        return strpprintf(0, "%s::%s", ZSTR_VAL(function->common.scope->name),
            ZSTR_VAL(function->common.function_name));
    }
    if (zend_string_equals_literal(function->common.function_name, "{closure}")
        && function->op_array.filename != NULL) {
        return strpprintf(0, "closure@%s:%u", ZSTR_VAL(function->op_array.filename),
            function->op_array.line_start);
    }
    return zend_string_copy(function->common.function_name);
}

static void hookphuzz_release_targets(void)
{
    uint32_t index;

    for (index = 0; index < HOOKPHUZZ_G(target_callback_count); index++) {
        zend_string_release(HOOKPHUZZ_G(target_callbacks)[index]);
    }
    if (HOOKPHUZZ_G(target_callbacks) != NULL) efree(HOOKPHUZZ_G(target_callbacks));
    HOOKPHUZZ_G(target_callbacks) = NULL;
    HOOKPHUZZ_G(target_callback_count) = 0;
    if (HOOKPHUZZ_G(target_load_status) != NULL) zend_string_release(HOOKPHUZZ_G(target_load_status));
    HOOKPHUZZ_G(target_load_status) = NULL;
}

static void hookphuzz_set_target_status(const char *status)
{
    if (HOOKPHUZZ_G(target_load_status) != NULL) zend_string_release(HOOKPHUZZ_G(target_load_status));
    HOOKPHUZZ_G(target_load_status) = zend_string_init(status, strlen(status), 0);
}

static zend_bool hookphuzz_valid_callback_name(const zend_string *name)
{
    const char *value;
    size_t index, separators = 0;

    if (name == NULL || ZSTR_LEN(name) == 0 || ZSTR_LEN(name) > HOOKPHUZZ_MAX_CALLBACK_BYTES) return 0;
    value = ZSTR_VAL(name);
    for (index = 0; index < ZSTR_LEN(name); index++) {
        if (isalnum((unsigned char) value[index]) || value[index] == '_' || value[index] == '\\') continue;
        if (value[index] == ':' && index + 1 < ZSTR_LEN(name) && value[index + 1] == ':') {
            separators++;
            index++;
            continue;
        }
        return 0;
    }
    return separators <= 1 && value[0] != ':' && value[ZSTR_LEN(name) - 1] != ':';
}

static hookphuzz_target_add_result hookphuzz_add_target(const zend_string *name)
{
    uint32_t index;

    if (!hookphuzz_valid_callback_name(name)) return HOOKPHUZZ_TARGET_INVALID;
    for (index = 0; index < HOOKPHUZZ_G(target_callback_count); index++) {
        if (zend_string_equals_ci(name, HOOKPHUZZ_G(target_callbacks)[index])) return HOOKPHUZZ_TARGET_DUPLICATE;
    }
    if (HOOKPHUZZ_G(target_callback_count) == HOOKPHUZZ_MAX_TARGETS) return HOOKPHUZZ_TARGET_CAPACITY_EXHAUSTED;
    HOOKPHUZZ_G(target_callbacks) = erealloc(HOOKPHUZZ_G(target_callbacks),
        sizeof(zend_string *) * (HOOKPHUZZ_G(target_callback_count) + 1));
    HOOKPHUZZ_G(target_callbacks)[HOOKPHUZZ_G(target_callback_count)++] = zend_string_copy((zend_string *) name);
    return HOOKPHUZZ_TARGET_ADDED;
}

static void hookphuzz_parse_targets(void)
{
    const char *cursor = HOOKPHUZZ_G(target_callbacks_ini);

    if (cursor == NULL) return;
    while (*cursor != '\0') {
        const char *start, *end;
        while (*cursor != '\0' && (isspace((unsigned char) *cursor) || *cursor == ',')) cursor++;
        start = cursor;
        while (*cursor != '\0' && *cursor != ',') cursor++;
        end = cursor;
        while (end > start && isspace((unsigned char) end[-1])) end--;
        if (end > start) {
            zend_string *name = zend_string_init(start, end - start, 0);
            HOOKPHUZZ_G(requested_target_count)++;
            switch (hookphuzz_add_target(name)) {
                case HOOKPHUZZ_TARGET_ADDED:
                    HOOKPHUZZ_G(static_target_count)++;
                    break;
                case HOOKPHUZZ_TARGET_DUPLICATE:
                    HOOKPHUZZ_G(target_duplicate_count)++;
                    break;
                case HOOKPHUZZ_TARGET_INVALID:
                    HOOKPHUZZ_G(target_rejected_count)++;
                    break;
                case HOOKPHUZZ_TARGET_CAPACITY_EXHAUSTED:
                    HOOKPHUZZ_G(target_capacity_exhausted_count)++;
                    break;
            }
            zend_string_release(name);
        }
    }
}

static zend_result hookphuzz_read_all(int fd, char *bytes, size_t length)
{
    size_t offset = 0;
    while (offset < length) {
        ssize_t received = read(fd, bytes + offset, length - offset);
        if (received < 0 && errno == EINTR) continue;
        if (received <= 0) return FAILURE;
        offset += (size_t) received;
    }
    return SUCCESS;
}

static HashTable *hookphuzz_json_hash(zval *value)
{
    if (Z_TYPE_P(value) == IS_ARRAY) return Z_ARRVAL_P(value);
    if (Z_TYPE_P(value) == IS_OBJECT) return Z_OBJPROP_P(value);
    return NULL;
}

static void hookphuzz_load_file_targets(void)
{
    char *bytes = NULL;
    int fd = -1;
    struct stat file_stat;
    zval document, *schema, *registrations, *registration;
    HashTable *document_hash, *registration_hash, *registrations_hash;

    if (HOOKPHUZZ_G(target_callbacks_file_ini) == NULL || HOOKPHUZZ_G(target_callbacks_file_ini)[0] == '\0') {
        hookphuzz_set_target_status("disabled");
        return;
    }
    fd = open(HOOKPHUZZ_G(target_callbacks_file_ini), O_RDONLY);
    if (fd < 0) {
        hookphuzz_set_target_status(errno == ENOENT ? "missing" : "malformed");
        return;
    }
    if (fstat(fd, &file_stat) != 0 || file_stat.st_size < 0 || file_stat.st_size > HOOKPHUZZ_MAX_REGISTRY_BYTES) {
        close(fd); hookphuzz_set_target_status("malformed"); return;
    }
    if (file_stat.st_size == 0) { close(fd); hookphuzz_set_target_status("empty"); return; }
    bytes = emalloc((size_t) file_stat.st_size + 1);
    if (hookphuzz_read_all(fd, bytes, (size_t) file_stat.st_size) != SUCCESS) {
        close(fd); efree(bytes); hookphuzz_set_target_status("malformed"); return;
    }
    close(fd); bytes[file_stat.st_size] = '\0';
    ZVAL_NULL(&document);
    php_json_decode_ex(&document, bytes, (size_t) file_stat.st_size, PHP_JSON_OBJECT_AS_ARRAY, 32);
    efree(bytes);
    document_hash = hookphuzz_json_hash(&document);
    if (document_hash == NULL) { zval_ptr_dtor(&document); hookphuzz_set_target_status("malformed"); return; }
    schema = zend_hash_str_find(document_hash, ZEND_STRL("schema_version"));
    if (schema == NULL || Z_TYPE_P(schema) != IS_LONG || Z_LVAL_P(schema) != 1) {
        zval_ptr_dtor(&document); hookphuzz_set_target_status("unsupported_schema"); return;
    }
    registrations = zend_hash_str_find(document_hash, ZEND_STRL("registrations"));
    registrations_hash = registrations == NULL ? NULL : hookphuzz_json_hash(registrations);
    if (registrations_hash == NULL) {
        zval_ptr_dtor(&document); hookphuzz_set_target_status("malformed"); return;
    }
    HOOKPHUZZ_G(registry_schema_version) = 1;
    ZEND_HASH_FOREACH_VAL(registrations_hash, registration) {
        zval *canonical, *type, *callback;
        HOOKPHUZZ_G(requested_target_count)++;
        registration_hash = hookphuzz_json_hash(registration);
        if (registration_hash == NULL) { HOOKPHUZZ_G(target_rejected_count)++; continue; }
        canonical = zend_hash_str_find(registration_hash, ZEND_STRL("canonical_callback"));
        type = zend_hash_str_find(registration_hash, ZEND_STRL("callback_type"));
        callback = zend_hash_str_find(registration_hash, ZEND_STRL("callback"));
        if (canonical == NULL || Z_TYPE_P(canonical) != IS_STRING || type == NULL || Z_TYPE_P(type) != IS_STRING
            || (callback != NULL && (Z_TYPE_P(callback) != IS_STRING || Z_STRLEN_P(callback) == 0
                || Z_STRLEN_P(callback) > HOOKPHUZZ_MAX_CALLBACK_BYTES))
            || (strcmp(Z_STRVAL_P(type), "function") != 0 && strcmp(Z_STRVAL_P(type), "static_method") != 0
                && strcmp(Z_STRVAL_P(type), "object_method") != 0)) {
            HOOKPHUZZ_G(target_rejected_count)++; continue;
        }
        switch (hookphuzz_add_target(Z_STR_P(canonical))) {
            case HOOKPHUZZ_TARGET_ADDED:
                HOOKPHUZZ_G(file_target_count)++;
                break;
            case HOOKPHUZZ_TARGET_DUPLICATE:
                HOOKPHUZZ_G(target_duplicate_count)++;
                break;
            case HOOKPHUZZ_TARGET_INVALID:
                HOOKPHUZZ_G(target_rejected_count)++;
                break;
            case HOOKPHUZZ_TARGET_CAPACITY_EXHAUSTED:
                HOOKPHUZZ_G(target_capacity_exhausted_count)++;
                break;
        }
    } ZEND_HASH_FOREACH_END();
    zval_ptr_dtor(&document);
    hookphuzz_set_target_status((HOOKPHUZZ_G(target_rejected_count) || HOOKPHUZZ_G(target_capacity_exhausted_count))
        ? "partially_loaded" : "loaded");
}

static zend_bool hookphuzz_is_target(const zend_string *name)
{
    uint32_t index;

    if (name == NULL) return 0;
    for (index = 0; index < HOOKPHUZZ_G(target_callback_count); index++) {
        if (zend_string_equals_ci(name, HOOKPHUZZ_G(target_callbacks)[index])) return 1;
    }
    return 0;
}

static hookphuzz_context_frame *hookphuzz_find_context(const zend_execute_data *execute_data)
{
    const zend_execute_data *cursor;
    uint32_t index;

    for (index = HOOKPHUZZ_G(context_count); index > 0; index--) {
        hookphuzz_context_frame *frame = &HOOKPHUZZ_G(contexts)[index - 1];
        if (frame->execute_data == execute_data) return frame;
    }
    for (cursor = execute_data == NULL ? NULL : execute_data->prev_execute_data;
         cursor != NULL;
         cursor = cursor->prev_execute_data) {
        for (index = HOOKPHUZZ_G(context_count); index > 0; index--) {
            hookphuzz_context_frame *frame = &HOOKPHUZZ_G(contexts)[index - 1];
            if (frame->execute_data == cursor) return frame;
        }
    }
    return NULL;
}

static void hookphuzz_release_contexts(void)
{
    uint32_t index;

    for (index = 0; index < HOOKPHUZZ_G(context_count); index++) {
        zend_string_release(HOOKPHUZZ_G(contexts)[index].root_callback);
        zend_string_release(HOOKPHUZZ_G(contexts)[index].current_function);
    }
    if (HOOKPHUZZ_G(contexts) != NULL) efree(HOOKPHUZZ_G(contexts));
    HOOKPHUZZ_G(contexts) = NULL;
    HOOKPHUZZ_G(context_count) = 0;
}

static void hookphuzz_release_provenance(void);

static void hookphuzz_context_begin(zend_execute_data *execute_data)
{
    zend_string *name = hookphuzz_normalize_function(execute_data);
    hookphuzz_context_frame *parent = HOOKPHUZZ_G(context_count) == 0 ? NULL
        : &HOOKPHUZZ_G(contexts)[HOOKPHUZZ_G(context_count) - 1];
    hookphuzz_context_frame *frame;

    if (name == NULL) return;
    if (!hookphuzz_is_target(name) && parent == NULL) {
        zend_string_release(name);
        return;
    }
    if (parent == NULL && hookphuzz_is_target(name)) {
        hookphuzz_release_provenance();
    }
    HOOKPHUZZ_G(contexts) = erealloc(HOOKPHUZZ_G(contexts),
        sizeof(hookphuzz_context_frame) * (HOOKPHUZZ_G(context_count) + 1));
    frame = &HOOKPHUZZ_G(contexts)[HOOKPHUZZ_G(context_count)++];
    if (parent != NULL) parent = frame - 1; /* erealloc() can move the table */
    frame->execute_data = execute_data;
    frame->current_function = name;
    if (hookphuzz_is_target(name)) {
        frame->root_callback = zend_string_copy(name);
        frame->depth = 0;
    } else {
        frame->root_callback = zend_string_copy(parent->root_callback);
        frame->depth = parent->depth + 1;
    }
}

static void hookphuzz_context_end(zend_execute_data *execute_data)
{
    hookphuzz_context_frame *frame;

    if (HOOKPHUZZ_G(context_count) == 0) return;
    frame = &HOOKPHUZZ_G(contexts)[HOOKPHUZZ_G(context_count) - 1];
    if (frame->execute_data != execute_data) return;
    zend_string_release(frame->root_callback);
    zend_string_release(frame->current_function);
    HOOKPHUZZ_G(context_count)--;
}

static void hookphuzz_release_events(void)
{
    uint32_t index;

    for (index = 0; index < HOOKPHUZZ_G(event_count); index++) {
        hookphuzz_event *event = &HOOKPHUZZ_G(events)[index];
        hookphuzz_release_path(event->path, event->depth);
        if (event->filename != NULL) zend_string_release(event->filename);
        if (event->function_name != NULL) zend_string_release(event->function_name);
        if (event->class_name != NULL) zend_string_release(event->class_name);
        if (event->root_callback != NULL) zend_string_release(event->root_callback);
        if (event->current_function != NULL) zend_string_release(event->current_function);
    }
    if (HOOKPHUZZ_G(events) != NULL) efree(HOOKPHUZZ_G(events));
    HOOKPHUZZ_G(events) = NULL;
    HOOKPHUZZ_G(event_count) = 0;
}

static void hookphuzz_release_comparison_events(void)
{
    uint32_t index;

    for (index = 0; index < HOOKPHUZZ_G(comparison_event_count); index++) {
        hookphuzz_comparison_event *event = &HOOKPHUZZ_G(comparison_events)[index];
        hookphuzz_release_path(event->path, event->depth);
        if (event->runtime_value != NULL) zend_string_release(event->runtime_value);
        if (event->comparison_value != NULL) zend_string_release(event->comparison_value);
        if (event->root_callback != NULL) zend_string_release(event->root_callback);
        if (event->current_function != NULL) zend_string_release(event->current_function);
        if (event->candidate_paths != NULL) {
            uint32_t path_index;
            for (path_index = 0; path_index < event->candidate_path_count; path_index++) {
                hookphuzz_release_path(event->candidate_paths[path_index].path, event->candidate_paths[path_index].depth);
            }
            efree(event->candidate_paths);
        }
        zval_ptr_dtor(&event->allowed_values);
    }
    if (HOOKPHUZZ_G(comparison_events) != NULL) efree(HOOKPHUZZ_G(comparison_events));
    HOOKPHUZZ_G(comparison_events) = NULL;
    HOOKPHUZZ_G(comparison_event_count) = 0;
}

static void hookphuzz_release_provenance(void)
{
    uint32_t index;

    for (index = 0; index < HOOKPHUZZ_PHASE5_G(provenance_count); index++) {
        hookphuzz_release_path(HOOKPHUZZ_PHASE5_G(provenance)[index].path,
            HOOKPHUZZ_PHASE5_G(provenance)[index].depth);
    }
    if (HOOKPHUZZ_PHASE5_G(provenance) != NULL) efree(HOOKPHUZZ_PHASE5_G(provenance));
    HOOKPHUZZ_PHASE5_G(provenance) = NULL;
    HOOKPHUZZ_PHASE5_G(provenance_count) = 0;
}

static void hookphuzz_release_element_provenance(void)
{
    uint32_t index;

    for (index = 0; index < HOOKPHUZZ_PHASE5_G(element_provenance_count); index++) {
        hookphuzz_element_provenance *item = &HOOKPHUZZ_PHASE5_G(element_provenance)[index];
        if (item->string_key != NULL) zend_string_release(item->string_key);
        hookphuzz_release_path(item->path, item->depth);
    }
    if (HOOKPHUZZ_PHASE5_G(element_provenance) != NULL) efree(HOOKPHUZZ_PHASE5_G(element_provenance));
    HOOKPHUZZ_PHASE5_G(element_provenance) = NULL;
    HOOKPHUZZ_PHASE5_G(element_provenance_count) = 0;
}

static void hookphuzz_release_request_copies(void)
{
    uint32_t index;

    for (index = 0; index < HOOKPHUZZ_G(request_copy_count); index++) {
        zend_array_release(HOOKPHUZZ_G(request_copies)[index].array);
        hookphuzz_release_path(HOOKPHUZZ_G(request_copies)[index].path, HOOKPHUZZ_G(request_copies)[index].depth);
    }
    HOOKPHUZZ_G(request_copy_count) = 0;
    HOOKPHUZZ_G(request_copy_bytes) = 0;
}

static void hookphuzz_release_request_metadata(void)
{
    if (HOOKPHUZZ_PHASE5_G(request_id) != NULL) zend_string_release(HOOKPHUZZ_PHASE5_G(request_id));
    if (HOOKPHUZZ_PHASE5_G(request_method) != NULL) zend_string_release(HOOKPHUZZ_PHASE5_G(request_method));
    if (HOOKPHUZZ_PHASE5_G(request_uri) != NULL) zend_string_release(HOOKPHUZZ_PHASE5_G(request_uri));
    HOOKPHUZZ_PHASE5_G(request_id) = NULL;
    HOOKPHUZZ_PHASE5_G(request_method) = NULL;
    HOOKPHUZZ_PHASE5_G(request_uri) = NULL;
}

static void hookphuzz_remove_frame_provenance(const zend_execute_data *frame)
{
    uint32_t index = 0;

    while (index < HOOKPHUZZ_PHASE5_G(provenance_count)) {
        hookphuzz_provenance *item = &HOOKPHUZZ_PHASE5_G(provenance)[index];
        if (item->frame != frame) {
            index++;
            continue;
        }
        hookphuzz_release_path(item->path, item->depth);
        HOOKPHUZZ_PHASE5_G(provenance_count)--;
        if (index != HOOKPHUZZ_PHASE5_G(provenance_count)) {
            HOOKPHUZZ_PHASE5_G(provenance)[index] = HOOKPHUZZ_PHASE5_G(provenance)[HOOKPHUZZ_PHASE5_G(provenance_count)];
        }
    }
}

static hookphuzz_provenance *hookphuzz_find_provenance(const zend_execute_data *frame, uint32_t result_var)
{
    uint32_t index;

    for (index = 0; index < HOOKPHUZZ_PHASE5_G(provenance_count); index++) {
        hookphuzz_provenance *item = &HOOKPHUZZ_PHASE5_G(provenance)[index];
        if (item->frame == frame && item->result_var == result_var) return item;
    }
    return NULL;
}

static void hookphuzz_set_provenance_for_result(const zend_execute_data *frame, uint32_t result_var,
    hookphuzz_source source, hookphuzz_path_key *path, uint32_t depth)
{
    hookphuzz_provenance *item;
    uint32_t index;

    item = hookphuzz_find_provenance(frame, result_var);
    if (item == NULL) {
        for (index = 0; index < HOOKPHUZZ_PHASE5_G(provenance_count); index++) {
            if (HOOKPHUZZ_PHASE5_G(provenance)[index].frame == NULL) {
                item = &HOOKPHUZZ_PHASE5_G(provenance)[index];
                break;
            }
        }
        if (item == NULL && HOOKPHUZZ_PHASE5_G(provenance_count) == HOOKPHUZZ_OPCODE_PHASE5_MAX_EVENTS) {
            hookphuzz_release_path(path, depth);
            return;
        }
        if (HOOKPHUZZ_PHASE5_G(provenance) == NULL) {
            HOOKPHUZZ_PHASE5_G(provenance) = ecalloc(HOOKPHUZZ_OPCODE_PHASE5_MAX_EVENTS, sizeof(hookphuzz_provenance));
        }
        if (item == NULL) item = &HOOKPHUZZ_PHASE5_G(provenance)[HOOKPHUZZ_PHASE5_G(provenance_count)++];
    } else {
        hookphuzz_release_path(item->path, item->depth);
    }
    item->frame = frame;
    item->result_var = result_var;
    item->source = source;
    item->depth = depth;
    item->path = path;
    item->rest_array = 0;
    item->cleaned = 0;
    item->call = NULL;
}

/* The slot now holds a whole WP_REST_Request array, returned by call unless that is NULL. */
static void hookphuzz_set_rest_array(const zend_execute_data *frame, uint32_t result_var, const zend_op *call)
{
    hookphuzz_provenance *item = hookphuzz_find_provenance(frame, result_var);

    if (item == NULL) return;
    item->rest_array = 1;
    item->call = call;
}

/* The slot now holds cleaned input, returned by call unless that is NULL. */
static void hookphuzz_set_cleaned(const zend_execute_data *frame, uint32_t result_var, const zend_op *call)
{
    hookphuzz_provenance *item = hookphuzz_find_provenance(frame, result_var);

    if (item == NULL) return;
    item->cleaned = 1;
    item->call = call;
}

static void hookphuzz_clear_provenance_for_result(const zend_execute_data *frame, uint32_t result_var)
{
    uint32_t index;

    for (index = 0; index < HOOKPHUZZ_PHASE5_G(provenance_count); index++) {
        hookphuzz_provenance *item = &HOOKPHUZZ_PHASE5_G(provenance)[index];
        if (item->frame == frame && item->result_var == result_var) {
            hookphuzz_release_path(item->path, item->depth);
            item->frame = NULL;
            item->result_var = 0;
            item->depth = 0;
            item->path = NULL;
            return;
        }
    }
}

static void hookphuzz_set_provenance(const zend_execute_data *frame, const zend_op *opline,
    hookphuzz_source source, hookphuzz_path_key *path, uint32_t depth)
{
    if (opline->result_type != IS_TMP_VAR && opline->result_type != IS_VAR && opline->result_type != IS_CV) {
        hookphuzz_release_path(path, depth);
        return;
    }
    hookphuzz_set_provenance_for_result(frame, opline->result.var, source, path, depth);
}

static zend_bool hookphuzz_element_key_matches(const hookphuzz_element_provenance *item, const zval *key)
{
    while (Z_TYPE_P(key) == IS_REFERENCE) key = Z_REFVAL_P(key);
    if (item->key_type != Z_TYPE_P(key)) return 0;
    if (item->key_type == IS_STRING) return zend_string_equals(item->string_key, Z_STR_P(key));
    if (item->key_type == IS_LONG) return item->int_key == Z_LVAL_P(key);
    return 0;
}

static hookphuzz_element_provenance *hookphuzz_find_element_provenance(HashTable *array, const zval *key)
{
    uint32_t index;

    if (array == NULL || key == NULL) return NULL;
    for (index = 0; index < HOOKPHUZZ_PHASE5_G(element_provenance_count); index++) {
        hookphuzz_element_provenance *item = &HOOKPHUZZ_PHASE5_G(element_provenance)[index];
        if (item->array == array && hookphuzz_element_key_matches(item, key)) return item;
    }
    return NULL;
}

/* Removes the mark of one key, or every mark of the array when key is NULL. */
static void hookphuzz_clear_element_provenance(HashTable *array, const zval *key)
{
    uint32_t index = 0;

    while (index < HOOKPHUZZ_PHASE5_G(element_provenance_count)) {
        hookphuzz_element_provenance *item = &HOOKPHUZZ_PHASE5_G(element_provenance)[index];
        if (item->array != array || (key != NULL && !hookphuzz_element_key_matches(item, key))) {
            index++;
            continue;
        }
        if (item->string_key != NULL) zend_string_release(item->string_key);
        hookphuzz_release_path(item->path, item->depth);
        HOOKPHUZZ_PHASE5_G(element_provenance_count)--;
        if (index != HOOKPHUZZ_PHASE5_G(element_provenance_count)) {
            HOOKPHUZZ_PHASE5_G(element_provenance)[index] =
                HOOKPHUZZ_PHASE5_G(element_provenance)[HOOKPHUZZ_PHASE5_G(element_provenance_count)];
        }
        if (key != NULL) return;
    }
}

static void hookphuzz_set_element_provenance(HashTable *array, const zval *key,
    hookphuzz_source source, const hookphuzz_path_key *path, uint32_t depth)
{
    hookphuzz_element_provenance *item;

    if (array == NULL || key == NULL) return;
    while (Z_TYPE_P(key) == IS_REFERENCE) key = Z_REFVAL_P(key);
    if (Z_TYPE_P(key) != IS_STRING && Z_TYPE_P(key) != IS_LONG) return;
    item = hookphuzz_find_element_provenance(array, key);
    if (item == NULL) {
        if (HOOKPHUZZ_PHASE5_G(element_provenance_count) == HOOKPHUZZ_OPCODE_PHASE5_MAX_EVENTS) return;
        if (HOOKPHUZZ_PHASE5_G(element_provenance) == NULL) {
            HOOKPHUZZ_PHASE5_G(element_provenance) =
                ecalloc(HOOKPHUZZ_OPCODE_PHASE5_MAX_EVENTS, sizeof(hookphuzz_element_provenance));
        }
        item = &HOOKPHUZZ_PHASE5_G(element_provenance)[HOOKPHUZZ_PHASE5_G(element_provenance_count)++];
    } else {
        if (item->string_key != NULL) zend_string_release(item->string_key);
        hookphuzz_release_path(item->path, item->depth);
    }
    item->array = array;
    item->key_type = Z_TYPE_P(key);
    item->int_key = Z_TYPE_P(key) == IS_LONG ? Z_LVAL_P(key) : 0;
    item->string_key = Z_TYPE_P(key) == IS_STRING ? zend_string_copy(Z_STR_P(key)) : NULL;
    item->source = source;
    item->depth = depth;
    item->path = hookphuzz_copy_path(path, depth);
}

/* Marks the keys that both arrays have as they are marked in from. Marks at the address of to were left by a freed array. */
static void hookphuzz_copy_element_provenance(HashTable *from, HashTable *to)
{
    uint32_t index;

    hookphuzz_clear_element_provenance(to, NULL);
    for (index = 0; index < HOOKPHUZZ_PHASE5_G(element_provenance_count); index++) {
        const hookphuzz_element_provenance *item = &HOOKPHUZZ_PHASE5_G(element_provenance)[index];
        zval key;

        if (item->array != from) continue;
        if (item->string_key != NULL) ZVAL_STR(&key, item->string_key);
        else ZVAL_LONG(&key, item->int_key);
        if (item->string_key != NULL ? !zend_hash_exists(to, item->string_key)
            : !zend_hash_index_exists(to, (zend_ulong) item->int_key)) continue;
        hookphuzz_set_element_provenance(to, &key, item->source, item->path, item->depth);
    }
}

static void hookphuzz_clear_provenance_for_opline_result(const zend_execute_data *frame, const zend_op *opline)
{
    if (opline->result_type == IS_TMP_VAR || opline->result_type == IS_VAR || opline->result_type == IS_CV) {
        hookphuzz_clear_provenance_for_result(frame, opline->result.var);
    }
}

static const zend_op *hookphuzz_find_producer(const zend_op_array *op_array, const zend_op *use, uint32_t var);

static hookphuzz_provenance *hookphuzz_find_operand_provenance(const zend_execute_data *frame,
    zend_uchar operand_type, const znode_op *operand)
{
    hookphuzz_provenance *item;

    if (operand_type != IS_TMP_VAR && operand_type != IS_VAR && operand_type != IS_CV) return NULL;
    item = hookphuzz_find_provenance(frame, operand->var);
    /* Nothing clears the slot of a call result, and OPcache reuses it for the results of other calls. */
    if (item != NULL && item->cleaned && item->call != NULL
        && hookphuzz_find_producer(&frame->func->op_array, frame->opline, operand->var) != item->call) return NULL;
    return item;
}

static zval *hookphuzz_operand_zval(zend_execute_data *execute_data, const zend_op *opline,
    zend_uchar operand_type, const znode_op *operand)
{
    if (operand_type == IS_CONST) return (zval *) RT_CONSTANT(opline, *operand);
    if (operand_type == IS_TMP_VAR || operand_type == IS_VAR || operand_type == IS_CV) {
        return zend_get_zval_ptr(opline, operand_type, operand, execute_data);
    }
    return NULL;
}

static zend_string *hookphuzz_scalar_copy(const zval *value)
{
    if (value == NULL) return NULL;
    while (Z_TYPE_P(value) == IS_REFERENCE) value = Z_REFVAL_P(value);
    switch (Z_TYPE_P(value)) {
        case IS_STRING:
            if (Z_STRLEN_P(value) > HOOKPHUZZ_CMPLOG_MAX_VALUE_BYTES) return NULL;
            return zend_string_copy(Z_STR_P(value));
        case IS_LONG:
            return strpprintf(0, "%ld", (long) Z_LVAL_P(value));
        case IS_TRUE:
            return zend_string_init("true", sizeof("true") - 1, 0);
        case IS_FALSE:
            return zend_string_init("false", sizeof("false") - 1, 0);
        case IS_DOUBLE:
            return strpprintf(0, "%.17g", Z_DVAL_P(value));
        default:
            return NULL;
    }
}

static zend_bool hookphuzz_contains_ci(const zend_string *value, const char *needle)
{
    size_t value_length, needle_length, index, needle_index;

    if (value == NULL || needle == NULL) return 0;
    value_length = ZSTR_LEN(value);
    needle_length = strlen(needle);
    if (needle_length == 0 || needle_length > value_length) return 0;
    for (index = 0; index + needle_length <= value_length; index++) {
        for (needle_index = 0; needle_index < needle_length; needle_index++) {
            if (tolower((unsigned char) ZSTR_VAL(value)[index + needle_index])
                != tolower((unsigned char) needle[needle_index])) break;
        }
        if (needle_index == needle_length) return 1;
    }
    return 0;
}

static zend_bool hookphuzz_sensitive_path(const hookphuzz_provenance *provenance)
{
    const zend_string *last;

    if (provenance == NULL || provenance->depth == 0) return 1;
    last = provenance->path[provenance->depth - 1].string_value;
    if (last == NULL) return 0;
    return hookphuzz_contains_ci(last, "nonce")
        || hookphuzz_contains_ci(last, "password")
        || hookphuzz_contains_ci(last, "secret")
        || hookphuzz_contains_ci(last, "token")
        || hookphuzz_contains_ci(last, "authorization")
        || hookphuzz_contains_ci(last, "auth");
}

static const char *hookphuzz_comparison_opcode_name(zend_uchar opcode)
{
    switch (opcode) {
        case ZEND_IS_EQUAL: return "IS_EQUAL";
        case ZEND_IS_NOT_EQUAL: return "IS_NOT_EQUAL";
        case ZEND_IS_IDENTICAL: return "IS_IDENTICAL";
        case ZEND_IS_NOT_IDENTICAL: return "IS_NOT_IDENTICAL";
    }
    return NULL;
}

static zend_bool hookphuzz_same_string(const zend_string *left, const zend_string *right)
{
    return left != NULL && right != NULL && ZSTR_LEN(left) == ZSTR_LEN(right)
        && memcmp(ZSTR_VAL(left), ZSTR_VAL(right), ZSTR_LEN(left)) == 0;
}

static zend_bool hookphuzz_same_comparison_path(const hookphuzz_comparison_event *event,
    const hookphuzz_provenance *provenance)
{
    uint32_t index;

    if (event->source != provenance->source || event->depth != provenance->depth) return 0;
    for (index = 0; index < event->depth; index++) {
        if (event->path[index].type != provenance->path[index].type
            || event->path[index].int_value != provenance->path[index].int_value) return 0;
        if (event->path[index].type == IS_STRING
            && !hookphuzz_same_string(event->path[index].string_value, provenance->path[index].string_value)) return 0;
    }
    return 1;
}

static void hookphuzz_record_comparison_event(const zend_execute_data *execute_data, const zend_op *opline,
    const hookphuzz_provenance *provenance, const zval *runtime_value, const zval *comparison_value,
    const char *opcode, const char *provenance_operand)
{
    hookphuzz_context_frame *context;
    zend_string *runtime_copy, *comparison_copy;
    hookphuzz_comparison_event *event;
    uint32_t index;
    zend_bool comparison_is_null = strcmp(opcode, "TYPE_CHECK") == 0 && Z_TYPE_P(comparison_value) == IS_NULL;

    context = hookphuzz_find_context(execute_data);
    if (context == NULL || hookphuzz_sensitive_path(provenance)) return;
    runtime_copy = hookphuzz_scalar_copy(runtime_value);
    comparison_copy = comparison_is_null ? zend_string_init("null", 4, 0)
        : hookphuzz_scalar_copy(comparison_value);
    if (runtime_copy == NULL || comparison_copy == NULL) {
        if (runtime_copy != NULL) zend_string_release(runtime_copy);
        if (comparison_copy != NULL) zend_string_release(comparison_copy);
        return;
    }
    if (!comparison_is_null && hookphuzz_same_string(runtime_copy, comparison_copy)) {
        zend_string_release(runtime_copy);
        zend_string_release(comparison_copy);
        return;
    }
    for (index = 0; index < HOOKPHUZZ_G(comparison_event_count); index++) {
        event = &HOOKPHUZZ_G(comparison_events)[index];
        if (event->opcode == opcode && event->provenance_operand == provenance_operand
            && event->comparison_is_null == comparison_is_null
            && hookphuzz_same_string(event->runtime_value, runtime_copy)
            && hookphuzz_same_string(event->comparison_value, comparison_copy)
            && hookphuzz_same_string(event->root_callback, context->root_callback)
            && hookphuzz_same_comparison_path(event, provenance)) {
            zend_string_release(runtime_copy);
            zend_string_release(comparison_copy);
            return;
        }
    }
    if (HOOKPHUZZ_G(comparison_event_count) == HOOKPHUZZ_CMPLOG_MAX_EVENTS) {
        HOOKPHUZZ_G(dropped_comparison_event_count)++;
        zend_string_release(runtime_copy);
        zend_string_release(comparison_copy);
        return;
    }
    if (HOOKPHUZZ_G(comparison_events) == NULL) {
        HOOKPHUZZ_G(comparison_events) = ecalloc(HOOKPHUZZ_CMPLOG_MAX_EVENTS, sizeof(hookphuzz_comparison_event));
    }
    event = &HOOKPHUZZ_G(comparison_events)[HOOKPHUZZ_G(comparison_event_count)++];
    event->source = provenance->source;
    event->depth = provenance->depth;
    event->path = hookphuzz_copy_path(provenance->path, provenance->depth);
    event->opcode = opcode;
    event->provenance_operand = provenance_operand;
    event->runtime_value = runtime_copy;
    event->comparison_value = comparison_copy;
    event->comparison_is_null = comparison_is_null;
    event->root_callback = zend_string_copy(context->root_callback);
    event->current_function = zend_string_copy(context->current_function);
    event->attributed = 1;
    event->callback_depth = context->depth;
    event->line = opline->lineno;
}

static zend_bool hookphuzz_rest_array_is_current(const zend_execute_data *frame, const zend_op *use,
    zend_uchar operand_type, const hookphuzz_provenance *mark);

static int hookphuzz_copy_provenance_handler(zend_execute_data *execute_data)
{
    const zend_op *opline = execute_data->opline;
    zend_uchar source_type = opline->op1_type;
    const znode_op *source_operand = &opline->op1;
    hookphuzz_provenance *provenance;
    zend_bool rest_array, cleaned;

    if (!HOOKPHUZZ_PHASE5_G(artifact_enabled)) return ZEND_USER_OPCODE_DISPATCH;
    if (opline->opcode == ZEND_ASSIGN) {
        source_type = opline->op2_type;
        source_operand = &opline->op2;
    }
    provenance = hookphuzz_find_operand_provenance(execute_data, source_type, source_operand);
    if (provenance != NULL) {
        rest_array = hookphuzz_rest_array_is_current(execute_data, opline, source_type, provenance);
        cleaned = provenance->cleaned;
        hookphuzz_set_provenance(execute_data, opline, provenance->source,
            hookphuzz_copy_path(provenance->path, provenance->depth), provenance->depth);
        if (rest_array && opline->result_type != IS_UNUSED) {
            hookphuzz_set_rest_array(execute_data, opline->result.var, NULL);
        }
        if (cleaned && opline->result_type != IS_UNUSED) hookphuzz_set_cleaned(execute_data, opline->result.var, NULL);
        if (opline->opcode == ZEND_ASSIGN
            && (opline->op1_type == IS_TMP_VAR || opline->op1_type == IS_VAR || opline->op1_type == IS_CV)) {
            hookphuzz_set_provenance_for_result(execute_data, opline->op1.var, provenance->source,
                hookphuzz_copy_path(provenance->path, provenance->depth), provenance->depth);
            if (rest_array) hookphuzz_set_rest_array(execute_data, opline->op1.var, NULL);
            if (cleaned) hookphuzz_set_cleaned(execute_data, opline->op1.var, NULL);
        }
    } else {
        hookphuzz_clear_provenance_for_opline_result(execute_data, opline);
        if (opline->opcode == ZEND_ASSIGN
            && (opline->op1_type == IS_TMP_VAR || opline->op1_type == IS_VAR || opline->op1_type == IS_CV)) {
            hookphuzz_clear_provenance_for_result(execute_data, opline->op1.var);
        }
    }
    return ZEND_USER_OPCODE_DISPATCH;
}

static int hookphuzz_comparison_handler(zend_execute_data *execute_data)
{
    const zend_op *opline = execute_data->opline;
    const char *opcode = hookphuzz_comparison_opcode_name(opline->opcode);
    hookphuzz_provenance *left_provenance, *right_provenance;
    zval *left, *right;

    if (!HOOKPHUZZ_PHASE5_G(artifact_enabled) || opcode == NULL) return ZEND_USER_OPCODE_DISPATCH;
    left_provenance = hookphuzz_find_operand_provenance(execute_data, opline->op1_type, &opline->op1);
    right_provenance = hookphuzz_find_operand_provenance(execute_data, opline->op2_type, &opline->op2);
    if ((left_provenance == NULL) == (right_provenance == NULL)) return ZEND_USER_OPCODE_DISPATCH;
    left = hookphuzz_operand_zval(execute_data, opline, opline->op1_type, &opline->op1);
    right = hookphuzz_operand_zval(execute_data, opline, opline->op2_type, &opline->op2);
    if (left == NULL || right == NULL) return ZEND_USER_OPCODE_DISPATCH;
    if (left_provenance != NULL) {
        hookphuzz_record_comparison_event(execute_data, opline, left_provenance, left, right, opcode, "op1");
    } else {
        hookphuzz_record_comparison_event(execute_data, opline, right_provenance, right, left, opcode, "op2");
    }
    return ZEND_USER_OPCODE_DISPATCH;
}

static int hookphuzz_null_check_handler(zend_execute_data *execute_data)
{
    const zend_op *opline = execute_data->opline;
    hookphuzz_provenance *provenance;
    zval *value;

    if (!HOOKPHUZZ_PHASE5_G(artifact_enabled)) return ZEND_USER_OPCODE_DISPATCH;
    provenance = hookphuzz_find_operand_provenance(execute_data, opline->op1_type, &opline->op1);
    value = hookphuzz_operand_zval(execute_data, opline, opline->op1_type, &opline->op1);
    if (opline->extended_value == MAY_BE_NULL && provenance != NULL && value != NULL) {
        zval target;
        ZVAL_NULL(&target);
        hookphuzz_record_comparison_event(execute_data, opline, provenance, value, &target, "TYPE_CHECK", "op1");
    }
    hookphuzz_clear_provenance_for_opline_result(execute_data, opline);
    return ZEND_USER_OPCODE_DISPATCH;
}

static int hookphuzz_bool_not_handler(zend_execute_data *execute_data)
{
    const zend_op *opline = execute_data->opline;
    const char *opcode = opline->opcode == ZEND_BOOL_NOT ? "BOOL_NOT"
        : (opline->opcode == ZEND_JMPZ ? "JMPZ" : "JMPNZ");
    hookphuzz_provenance *provenance;
    zval *value;

    if (!HOOKPHUZZ_PHASE5_G(artifact_enabled)) return ZEND_USER_OPCODE_DISPATCH;
    provenance = hookphuzz_find_operand_provenance(execute_data, opline->op1_type, &opline->op1);
    value = hookphuzz_operand_zval(execute_data, opline, opline->op1_type, &opline->op1);
    if (provenance != NULL && value != NULL && zend_is_true(value)) {
        zval target;
        ZVAL_EMPTY_STRING(&target);
        hookphuzz_record_comparison_event(execute_data, opline, provenance, value, &target, opcode, "op1");
        ZVAL_STRINGL(&target, "0", 1);
        hookphuzz_record_comparison_event(execute_data, opline, provenance, value, &target, opcode, "op1");
        zval_ptr_dtor(&target);
    }
    // The boolean result no longer represents the original request value.
    hookphuzz_clear_provenance_for_opline_result(execute_data, opline);
    return ZEND_USER_OPCODE_DISPATCH;
}

static int hookphuzz_switch_string_handler(zend_execute_data *execute_data)
{
    const zend_op *opline = execute_data->opline;
    hookphuzz_provenance *provenance;
    zval *value, *jump_table;
    zend_string *key;
    zval *jump;

    if (!HOOKPHUZZ_PHASE5_G(artifact_enabled)) return ZEND_USER_OPCODE_DISPATCH;
    provenance = hookphuzz_find_operand_provenance(execute_data, opline->op1_type, &opline->op1);
    if (provenance == NULL) return ZEND_USER_OPCODE_DISPATCH;
    value = hookphuzz_operand_zval(execute_data, opline, opline->op1_type, &opline->op1);
    jump_table = (zval *) RT_CONSTANT(opline, opline->op2);
    if (value == NULL || jump_table == NULL || Z_TYPE_P(jump_table) != IS_ARRAY) return ZEND_USER_OPCODE_DISPATCH;
    ZEND_HASH_FOREACH_STR_KEY_VAL(Z_ARRVAL_P(jump_table), key, jump) {
        zval target;
        (void) jump;
        if (key == NULL) continue;
        ZVAL_STR(&target, key);
        hookphuzz_record_comparison_event(execute_data, opline, provenance, value, &target,
            "SWITCH_STRING", "op1");
    } ZEND_HASH_FOREACH_END();
    return ZEND_USER_OPCODE_DISPATCH;
}

/* ---- FUNCTION_GUARD: guards made through internal PHP functions ---- */

typedef enum {
    HOOKPHUZZ_GUARD_CONTAINS,
    HOOKPHUZZ_GUARD_IN_ARRAY,
    HOOKPHUZZ_GUARD_PREG_MATCH
} hookphuzz_guard_kind;

typedef struct _hookphuzz_guard_function {
    const char *name;
    size_t length;
    hookphuzz_guard_kind kind;
} hookphuzz_guard_function;

static const hookphuzz_guard_function hookphuzz_guard_functions[] = {
    {"strpos", sizeof("strpos") - 1, HOOKPHUZZ_GUARD_CONTAINS},
    {"stripos", sizeof("stripos") - 1, HOOKPHUZZ_GUARD_CONTAINS},
    {"strstr", sizeof("strstr") - 1, HOOKPHUZZ_GUARD_CONTAINS},
    {"stristr", sizeof("stristr") - 1, HOOKPHUZZ_GUARD_CONTAINS},
    {"str_contains", sizeof("str_contains") - 1, HOOKPHUZZ_GUARD_CONTAINS},
    {"str_starts_with", sizeof("str_starts_with") - 1, HOOKPHUZZ_GUARD_CONTAINS},
    {"str_ends_with", sizeof("str_ends_with") - 1, HOOKPHUZZ_GUARD_CONTAINS},
    {"in_array", sizeof("in_array") - 1, HOOKPHUZZ_GUARD_IN_ARRAY},
    {"preg_match", sizeof("preg_match") - 1, HOOKPHUZZ_GUARD_PREG_MATCH},
};
#define HOOKPHUZZ_GUARD_IN_ARRAY_ENTRY (&hookphuzz_guard_functions[7])
#define HOOKPHUZZ_VALUE_MATCH_MAX_DEPTH 8
#define HOOKPHUZZ_VALUE_MATCH_BUDGET 4096
#define HOOKPHUZZ_SUBARRAY_BUDGET 256
#define HOOKPHUZZ_GUARD_SCAN_LIMIT 512

/* How the guarded argument links to request input. */
typedef struct _hookphuzz_guard_link {
    const char *link;
    uint32_t match_count;
    uint32_t path_count;
    hookphuzz_link_path paths[HOOKPHUZZ_GUARD_MAX_CANDIDATE_PATHS];
} hookphuzz_guard_link;

static const hookphuzz_guard_function *hookphuzz_guard_function_for(const zend_function *function)
{
    size_t index;

    if (function == NULL || function->type != ZEND_INTERNAL_FUNCTION || function->common.scope != NULL
        || function->common.function_name == NULL) return NULL;
    for (index = 0; index < sizeof(hookphuzz_guard_functions) / sizeof(hookphuzz_guard_functions[0]); index++) {
        const hookphuzz_guard_function *entry = &hookphuzz_guard_functions[index];
        if (ZSTR_LEN(function->common.function_name) == entry->length
            && zend_binary_strcasecmp(ZSTR_VAL(function->common.function_name), entry->length,
                entry->name, entry->length) == 0) return entry;
    }
    return NULL;
}

static void hookphuzz_release_guard_link(hookphuzz_guard_link *link)
{
    uint32_t index;

    for (index = 0; index < link->path_count; index++) {
        hookphuzz_release_path(link->paths[index].path, link->paths[index].depth);
    }
    link->path_count = 0;
}

/* The opline that last wrote a TMP/VAR slot before use, in source order, or NULL. */
static const zend_op *hookphuzz_find_producer(const zend_op_array *op_array, const zend_op *use, uint32_t var)
{
    const zend_op *cursor = use;
    uint32_t steps = 0;

    while (cursor > op_array->opcodes && steps++ < HOOKPHUZZ_GUARD_SCAN_LIMIT) {
        cursor--;
        if ((cursor->result_type & (IS_TMP_VAR | IS_VAR)) != 0 && cursor->result.var == var) return cursor;
        /* foreach (... as [...]) puts the loop value in op2. */
        if (cursor->opcode == ZEND_FE_FETCH_R && cursor->op2_type == IS_VAR && cursor->op2.var == var) return cursor;
    }
    return NULL;
}

/* Provenance of a TMP/VAR slot is only current when its producer always sets
 * or clears it. Call results are excluded: nothing clears the result slot of an
 * internal call (trim, explode; DO_FCALL_BY_NAME in namespaced code) or of a user
 * function returning a value without provenance, and OPcache reuses temporaries,
 * so the slot may still hold an older input's provenance. Such arguments fall
 * back to value_match, which still links a helper that returns the input unchanged. */
static zend_bool hookphuzz_producer_keeps_provenance(const zend_op_array *op_array, const zend_op *use, uint32_t var)
{
    const zend_op *producer = hookphuzz_find_producer(op_array, use, var);

    if (producer == NULL) return 0;
    switch (producer->opcode) {
        case ZEND_FETCH_R: case ZEND_FETCH_IS: case ZEND_FETCH_FUNC_ARG: case ZEND_FETCH_OBJ_R:
        case ZEND_FETCH_DIM_R: case ZEND_FETCH_DIM_IS: case ZEND_FETCH_DIM_FUNC_ARG: case ZEND_FETCH_LIST_R:
        case ZEND_COALESCE: case ZEND_QM_ASSIGN: case ZEND_CAST: case ZEND_ASSIGN: case ZEND_JMP_SET:
            return 1;
        case ZEND_FE_FETCH_R: /* its result is the key, which is not marked */
            return producer->op2_type == IS_VAR && producer->op2.var == var;
    }
    return 0;
}

/* Whether the operand holds a whole WP_REST_Request array now. A call result keeps
 * the mark of an earlier call that used the slot, so that call must be the producer.
 * unset(), references and catch change a variable without clearing its mark. */
static zend_bool hookphuzz_rest_array_is_current(const zend_execute_data *frame, const zend_op *use,
    zend_uchar operand_type, const hookphuzz_provenance *mark)
{
    const zend_op *producer;

    if (mark == NULL || !mark->rest_array) return 0;
    if (operand_type == IS_CV) {
        const zval *value = ZEND_CALL_VAR(frame, mark->result_var);

        return Z_TYPE_P(value) == IS_ARRAY || Z_TYPE_P(value) == IS_NULL;
    }
    if (mark->call == NULL) return hookphuzz_producer_keeps_provenance(&frame->func->op_array, use, mark->result_var);
    producer = hookphuzz_find_producer(&frame->func->op_array, use, mark->result_var);
    return producer == mark->call;
}

static hookphuzz_provenance *hookphuzz_operand_link_provenance(const zend_execute_data *frame,
    const zend_op *opline, zend_uchar operand_type, const znode_op *operand)
{
    if (operand_type == IS_CV) return hookphuzz_find_provenance(frame, operand->var);
    if ((operand_type == IS_TMP_VAR || operand_type == IS_VAR)
        && hookphuzz_producer_keeps_provenance(&frame->func->op_array, opline, operand->var)) {
        return hookphuzz_find_provenance(frame, operand->var);
    }
    return NULL;
}

/* The user frame whose DO_* opline is executing this call, if any. */
static const zend_execute_data *hookphuzz_guard_caller(const zend_execute_data *call)
{
    const zend_execute_data *caller = call->prev_execute_data;

    if (caller == NULL || caller->func == NULL || !ZEND_USER_CODE(caller->func->type) || caller->opline == NULL) return NULL;
    switch (caller->opline->opcode) {
        case ZEND_DO_FCALL: case ZEND_DO_ICALL: case ZEND_DO_UCALL: case ZEND_DO_FCALL_BY_NAME:
            return caller;
    }
    return NULL;
}

/* Walk back from the DO_* opline to the SEND of argument arg_num of the same
 * call, skipping complete nested calls; stops at this call's INIT. */
static const zend_op *hookphuzz_find_send(const zend_execute_data *caller, uint32_t arg_num)
{
    const zend_op *cursor = caller->opline;
    const zend_op *start = caller->func->op_array.opcodes;
    uint32_t level = 0, steps = 0;

    while (cursor > start && steps++ < HOOKPHUZZ_GUARD_SCAN_LIMIT) {
        cursor--;
        switch (cursor->opcode) {
            case ZEND_DO_FCALL: case ZEND_DO_ICALL: case ZEND_DO_UCALL: case ZEND_DO_FCALL_BY_NAME:
            case ZEND_CALLABLE_CONVERT:
                level++;
                break;
            case ZEND_INIT_FCALL: case ZEND_INIT_FCALL_BY_NAME: case ZEND_INIT_NS_FCALL_BY_NAME:
            case ZEND_INIT_METHOD_CALL: case ZEND_INIT_STATIC_METHOD_CALL: case ZEND_INIT_DYNAMIC_CALL:
            case ZEND_INIT_USER_CALL: case ZEND_NEW:
                if (level == 0) return NULL;
                level--;
                break;
            case ZEND_SEND_VAL: case ZEND_SEND_VAL_EX: case ZEND_SEND_VAR: case ZEND_SEND_VAR_EX:
            case ZEND_SEND_REF: case ZEND_SEND_VAR_NO_REF: case ZEND_SEND_VAR_NO_REF_EX:
            case ZEND_SEND_FUNC_ARG: case ZEND_SEND_USER:
                if (level == 0 && cursor->op2_type != IS_CONST && cursor->op2.num == arg_num) return cursor;
                break;
        }
    }
    return NULL;
}

static hookphuzz_provenance *hookphuzz_argument_provenance(const zend_execute_data *caller,
    uint32_t arg_num, zval *argument)
{
    const zend_op *send;

    if (caller == NULL) return NULL;
    send = hookphuzz_find_send(caller, arg_num);
    if (send == NULL) return NULL;
    if (send->op1_type == IS_CV) {
        zval *variable = ZEND_CALL_VAR((zend_execute_data *) caller, send->op1.var);
        ZVAL_DEREF(variable);
        /* Guard against a mis-paired SEND: the variable must still hold the argument. */
        if (!zend_is_identical(variable, argument)) return NULL;
    }
    return hookphuzz_operand_link_provenance(caller, send, send->op1_type, &send->op1);
}

static void hookphuzz_value_match_walk(HashTable *array, hookphuzz_source source, hookphuzz_path_key *stack,
    uint32_t depth, const zend_string *value, hookphuzz_guard_link *link, uint32_t *budget)
{
    zend_ulong int_key;
    zend_string *string_key;
    zval *entry;

    ZEND_HASH_FOREACH_KEY_VAL_IND(array, int_key, string_key, entry) {
        if (*budget == 0) return;
        (*budget)--;
        ZVAL_DEREF(entry);
        stack[depth].type = string_key != NULL ? IS_STRING : IS_LONG;
        stack[depth].string_value = string_key;
        stack[depth].int_value = string_key != NULL ? 0 : (zend_long) int_key;
        if (Z_TYPE_P(entry) == IS_STRING) {
            hookphuzz_provenance candidate;
            if (!zend_string_equals(Z_STR_P(entry), (zend_string *) value)) continue;
            candidate.source = source;
            candidate.depth = depth + 1;
            candidate.path = stack;
            if (hookphuzz_sensitive_path(&candidate)) continue;
            /* The event names one source, so keep only paths from the first match's source. */
            if (link->path_count < HOOKPHUZZ_GUARD_MAX_CANDIDATE_PATHS
                && (link->path_count == 0 || link->paths[0].source == source)) {
                hookphuzz_link_path *path = &link->paths[link->path_count++];
                path->source = source;
                path->depth = depth + 1;
                path->path = hookphuzz_copy_path(stack, depth + 1);
            }
            link->match_count++;
        } else if (Z_TYPE_P(entry) == IS_ARRAY && depth + 1 < HOOKPHUZZ_VALUE_MATCH_MAX_DEPTH) {
            hookphuzz_value_match_walk(Z_ARRVAL_P(entry), source, stack, depth + 1, value, link, budget);
        }
    } ZEND_HASH_FOREACH_END();
}

/* Keys of the live $_GET/$_POST whose value equals the argument exactly. */
static void hookphuzz_value_match(zval *argument, hookphuzz_guard_link *link)
{
    static const struct { const char *name; size_t length; hookphuzz_source source; } globals[] = {
        {"_GET", sizeof("_GET") - 1, HOOKPHUZZ_SOURCE_GET},
        {"_POST", sizeof("_POST") - 1, HOOKPHUZZ_SOURCE_POST},
    };
    hookphuzz_path_key stack[HOOKPHUZZ_VALUE_MATCH_MAX_DEPTH];
    uint32_t budget = HOOKPHUZZ_VALUE_MATCH_BUDGET;
    size_t index;

    ZVAL_DEREF(argument);
    if (Z_TYPE_P(argument) != IS_STRING) return;
    for (index = 0; index < sizeof(globals) / sizeof(globals[0]); index++) {
        zval *array = zend_hash_str_find_ind(&EG(symbol_table), globals[index].name, globals[index].length);
        if (array == NULL) continue;
        ZVAL_DEREF(array);
        if (Z_TYPE_P(array) != IS_ARRAY) continue;
        hookphuzz_value_match_walk(Z_ARRVAL_P(array), globals[index].source, stack, 0, Z_STR_P(argument), link, &budget);
    }
    if (link->match_count == 1) link->link = "value_match";
    else if (link->match_count > 1) link->link = "value_match_ambiguous";
}

/* Zend provenance first; otherwise an exact value match against GET/POST. */
static void hookphuzz_link_argument(const hookphuzz_provenance *provenance, zval *argument, hookphuzz_guard_link *link)
{
    memset(link, 0, sizeof(*link));
    if (provenance != NULL) {
        if (hookphuzz_sensitive_path(provenance)) return;
        link->link = "provenance";
        link->paths[0].source = provenance->source;
        link->paths[0].depth = provenance->depth;
        link->paths[0].path = hookphuzz_copy_path(provenance->path, provenance->depth);
        link->path_count = link->match_count = 1;
        return;
    }
    hookphuzz_value_match(argument, link);
}

static zend_bool hookphuzz_argument_is_linked(const hookphuzz_provenance *provenance, zval *argument)
{
    hookphuzz_guard_link link;
    zend_bool linked;

    if (provenance != NULL) return 1;
    memset(&link, 0, sizeof(link));
    hookphuzz_value_match(argument, &link);
    linked = link.match_count > 0;
    hookphuzz_release_guard_link(&link);
    return linked;
}

static void hookphuzz_record_function_guard(const zend_execute_data *execute_data, zend_long line,
    const char *function, const hookphuzz_guard_link *link, const zval *runtime_value,
    const zval *comparison_value, const zval *allowed_values, zend_bool allowed_values_truncated,
    int strict, const zval *result)
{
    hookphuzz_context_frame *context;
    hookphuzz_comparison_event *event;
    hookphuzz_provenance primary;
    zend_string *runtime_copy, *comparison_copy = NULL;
    uint32_t index;

    if (link->link == NULL || link->path_count == 0) return;
    context = hookphuzz_find_context(execute_data);
    if (context == NULL) return;
    runtime_copy = hookphuzz_scalar_copy(runtime_value);
    if (runtime_copy == NULL) return;
    if (comparison_value != NULL) {
        comparison_copy = hookphuzz_scalar_copy(comparison_value);
        if (comparison_copy == NULL) {
            zend_string_release(runtime_copy);
            return;
        }
    }
    primary.source = link->paths[0].source;
    primary.depth = link->paths[0].depth;
    primary.path = link->paths[0].path;
    for (index = 0; index < HOOKPHUZZ_G(comparison_event_count); index++) {
        event = &HOOKPHUZZ_G(comparison_events)[index];
        if (event->function == function && event->line == line
            && Z_TYPE(event->result) == Z_TYPE_P(result)
            && (Z_TYPE_P(result) != IS_LONG || Z_LVAL(event->result) == Z_LVAL_P(result))
            && hookphuzz_same_string(event->runtime_value, runtime_copy)
            && (comparison_copy == NULL ? event->comparison_value == NULL
                : hookphuzz_same_string(event->comparison_value, comparison_copy))
            && hookphuzz_same_string(event->root_callback, context->root_callback)
            && hookphuzz_same_comparison_path(event, &primary)) {
            zend_string_release(runtime_copy);
            if (comparison_copy != NULL) zend_string_release(comparison_copy);
            return;
        }
    }
    if (HOOKPHUZZ_G(comparison_event_count) == HOOKPHUZZ_CMPLOG_MAX_EVENTS) {
        HOOKPHUZZ_G(dropped_comparison_event_count)++;
        zend_string_release(runtime_copy);
        if (comparison_copy != NULL) zend_string_release(comparison_copy);
        return;
    }
    if (HOOKPHUZZ_G(comparison_events) == NULL) {
        HOOKPHUZZ_G(comparison_events) = ecalloc(HOOKPHUZZ_CMPLOG_MAX_EVENTS, sizeof(hookphuzz_comparison_event));
    }
    event = &HOOKPHUZZ_G(comparison_events)[HOOKPHUZZ_G(comparison_event_count)++];
    event->source = primary.source;
    event->depth = primary.depth;
    event->path = hookphuzz_copy_path(primary.path, primary.depth);
    event->opcode = "FUNCTION_GUARD";
    event->provenance_operand = NULL;
    event->runtime_value = runtime_copy;
    event->comparison_value = comparison_copy;
    event->comparison_is_null = comparison_copy == NULL;
    event->root_callback = zend_string_copy(context->root_callback);
    event->current_function = zend_string_copy(context->current_function);
    event->attributed = 1;
    event->callback_depth = context->depth;
    event->line = line;
    event->function = function;
    event->link = link->link;
    if (link->match_count > 1) {
        event->candidate_path_count = link->path_count;
        event->candidate_paths = ecalloc(link->path_count, sizeof(hookphuzz_link_path));
        for (index = 0; index < link->path_count; index++) {
            event->candidate_paths[index].source = link->paths[index].source;
            event->candidate_paths[index].depth = link->paths[index].depth;
            event->candidate_paths[index].path = hookphuzz_copy_path(link->paths[index].path, link->paths[index].depth);
        }
    }
    if (allowed_values != NULL) ZVAL_COPY(&event->allowed_values, (zval *) allowed_values);
    event->allowed_values_truncated = allowed_values_truncated;
    event->strict = strict;
    ZVAL_COPY_VALUE(&event->result, result);
}

static void hookphuzz_allowed_from_values(HashTable *haystack, zval *allowed, zend_bool *truncated)
{
    zval *entry;

    array_init(allowed);
    ZEND_HASH_FOREACH_VAL(haystack, entry) {
        ZVAL_DEREF(entry);
        if (Z_TYPE_P(entry) != IS_STRING && Z_TYPE_P(entry) != IS_LONG) continue;
        if (Z_TYPE_P(entry) == IS_STRING && Z_STRLEN_P(entry) > HOOKPHUZZ_CMPLOG_MAX_VALUE_BYTES) continue;
        if (zend_hash_num_elements(Z_ARRVAL_P(allowed)) == HOOKPHUZZ_GUARD_MAX_ALLOWED_VALUES) {
            *truncated = 1;
            break;
        }
        Z_TRY_ADDREF_P(entry);
        add_next_index_zval(allowed, entry);
    } ZEND_HASH_FOREACH_END();
}

static void hookphuzz_function_guard_end_handler(zend_execute_data *call, zval *retval)
{
    const hookphuzz_guard_function *guard;
    const zend_execute_data *caller, *frame;
    hookphuzz_guard_link link;
    zval *input, *comparison, result, allowed;
    uint32_t input_arg, comparison_arg;
    zend_bool truncated = 0;
    zend_long line = 0;
    int strict = -1;

    /* Called for every listed function once enabled: leave at once outside a callback. */
    if (HOOKPHUZZ_G(context_count) == 0 || retval == NULL) return;
    guard = hookphuzz_guard_function_for(call->func);
    if (guard == NULL || ZEND_CALL_NUM_ARGS(call) < 2) return;
    input_arg = guard->kind == HOOKPHUZZ_GUARD_PREG_MATCH ? 2 : 1;
    comparison_arg = guard->kind == HOOKPHUZZ_GUARD_PREG_MATCH ? 1 : 2;
    input = ZEND_CALL_ARG(call, input_arg);
    comparison = ZEND_CALL_ARG(call, comparison_arg);
    ZVAL_DEREF(input);
    ZVAL_DEREF(comparison);
    ZVAL_DEREF(retval);
    switch (guard->kind) {
        case HOOKPHUZZ_GUARD_CONTAINS:
            if (Z_TYPE_P(comparison) != IS_STRING) return;
            if (Z_TYPE_P(retval) == IS_FALSE) ZVAL_FALSE(&result);
            else if (Z_TYPE_P(retval) == IS_TRUE || Z_TYPE_P(retval) == IS_LONG || Z_TYPE_P(retval) == IS_STRING) ZVAL_TRUE(&result);
            else return;
            break;
        case HOOKPHUZZ_GUARD_IN_ARRAY:
            if (Z_TYPE_P(comparison) != IS_ARRAY || (Z_TYPE_P(retval) != IS_TRUE && Z_TYPE_P(retval) != IS_FALSE)) return;
            ZVAL_COPY_VALUE(&result, retval);
            strict = ZEND_CALL_NUM_ARGS(call) >= 3 && zend_is_true(ZEND_CALL_ARG(call, 3));
            break;
        case HOOKPHUZZ_GUARD_PREG_MATCH:
            if (Z_TYPE_P(comparison) != IS_STRING || (Z_TYPE_P(retval) != IS_LONG && Z_TYPE_P(retval) != IS_FALSE)) return;
            ZVAL_COPY_VALUE(&result, retval);
            break;
    }
    caller = hookphuzz_guard_caller(call);
    /* Most calls in a callback are not guards on input: link the input argument first. */
    hookphuzz_link_argument(hookphuzz_argument_provenance(caller, input_arg, input), input, &link);
    if (link.link == NULL) return;
    /* Only one argument may link to input: a needle/pattern/haystack from input is not a guard. */
    if (hookphuzz_argument_is_linked(hookphuzz_argument_provenance(caller, comparison_arg, comparison), comparison)) {
        hookphuzz_release_guard_link(&link);
        return;
    }
    for (frame = call->prev_execute_data; frame != NULL; frame = frame->prev_execute_data) {
        if (frame->func != NULL && ZEND_USER_CODE(frame->func->type) && frame->opline != NULL) {
            line = frame->opline->lineno;
            break;
        }
    }
    if (guard->kind == HOOKPHUZZ_GUARD_IN_ARRAY) {
        hookphuzz_allowed_from_values(Z_ARRVAL_P(comparison), &allowed, &truncated);
        hookphuzz_record_function_guard(call, line, guard->name, &link, input, NULL, &allowed, truncated, strict, &result);
        zval_ptr_dtor(&allowed);
    } else {
        hookphuzz_record_function_guard(call, line, guard->name, &link, input, comparison, NULL, 0, strict, &result);
    }
    hookphuzz_release_guard_link(&link);
}

/* in_array() with a constant array compiles to ZEND_IN_ARRAY (op2: value => true
 * lookup table), which no function observer sees. */
static int hookphuzz_in_array_handler(zend_execute_data *execute_data)
{
    const zend_op *opline = execute_data->opline;
    hookphuzz_guard_link link;
    HashTable *table;
    zval *needle, *haystack, result, allowed;
    zend_string *key;
    zend_ulong index;
    zend_bool found = 0, truncated = 0;

    if (HOOKPHUZZ_G(context_count) == 0 || !HOOKPHUZZ_PHASE5_G(artifact_enabled)) return ZEND_USER_OPCODE_DISPATCH;
    if (opline->op1_type == IS_CONST || opline->op2_type != IS_CONST) return ZEND_USER_OPCODE_DISPATCH;
    needle = hookphuzz_operand_zval(execute_data, opline, opline->op1_type, &opline->op1);
    haystack = (zval *) RT_CONSTANT(opline, opline->op2);
    if (needle == NULL || Z_TYPE_P(haystack) != IS_ARRAY) return ZEND_USER_OPCODE_DISPATCH;
    ZVAL_DEREF(needle);
    table = Z_ARRVAL_P(haystack);
    /* Same lookup as the VM handler, so result is what the guard sees. */
    if (Z_TYPE_P(needle) == IS_STRING) {
        found = zend_hash_find(table, Z_STR_P(needle)) != NULL;
    } else if (opline->extended_value) {
        found = Z_TYPE_P(needle) == IS_LONG && zend_hash_index_find(table, Z_LVAL_P(needle)) != NULL;
    } else if (Z_TYPE_P(needle) == IS_LONG || Z_TYPE_P(needle) == IS_DOUBLE) {
        ZEND_HASH_FOREACH_STR_KEY(table, key) {
            zval key_value;
            if (key == NULL) continue;
            ZVAL_STR(&key_value, key);
            if (zend_compare(needle, &key_value) == 0) {
                found = 1;
                break;
            }
        } ZEND_HASH_FOREACH_END();
    } else {
        return ZEND_USER_OPCODE_DISPATCH;
    }
    hookphuzz_link_argument(hookphuzz_operand_link_provenance(execute_data, opline, opline->op1_type, &opline->op1),
        needle, &link);
    if (link.link == NULL) return ZEND_USER_OPCODE_DISPATCH;
    array_init(&allowed);
    ZEND_HASH_FOREACH_KEY(table, index, key) {
        if (key != NULL && ZSTR_LEN(key) > HOOKPHUZZ_CMPLOG_MAX_VALUE_BYTES) continue;
        if (zend_hash_num_elements(Z_ARRVAL(allowed)) == HOOKPHUZZ_GUARD_MAX_ALLOWED_VALUES) {
            truncated = 1;
            break;
        }
        if (key != NULL) {
            add_next_index_str(&allowed, zend_string_copy(key));
        } else {
            add_next_index_long(&allowed, (zend_long) index);
        }
    } ZEND_HASH_FOREACH_END();
    ZVAL_BOOL(&result, found);
    hookphuzz_record_function_guard(execute_data, opline->lineno, HOOKPHUZZ_GUARD_IN_ARRAY_ENTRY->name, &link,
        needle, NULL, &allowed, truncated, opline->extended_value ? 1 : 0, &result);
    zval_ptr_dtor(&allowed);
    hookphuzz_release_guard_link(&link);
    return ZEND_USER_OPCODE_DISPATCH;
}

/* Functions that return their first argument cleaned: it still answers for the parameter it came from. */
static const char *const hookphuzz_text_functions[] = {
    "sanitize_text_field", "sanitize_textarea_field", "sanitize_key", "sanitize_title", "sanitize_email",
    "wp_unslash", "wc_clean", "esc_attr", "esc_html", "wp_kses_post", "absint",
    "trim", "stripslashes", "strip_tags", "strtolower", "strtoupper", "intval",
};

static zend_bool hookphuzz_is_text_function(const zend_function *function)
{
    const zend_string *name = function->common.function_name;
    size_t index;

    if (function->common.scope != NULL || name == NULL) return 0;
    for (index = 0; index < sizeof(hookphuzz_text_functions) / sizeof(hookphuzz_text_functions[0]); index++) {
        if (zend_binary_strcasecmp(ZSTR_VAL(name), ZSTR_LEN(name), hookphuzz_text_functions[index],
                strlen(hookphuzz_text_functions[index])) == 0) return 1;
    }
    return 0;
}

static void hookphuzz_text_end_handler(zend_execute_data *call, zval *retval)
{
    const zend_execute_data *caller;
    const zend_op *call_opline, *send;
    hookphuzz_provenance *provenance;

    /* Called for every listed function once enabled: only comparisons inside a callback are reported. */
    if (HOOKPHUZZ_G(context_count) == 0 || !HOOKPHUZZ_PHASE5_G(artifact_enabled) || retval == NULL) return;
    caller = hookphuzz_guard_caller(call);
    if (caller == NULL) return;
    call_opline = caller->opline;
    if (call_opline->result_type != IS_TMP_VAR && call_opline->result_type != IS_VAR) return;
    send = hookphuzz_find_send(caller, 1);
    provenance = send == NULL ? NULL : hookphuzz_operand_link_provenance(caller, send, send->op1_type, &send->op1);
    if (provenance == NULL && send != NULL && (send->op1_type == IS_TMP_VAR || send->op1_type == IS_VAR)) {
        /* sanitize_text_field(wp_unslash(...)): the argument is itself the result of a listed call. */
        provenance = hookphuzz_find_provenance(caller, send->op1.var);
        if (provenance != NULL && (!provenance->cleaned || provenance->call == NULL
                || hookphuzz_find_producer(&caller->func->op_array, send, send->op1.var) != provenance->call)) {
            provenance = NULL;
        }
    }
    ZVAL_DEREF(retval);
    if (provenance != NULL && provenance->depth > 0
        && (Z_TYPE_P(retval) == IS_STRING || Z_TYPE_P(retval) == IS_LONG)) {
        hookphuzz_set_provenance_for_result(caller, call_opline->result.var, provenance->source,
            hookphuzz_copy_path(provenance->path, provenance->depth), provenance->depth);
        hookphuzz_set_cleaned(caller, call_opline->result.var, call_opline);
        return;
    }
    /* In a loop the same call can clean input first and a value of the plugin afterwards. */
    provenance = hookphuzz_find_provenance(caller, call_opline->result.var);
    if (provenance != NULL && provenance->cleaned) {
        hookphuzz_clear_provenance_for_result(caller, call_opline->result.var);
    }
}

static zend_bool hookphuzz_is_call_result_opcode(zend_uchar opcode)
{
    return opcode == ZEND_DO_FCALL || opcode == ZEND_DO_UCALL || opcode == ZEND_DO_ICALL;
}

static zend_bool hookphuzz_is_method_of(const zend_execute_data *frame, const char *class_name)
{
    return frame != NULL && frame->func != NULL && frame->func->common.scope != NULL
        && strcmp(ZSTR_VAL(frame->func->common.scope->name), class_name) == 0;
}

static zend_bool hookphuzz_is_rest_get_params(const zend_execute_data *frame)
{
    return hookphuzz_is_method_of(frame, "WP_REST_Request")
        && zend_string_equals_literal(frame->func->common.function_name, "get_params");
}

static void hookphuzz_propagate_return_provenance(zend_execute_data *execute_data)
{
    const zend_op *return_opline;
    const zend_execute_data *caller;
    const zend_op *call_opline;
    hookphuzz_provenance *provenance;
    zend_bool all_params, rest_array, cleaned;

    if (!HOOKPHUZZ_PHASE5_G(artifact_enabled)) return;
    return_opline = execute_data->opline;
    if (return_opline == NULL
        || (return_opline->opcode != ZEND_RETURN && return_opline->opcode != ZEND_RETURN_BY_REF)) return;
    all_params = hookphuzz_is_rest_get_params(execute_data);
    provenance = hookphuzz_find_operand_provenance(execute_data, return_opline->op1_type, &return_opline->op1);
    if (provenance == NULL && !all_params) return;
    caller = execute_data->prev_execute_data;
    /* An internal caller (array_map and other callbacks) leaves opline uninitialised. */
    if (caller == NULL || caller->func == NULL || !ZEND_USER_CODE(caller->func->type) || caller->opline == NULL) return;
    call_opline = caller->opline;
    if (!hookphuzz_is_call_result_opcode(call_opline->opcode)) return;
    if (call_opline->result_type != IS_TMP_VAR && call_opline->result_type != IS_VAR) return;
    if (all_params) {
        /* get_params() merges every bucket: its keys carry their own marks, and one that was
         * not sent has no bucket, so the array as a whole is REST input of bucket ANY. */
        hookphuzz_provenance root = {0};
        zval bucket;

        root.source = HOOKPHUZZ_SOURCE_REST;
        ZVAL_STRING(&bucket, "ANY");
        hookphuzz_set_provenance_for_result(caller, call_opline->result.var, HOOKPHUZZ_SOURCE_REST,
            hookphuzz_append_path(&root, &bucket), 1);
        zval_ptr_dtor(&bucket);
        hookphuzz_set_rest_array(caller, call_opline->result.var, call_opline);
        return;
    }
    rest_array = hookphuzz_rest_array_is_current(execute_data, return_opline, return_opline->op1_type, provenance);
    cleaned = provenance->cleaned;
    hookphuzz_set_provenance_for_result(caller, call_opline->result.var, provenance->source,
        hookphuzz_copy_path(provenance->path, provenance->depth), provenance->depth);
    if (cleaned) hookphuzz_set_cleaned(caller, call_opline->result.var, call_opline);
    if (rest_array) hookphuzz_set_rest_array(caller, call_opline->result.var, call_opline);
}

static zend_bool hookphuzz_source_from_fetch(const zend_op *opline, hookphuzz_source *source)
{
    const zval *name;

    if ((opline->extended_value & ZEND_FETCH_GLOBAL) == 0 || opline->op1_type != IS_CONST) return 0;
    name = RT_CONSTANT(opline, opline->op1);
    if (Z_TYPE_P(name) != IS_STRING) return 0;
    if (zend_string_equals_literal(Z_STR_P(name), "_GET")) *source = HOOKPHUZZ_SOURCE_GET;
    else if (zend_string_equals_literal(Z_STR_P(name), "_POST")) *source = HOOKPHUZZ_SOURCE_POST;
    else if (zend_string_equals_literal(Z_STR_P(name), "_REQUEST")) *source = HOOKPHUZZ_SOURCE_REQUEST;
    else if (zend_string_equals_literal(Z_STR_P(name), "_COOKIE")) *source = HOOKPHUZZ_SOURCE_COOKIE;
    else return 0;
    return 1;
}

static void hookphuzz_record_event_with_depth(const zend_execute_data *execute_data, const zend_op *opline,
    const hookphuzz_provenance *provenance, hookphuzz_path_key *path, uint32_t depth, const char *operation)
{
    hookphuzz_event *event;
    hookphuzz_context_frame *context;

    if (HOOKPHUZZ_PHASE5_G(event_count) == HOOKPHUZZ_OPCODE_PHASE5_MAX_EVENTS) {
        HOOKPHUZZ_PHASE5_G(dropped_event_count)++;
        hookphuzz_release_path(path, depth);
        return;
    }
    if (HOOKPHUZZ_PHASE5_G(events) == NULL) {
        HOOKPHUZZ_PHASE5_G(events) = ecalloc(HOOKPHUZZ_OPCODE_PHASE5_MAX_EVENTS, sizeof(hookphuzz_event));
    }
    event = &HOOKPHUZZ_PHASE5_G(events)[HOOKPHUZZ_PHASE5_G(event_count)++];
    event->source = provenance->source;
    event->depth = depth;
    event->path = path;
    event->filename = hookphuzz_copy_filename(execute_data);
    event->function_name = hookphuzz_copy_function_name(execute_data);
    event->class_name = hookphuzz_copy_class_name(execute_data);
    context = hookphuzz_find_context(execute_data);
    event->attributed = context != NULL;
    event->root_callback = context == NULL ? NULL : zend_string_copy(context->root_callback);
    event->current_function = context == NULL ? hookphuzz_normalize_function(execute_data)
        : zend_string_copy(context->current_function);
    event->callback_depth = context == NULL ? 0 : context->depth;
    event->line = opline->lineno;
    event->operation = operation;
}

static void hookphuzz_record_event(const zend_execute_data *execute_data, const zend_op *opline,
    const hookphuzz_provenance *provenance, hookphuzz_path_key *path, const char *operation)
{
    hookphuzz_record_event_with_depth(execute_data, opline, provenance, path,
        provenance->depth + 1, operation);
}

static int hookphuzz_fetch_handler(zend_execute_data *execute_data)
{
    hookphuzz_source source;
    const zend_op *opline = execute_data->opline;

    if (!HOOKPHUZZ_PHASE5_G(artifact_enabled)) return ZEND_USER_OPCODE_DISPATCH;
    if (hookphuzz_source_from_fetch(opline, &source)) {
        hookphuzz_set_provenance(execute_data, opline, source, NULL, 0);
    } else {
        hookphuzz_clear_provenance_for_opline_result(execute_data, opline);
    }
    return ZEND_USER_OPCODE_DISPATCH;
}

static int hookphuzz_fetch_obj_r_handler(zend_execute_data *execute_data)
{
    const zend_op *opline = execute_data->opline;
    const zval *property;
    zval *object = NULL;

    if (!HOOKPHUZZ_PHASE5_G(artifact_enabled)) return ZEND_USER_OPCODE_DISPATCH;
    /* OPcache reuses temporaries: any property fetch ends the mark its result slot held. */
    hookphuzz_clear_provenance_for_opline_result(execute_data, opline);
    if (opline->op2_type != IS_CONST) return ZEND_USER_OPCODE_DISPATCH;
    property = RT_CONSTANT(opline, opline->op2);
    if (Z_TYPE_P(property) != IS_STRING || !zend_string_equals_literal(Z_STR_P(property), "params")) {
        return ZEND_USER_OPCODE_DISPATCH;
    }
    if (opline->op1_type == IS_UNUSED) {
        if (Z_TYPE(EX(This)) == IS_OBJECT) object = &EX(This);
    } else {
        object = zend_get_zval_ptr(opline, opline->op1_type, &opline->op1, execute_data);
    }
    if (object == NULL || Z_TYPE_P(object) != IS_OBJECT || Z_OBJCE_P(object)->name == NULL
        || !zend_string_equals_literal(Z_OBJCE_P(object)->name, "WP_REST_Request")) {
        return ZEND_USER_OPCODE_DISPATCH;
    }
    hookphuzz_set_provenance(execute_data, opline, HOOKPHUZZ_SOURCE_REST, NULL, 0);
    return ZEND_USER_OPCODE_DISPATCH;
}

/* These put some other value into a temporary, so the mark the slot held ends here.
 * Another extension may already handle one (uopz does), so the handler chains.
 * The list is not exhaustive: results of calls, arithmetic, concat, count,
 * instanceof, new, clone and include can still hold an old mark. */
static const zend_uchar hookphuzz_clear_result_opcodes[] = {
    ZEND_FETCH_OBJ_IS,
    ZEND_FETCH_OBJ_FUNC_ARG,
    ZEND_FETCH_STATIC_PROP_R,
    ZEND_FETCH_STATIC_PROP_IS,
    ZEND_FETCH_STATIC_PROP_FUNC_ARG,
    ZEND_FETCH_CLASS_CONSTANT,
    ZEND_FETCH_CONSTANT,
    ZEND_INIT_ARRAY,
};
static user_opcode_handler_t hookphuzz_previous_handlers[256];

static int hookphuzz_clear_result_handler(zend_execute_data *execute_data)
{
    user_opcode_handler_t previous = hookphuzz_previous_handlers[execute_data->opline->opcode];

    if (HOOKPHUZZ_PHASE5_G(artifact_enabled)) {
        hookphuzz_clear_provenance_for_opline_result(execute_data, execute_data->opline);
    }
    return previous != NULL ? previous(execute_data) : ZEND_USER_OPCODE_DISPATCH;
}

static zend_bool hookphuzz_foreach_key(zval *iterator, zval *key)
{
    HashTable *array;
    HashPosition position;
    zend_string *string_key = NULL;
    zend_ulong int_key = 0;
    int key_type;

    while (Z_TYPE_P(iterator) == IS_REFERENCE) iterator = Z_REFVAL_P(iterator);
    if (Z_TYPE_P(iterator) != IS_ARRAY) return 0;
    array = Z_ARRVAL_P(iterator);
    position = Z_FE_POS_P(iterator);
    key_type = zend_hash_get_current_key_ex(array, &string_key, &int_key, &position);
    if (key_type == HASH_KEY_IS_STRING) {
        ZVAL_STR_COPY(key, string_key);
        return 1;
    }
    if (key_type == HASH_KEY_IS_LONG) {
        ZVAL_LONG(key, int_key);
        return 1;
    }
    return 0;
}

static const struct { const char *name; size_t length; hookphuzz_source source; } hookphuzz_request_globals[] = {
    {"_GET", sizeof("_GET") - 1, HOOKPHUZZ_SOURCE_GET},
    {"_POST", sizeof("_POST") - 1, HOOKPHUZZ_SOURCE_POST},
    {"_COOKIE", sizeof("_COOKIE") - 1, HOOKPHUZZ_SOURCE_COOKIE},
    {"_REQUEST", sizeof("_REQUEST") - 1, HOOKPHUZZ_SOURCE_REQUEST},
};
#define HOOKPHUZZ_REQUEST_GLOBAL_COUNT (sizeof(hookphuzz_request_globals) / sizeof(hookphuzz_request_globals[0]))
/* The same names with their hash, set at startup: they are looked up on every array read. */
static zend_string *hookphuzz_request_global_names[HOOKPHUZZ_REQUEST_GLOBAL_COUNT];

/* The array a superglobal holds now, or NULL. */
static HashTable *hookphuzz_live_request_array(size_t index)
{
    zval *array = zend_hash_find_ind(&EG(symbol_table), hookphuzz_request_global_names[index]);

    if (array == NULL) return NULL;
    ZVAL_DEREF(array);
    return Z_TYPE_P(array) == IS_ARRAY ? Z_ARRVAL_P(array) : NULL;
}

/* A request array keeps its HashTable when passed to an argument, property or
 * alias, so it is still recognisable where no opcode mark followed it. The
 * address is looked up on every call: no pointer is kept between calls. */
static zend_bool hookphuzz_superglobal_identity(zval *container, const hookphuzz_provenance *mark,
    hookphuzz_source *source)
{
    zend_bool found = 0;
    size_t index;

    if (container == NULL) return 0;
    ZVAL_DEREF(container);
    /* Every literal [] is one shared array; a run-time empty one, like $_POST on a GET, has its own address. */
    if (Z_TYPE_P(container) != IS_ARRAY
        || (zend_hash_num_elements(Z_ARRVAL_P(container)) == 0 && !Z_REFCOUNTED_P(container))) return 0;
    for (index = 0; index < HOOKPHUZZ_REQUEST_GLOBAL_COUNT; index++) {
        if (hookphuzz_live_request_array(index) != Z_ARRVAL_P(container)) continue;
        /* $_REQUEST can share the $_POST array: a direct $_REQUEST read stays REQUEST. */
        if (mark != NULL && mark->depth == 0 && mark->source == hookphuzz_request_globals[index].source) {
            *source = mark->source;
            return 1;
        }
        if (!found) *source = hookphuzz_request_globals[index].source;
        found = 1;
    }
    return found;
}

static const hookphuzz_request_copy *hookphuzz_find_request_copy(zval *container)
{
    uint32_t index;

    if (container == NULL) return NULL;
    ZVAL_DEREF(container);
    if (Z_TYPE_P(container) != IS_ARRAY) return NULL;
    for (index = 0; index < HOOKPHUZZ_G(request_copy_count); index++) {
        if (HOOKPHUZZ_G(request_copies)[index].array == Z_ARRVAL_P(container)) return &HOOKPHUZZ_G(request_copies)[index];
    }
    return NULL;
}

/* Whole-array match: live superglobals first, then remembered copies.
 * identity->path is borrowed. */
static zend_bool hookphuzz_request_array(zval *container, const hookphuzz_provenance *mark,
    hookphuzz_provenance *identity)
{
    const hookphuzz_request_copy *copy;

    if (hookphuzz_superglobal_identity(container, mark, &identity->source)) {
        identity->depth = 0;
        identity->path = NULL;
        return 1;
    }
    copy = hookphuzz_find_request_copy(container);
    if (copy == NULL) return 0;
    identity->source = copy->source;
    identity->depth = copy->depth;
    identity->path = copy->path;
    return 1;
}

/* Depth of the array at address wanted inside array, or 0. Its path is left in
 * stack, which borrows the keys; the first depth entries are already set. */
static uint32_t hookphuzz_find_nested_array(HashTable *array, const HashTable *wanted,
    hookphuzz_path_key *stack, uint32_t depth, uint32_t *budget)
{
    zend_ulong int_key;
    zend_string *string_key;
    zval *entry;

    if (depth >= HOOKPHUZZ_VALUE_MATCH_MAX_DEPTH) return 0;
    ZEND_HASH_FOREACH_KEY_VAL_IND(array, int_key, string_key, entry) {
        uint32_t found;

        if (*budget == 0) return 0;
        (*budget)--;
        ZVAL_DEREF(entry);
        if (Z_TYPE_P(entry) != IS_ARRAY) continue;
        stack[depth].type = string_key != NULL ? IS_STRING : IS_LONG;
        stack[depth].string_value = string_key;
        stack[depth].int_value = string_key != NULL ? 0 : (zend_long) int_key;
        if (Z_ARRVAL_P(entry) == wanted) return depth + 1;
        found = hookphuzz_find_nested_array(Z_ARRVAL_P(entry), wanted, stack, depth + 1, budget);
        if (found != 0) return found;
    } ZEND_HASH_FOREACH_END();
    return 0;
}

/* Finds a nested array by address, inside live superglobals and copies marked deep
 * only: other copies can hold arrays of the plugin itself. found->path is stack. */
static zend_bool hookphuzz_find_part(const HashTable *wanted, hookphuzz_provenance *found,
    hookphuzz_path_key *stack, uint32_t *budget)
{
    uint32_t depth;
    size_t index;

    for (index = 0; index < HOOKPHUZZ_REQUEST_GLOBAL_COUNT; index++) {
        HashTable *array = hookphuzz_live_request_array(index);
        if (array == NULL) continue;
        depth = hookphuzz_find_nested_array(array, wanted, stack, 0, budget);
        if (depth == 0) continue;
        found->source = hookphuzz_request_globals[index].source;
        found->depth = depth;
        found->path = stack;
        return 1;
    }
    for (index = 0; index < HOOKPHUZZ_G(request_copy_count); index++) {
        const hookphuzz_request_copy *copy = &HOOKPHUZZ_G(request_copies)[index];
        if (!copy->deep || copy->depth >= HOOKPHUZZ_VALUE_MATCH_MAX_DEPTH) continue;
        if (copy->depth > 0) memcpy(stack, copy->path, copy->depth * sizeof(*stack));
        depth = hookphuzz_find_nested_array(copy->array, wanted, stack, copy->depth, budget);
        if (depth == 0) continue;
        found->source = copy->source;
        found->depth = depth;
        found->path = stack;
        return 1;
    }
    return 0;
}

/* Whether container is the value at the path of mark inside the live superglobal of source. */
static zend_bool hookphuzz_is_at_mark(const zval *container, const hookphuzz_provenance *mark, hookphuzz_source source)
{
    HashTable *array = NULL;
    zval *value = NULL;
    uint32_t index;

    for (index = 0; index < HOOKPHUZZ_REQUEST_GLOBAL_COUNT; index++) {
        if (hookphuzz_request_globals[index].source == source) array = hookphuzz_live_request_array(index);
    }
    for (index = 0; index < mark->depth; index++) {
        const hookphuzz_path_key *key = &mark->path[index];

        if (array == NULL) return 0;
        value = key->type == IS_STRING ? zend_symtable_find(array, key->string_value)
            : zend_hash_index_find(array, (zend_ulong) key->int_value);
        if (value == NULL) return 0;
        ZVAL_DEREF(value);
        array = Z_TYPE_P(value) == IS_ARRAY ? Z_ARRVAL_P(value) : NULL;
    }
    return value != NULL && Z_TYPE_P(value) == Z_TYPE_P(container) && Z_PTR_P(value) == Z_PTR_P(container);
}

/* Whether container is a part of the request, such as $_POST['rows'] kept in a variable. mark only tells where to
 * look first: it can be stale, so the value there must be the same one. That also keeps REQUEST apart from POST,
 * which share nested arrays, and is the only way to know a string. identity->path is borrowed from mark or stack. */
static zend_bool hookphuzz_request_part(zval *container, const hookphuzz_provenance *mark,
    hookphuzz_provenance *identity, hookphuzz_path_key *stack)
{
    uint32_t budget = HOOKPHUZZ_SUBARRAY_BUDGET;

    /* REST input can share these arrays; as GET or POST the REST exporter would drop it. */
    if (container == NULL || (mark != NULL && mark->source == HOOKPHUZZ_SOURCE_REST)) return 0;
    ZVAL_DEREF(container);
    if (Z_TYPE_P(container) != IS_ARRAY && Z_TYPE_P(container) != IS_STRING) return 0;
    /* $_REQUEST still has what the plugin took from $_POST and then removed there. */
    if (mark != NULL && mark->depth > 0 && (hookphuzz_is_at_mark(container, mark, mark->source)
            || hookphuzz_is_at_mark(container, mark, HOOKPHUZZ_SOURCE_REQUEST))) {
        identity->source = mark->source;
        identity->depth = mark->depth;
        identity->path = mark->path;
        return 1;
    }
    /* An array that nothing else holds is not in the request: most arrays of a plugin end here. */
    if (Z_TYPE_P(container) != IS_ARRAY || !Z_REFCOUNTED_P(container) || GC_REFCOUNT(Z_ARRVAL_P(container)) < 2) return 0;
    return hookphuzz_find_part(Z_ARRVAL_P(container), identity, stack, &budget);
}

/* Whole-array match, then hookphuzz_find_part(). deep is cleared when value is a copy
 * that is not marked deep. found->path is owned by the caller. */
static zend_bool hookphuzz_locate_request_array(zval *value, hookphuzz_provenance *found, zend_bool *deep,
    uint32_t *budget)
{
    hookphuzz_path_key stack[HOOKPHUZZ_VALUE_MATCH_MAX_DEPTH];
    const hookphuzz_request_copy *whole;

    *deep = 1;
    if (hookphuzz_superglobal_identity(value, NULL, &found->source)) return 1;
    whole = hookphuzz_find_request_copy(value);
    if (whole != NULL) {
        *deep = whole->deep;
        found->source = whole->source;
        found->depth = whole->depth;
        found->path = hookphuzz_copy_path(whole->path, whole->depth);
        return 1;
    }
    ZVAL_DEREF(value);
    /* PHP shares literal arrays, so the address of one does not tell where it came from. */
    if (Z_TYPE_P(value) != IS_ARRAY || !Z_REFCOUNTED_P(value)) return 0;
    if (!hookphuzz_find_part(Z_ARRVAL_P(value), found, stack, budget)) return 0;
    found->path = hookphuzz_copy_path(stack, found->depth);
    return 1;
}

/* Holding an object or resource would delay its release; holding a reference would
 * keep it shared after the plugin dropped its other holders. An array too deep or
 * too large to check to the end does not qualify. Adds the memory of the arrays and
 * the string lengths to bytes. */
static zend_bool hookphuzz_can_be_held(HashTable *array, uint32_t depth, uint32_t *budget, size_t *bytes)
{
    zend_string *key;
    zval *entry;

    if (depth >= HOOKPHUZZ_VALUE_MATCH_MAX_DEPTH) return 0;
    *bytes += sizeof(zend_array) + (HT_IS_PACKED(array) ? HT_PACKED_SIZE(array) : HT_SIZE(array));
    ZEND_HASH_FOREACH_STR_KEY_VAL(array, key, entry) {
        if (*budget == 0) return 0;
        (*budget)--;
        if (key != NULL) *bytes += ZSTR_LEN(key);
        if (Z_TYPE_P(entry) == IS_STRING) *bytes += Z_STRLEN_P(entry);
        if (Z_TYPE_P(entry) == IS_OBJECT || Z_TYPE_P(entry) == IS_RESOURCE || Z_ISREF_P(entry)) return 0;
        if (Z_TYPE_P(entry) == IS_ARRAY && !hookphuzz_can_be_held(Z_ARRVAL_P(entry), depth + 1, budget, bytes)) return 0;
    } ZEND_HASH_FOREACH_END();
    return 1;
}

/* The reference held here keeps PHP from reusing the address for another array. */
static void hookphuzz_remember_request_copy(zval *result, const hookphuzz_provenance *origin, zend_bool deep,
    uint32_t *budget)
{
    zend_array *array = Z_ARRVAL_P(result);
    hookphuzz_request_copy *copy;
    hookphuzz_path_key *path;
    size_t bytes = 0;

    if (HOOKPHUZZ_G(request_copy_count) == HOOKPHUZZ_MAX_REQUEST_COPIES
        || hookphuzz_find_request_copy(result) != NULL
        || !hookphuzz_can_be_held(array, 0, budget, &bytes)
        || HOOKPHUZZ_G(request_copy_bytes) + bytes > HOOKPHUZZ_MAX_REQUEST_COPY_BYTES) return;
    path = hookphuzz_copy_path(origin->path, origin->depth);
    copy = &HOOKPHUZZ_G(request_copies)[HOOKPHUZZ_G(request_copy_count)];
    copy->array = array;
    copy->source = origin->source;
    copy->depth = origin->depth;
    copy->path = path;
    copy->deep = deep;
    /* Counted last: running out of memory above must not leave a half-filled entry for shutdown to release. */
    GC_ADDREF(array);
    HOOKPHUZZ_G(request_copy_bytes) += bytes;
    HOOKPHUZZ_G(request_copy_count)++;
    /* Element marks are checked before copies. Any at this address were left by a freed array. */
    hookphuzz_clear_element_provenance(array, NULL);
}

typedef enum {
    HOOKPHUZZ_COPY_NONE,
    HOOKPHUZZ_COPY_STRIPSLASHES_DEEP,
    HOOKPHUZZ_COPY_ARRAY_MAP,
    HOOKPHUZZ_COPY_ARRAY_FILTER,
    HOOKPHUZZ_COPY_ARRAY_MERGE
} hookphuzz_copy_function;

static hookphuzz_copy_function hookphuzz_copy_function_for(const zend_function *function)
{
    const zend_string *name = function->common.function_name;

    if (function->common.scope != NULL || name == NULL) return HOOKPHUZZ_COPY_NONE;
    if (function->type != ZEND_INTERNAL_FUNCTION) {
        /* Without a declared parameter there is no slot to read argument 1 from. */
        return function->common.num_args > 0 && zend_string_equals_literal_ci(name, "stripslashes_deep")
            ? HOOKPHUZZ_COPY_STRIPSLASHES_DEEP : HOOKPHUZZ_COPY_NONE;
    }
    if (zend_string_equals_literal(name, "array_map")) return HOOKPHUZZ_COPY_ARRAY_MAP;
    if (zend_string_equals_literal(name, "array_filter")) return HOOKPHUZZ_COPY_ARRAY_FILTER;
    if (zend_string_equals_literal(name, "array_merge")) return HOOKPHUZZ_COPY_ARRAY_MERGE;
    return HOOKPHUZZ_COPY_NONE;
}

/* Marks the parameter of a plugin helper that receives a whole REST array: it has no known address, and can be null.
 * The mark goes with the frame of the call. */
static int hookphuzz_send_handler(zend_execute_data *execute_data)
{
    const zend_op *opline = execute_data->opline;
    const zend_execute_data *call = execute_data->call;
    const hookphuzz_provenance *mark;

    /* A named argument has a constant op2. Arguments past the declared ones are moved, so their slot is another variable. */
    if (!HOOKPHUZZ_PHASE5_G(artifact_enabled) || HOOKPHUZZ_G(context_count) == 0
        || opline->op2_type != IS_UNUSED || !ZEND_USER_CODE(call->func->type)
        || (call->func->common.fn_flags & ZEND_ACC_GENERATOR) != 0
        || opline->op2.num > call->func->common.num_args) return ZEND_USER_OPCODE_DISPATCH;
    mark = hookphuzz_find_provenance(execute_data, opline->op1.var);
    if (hookphuzz_rest_array_is_current(execute_data, opline, opline->op1_type, mark)) {
        hookphuzz_set_provenance_for_result(call, opline->result.var, mark->source,
            hookphuzz_copy_path(mark->path, mark->depth), mark->depth);
        hookphuzz_set_rest_array(call, opline->result.var, NULL);
    }
    return ZEND_USER_OPCODE_DISPATCH;
}

/* WordPress fills WP_REST_Request with wp_unslash($_GET) and wp_unslash($_POST).
 * Those reads are reported as REST; as GET or POST the REST exporter would drop them. */
static zend_bool hookphuzz_called_by_rest_server(const zend_execute_data *call)
{
    const zend_execute_data *unslash = call->prev_execute_data;

    if (unslash == NULL || unslash->func == NULL || unslash->func->common.scope != NULL
        || unslash->func->common.function_name == NULL
        || !zend_string_equals_literal_ci(unslash->func->common.function_name, "wp_unslash")) return 0;
    return hookphuzz_is_method_of(unslash->prev_execute_data, "WP_REST_Server");
}

static zend_bool hookphuzz_is_request_source(hookphuzz_source source)
{
    return source == HOOKPHUZZ_SOURCE_GET || source == HOOKPHUZZ_SOURCE_POST || source == HOOKPHUZZ_SOURCE_REQUEST;
}

/* Not limited to a callback: plugins also copy input in constructors, before it runs. */
static void hookphuzz_copy_end_handler(zend_execute_data *call, zval *retval)
{
    hookphuzz_copy_function function;
    hookphuzz_provenance origin = {0}, other = {0};
    uint32_t arg_count = ZEND_CALL_NUM_ARGS(call), input_arg = 1, budget = HOOKPHUZZ_VALUE_MATCH_BUDGET, index;
    zend_bool deep;

    if (!HOOKPHUZZ_PHASE5_G(artifact_enabled) || retval == NULL || arg_count == 0
        || HOOKPHUZZ_G(request_copy_count) == HOOKPHUZZ_MAX_REQUEST_COPIES) return;
    ZVAL_DEREF(retval);
    if (Z_TYPE_P(retval) != IS_ARRAY || !Z_REFCOUNTED_P(retval)) return;
    function = hookphuzz_copy_function_for(call->func);
    switch (function) {
        case HOOKPHUZZ_COPY_NONE:
            return;
        case HOOKPHUZZ_COPY_STRIPSLASHES_DEEP:
            if (hookphuzz_called_by_rest_server(call)) return;
            /* PHP stores arguments beyond the declared ones elsewhere in a user frame. */
            if (arg_count > call->func->common.num_args) arg_count = call->func->common.num_args;
            break;
        case HOOKPHUZZ_COPY_ARRAY_MAP:
            if (arg_count != 2) return;
            input_arg = 2;
            break;
        case HOOKPHUZZ_COPY_ARRAY_FILTER:
            break;
        case HOOKPHUZZ_COPY_ARRAY_MERGE:
            /* parse_body_params() merges a PUT body with the empty $_POST: also REST input. */
            if (hookphuzz_is_method_of(call->prev_execute_data, "WP_REST_Request")) return;
            input_arg = arg_count; /* later arrays overwrite earlier ones */
            break;
    }
    /* The function can return an argument itself, such as the defaults merged with an empty $_POST. */
    for (index = 1; index <= arg_count; index++) {
        zval *argument = ZEND_CALL_ARG(call, index);
        ZVAL_DEREF(argument);
        if (Z_TYPE_P(argument) == IS_ARRAY && Z_ARRVAL_P(argument) == Z_ARRVAL_P(retval)) return;
    }
    if (!hookphuzz_locate_request_array(ZEND_CALL_ARG(call, input_arg), &origin, &deep, &budget)) return;
    if (function == HOOKPHUZZ_COPY_ARRAY_MERGE && origin.depth == 0 && hookphuzz_is_request_source(origin.source)) {
        for (index = 1; index < arg_count; index++) {
            if (hookphuzz_request_array(ZEND_CALL_ARG(call, index), NULL, &other) && other.depth == 0
                && other.source != origin.source && hookphuzz_is_request_source(other.source)) {
                origin.source = HOOKPHUZZ_SOURCE_REQUEST;
                break;
            }
        }
    }
    hookphuzz_remember_request_copy(retval, &origin, deep && function == HOOKPHUZZ_COPY_STRIPSLASHES_DEEP, &budget);
    hookphuzz_release_path(origin.path, origin.depth);
}

static int hookphuzz_fe_reset_r_handler(zend_execute_data *execute_data)
{
    const zend_op *opline = execute_data->opline;
    hookphuzz_provenance *provenance;
    hookphuzz_provenance identity = {0};
    hookphuzz_path_key stack[HOOKPHUZZ_VALUE_MATCH_MAX_DEPTH];
    zval *container;

    if (!HOOKPHUZZ_PHASE5_G(artifact_enabled)) return ZEND_USER_OPCODE_DISPATCH;
    provenance = hookphuzz_find_operand_provenance(execute_data, opline->op1_type, &opline->op1);
    container = hookphuzz_operand_zval(execute_data, opline, opline->op1_type, &opline->op1);
    if (opline->result_type == IS_VAR && (hookphuzz_request_array(container, provenance, &identity)
            || hookphuzz_request_part(container, provenance, &identity, stack))) {
        hookphuzz_set_provenance_for_result(execute_data, opline->result.var, identity.source,
            hookphuzz_copy_path(identity.path, identity.depth), identity.depth);
    } else if (provenance != NULL && opline->result_type == IS_VAR) {
        hookphuzz_set_provenance_for_result(execute_data, opline->result.var, provenance->source,
            hookphuzz_copy_path(provenance->path, provenance->depth), provenance->depth);
    } else if (opline->result_type == IS_VAR) {
        hookphuzz_clear_provenance_for_result(execute_data, opline->result.var);
    }
    return ZEND_USER_OPCODE_DISPATCH;
}

static int hookphuzz_fe_fetch_r_handler(zend_execute_data *execute_data)
{
    const zend_op *opline = execute_data->opline;
    hookphuzz_provenance *provenance;
    hookphuzz_path_key *path;
    zval key;
    zval *iterator;

    if (!HOOKPHUZZ_PHASE5_G(artifact_enabled)) return ZEND_USER_OPCODE_DISPATCH;
    if (opline->op2_type != IS_CV && opline->op2_type != IS_VAR) return ZEND_USER_OPCODE_DISPATCH;
    provenance = hookphuzz_find_provenance(execute_data, opline->op1.var);
    iterator = EX_VAR(opline->op1.var);
    if (provenance == NULL || !hookphuzz_foreach_key(iterator, &key)) {
        hookphuzz_clear_provenance_for_result(execute_data, opline->op2.var);
        return ZEND_USER_OPCODE_DISPATCH;
    }
    path = hookphuzz_append_path(provenance, &key);
    hookphuzz_set_provenance_for_result(execute_data, opline->op2.var, provenance->source,
        path, provenance->depth + 1);
    zval_ptr_dtor(&key);
    return ZEND_USER_OPCODE_DISPATCH;
}

static int hookphuzz_assign_dim_handler(zend_execute_data *execute_data)
{
    const zend_op *opline = execute_data->opline;
    zval *container;
    zval *key;
    hookphuzz_provenance *provenance;
    hookphuzz_provenance identity = {0};
    const zend_op *data_opline = opline + 1;

    if (!HOOKPHUZZ_PHASE5_G(artifact_enabled)) return ZEND_USER_OPCODE_DISPATCH;
    if (opline->op2_type == IS_UNUSED) return ZEND_USER_OPCODE_DISPATCH;
    container = hookphuzz_operand_zval(execute_data, opline, opline->op1_type, &opline->op1);
    key = hookphuzz_operand_zval(execute_data, opline, opline->op2_type, &opline->op2);
    if (container == NULL || key == NULL) return ZEND_USER_OPCODE_DISPATCH;
    while (Z_TYPE_P(container) == IS_REFERENCE) container = Z_REFVAL_P(container);
    if (Z_TYPE_P(container) != IS_ARRAY) return ZEND_USER_OPCODE_DISPATCH;
    if (opline->op1_type == IS_CV && GC_REFCOUNT(Z_ARRVAL_P(container)) > 1) {
        zend_bool input = hookphuzz_find_provenance(execute_data, opline->op1.var) != NULL
            || hookphuzz_request_array(container, NULL, &identity)
            || hookphuzz_is_rest_get_params(execute_data);
        /* PHP separates a shared array first thing in this opcode, so do it here to reach the array that is
         * written. Marks at its new address were left by a freed array. Only input gets a mark: marks outlive
         * the array, and one on a copy of, say, a literal would show on whatever reuses the address. */
        HashTable *shared = Z_ARRVAL_P(container);

        SEPARATE_ARRAY(container);
        if (!input) {
            hookphuzz_clear_element_provenance(Z_ARRVAL_P(container), NULL);
            return ZEND_USER_OPCODE_DISPATCH;
        }
        hookphuzz_copy_element_provenance(shared, Z_ARRVAL_P(container));
    }
    provenance = hookphuzz_find_operand_provenance(execute_data, data_opline->op1_type, &data_opline->op1);
    /* An element mark cannot tell cleaned text apart, so $data['s'][0] would become the parameter s[0]. */
    if (provenance != NULL && !provenance->cleaned) {
        hookphuzz_set_element_provenance(Z_ARRVAL_P(container), key, provenance->source,
            provenance->path, provenance->depth);
    } else {
        hookphuzz_clear_element_provenance(Z_ARRVAL_P(container), key);
    }
    return ZEND_USER_OPCODE_DISPATCH;
}

static int hookphuzz_fetch_dim_handler(zend_execute_data *execute_data, const char *operation)
{
    const zend_op *opline = execute_data->opline;
    const zval *key;
    zval *container;
    hookphuzz_element_provenance *element_provenance;
    hookphuzz_provenance *provenance, *mark;
    zend_ulong offset;
    hookphuzz_provenance element_as_provenance;
    hookphuzz_provenance identity = {0};
    hookphuzz_path_key *path;
    hookphuzz_path_key stack[HOOKPHUZZ_VALUE_MATCH_MAX_DEPTH];
    zend_bool rest_array;

    if (!HOOKPHUZZ_PHASE5_G(artifact_enabled)) return ZEND_USER_OPCODE_DISPATCH;
    if (opline->op1_type != IS_TMP_VAR && opline->op1_type != IS_VAR && opline->op1_type != IS_CV) {
        hookphuzz_clear_provenance_for_opline_result(execute_data, opline);
        return ZEND_USER_OPCODE_DISPATCH;
    }
    key = zend_get_zval_ptr(opline, opline->op2_type, &opline->op2, execute_data);
    if (key == NULL || (Z_TYPE_P(key) != IS_STRING && Z_TYPE_P(key) != IS_LONG)) {
        hookphuzz_clear_provenance_for_opline_result(execute_data, opline);
        return ZEND_USER_OPCODE_DISPATCH;
    }
    container = hookphuzz_operand_zval(execute_data, opline, opline->op1_type, &opline->op1);
    while (container != NULL && Z_TYPE_P(container) == IS_REFERENCE) container = Z_REFVAL_P(container);
    element_provenance = container != NULL && Z_TYPE_P(container) == IS_ARRAY
        ? hookphuzz_find_element_provenance(Z_ARRVAL_P(container), key) : NULL;
    if (element_provenance != NULL) {
        element_as_provenance.source = element_provenance->source;
        element_as_provenance.depth = element_provenance->depth;
        element_as_provenance.path = element_provenance->path;
        hookphuzz_record_event_with_depth(execute_data, opline, &element_as_provenance,
            hookphuzz_copy_path(element_provenance->path, element_provenance->depth),
            element_provenance->depth, operation);
        hookphuzz_set_provenance(execute_data, opline, element_provenance->source,
            hookphuzz_copy_path(element_provenance->path, element_provenance->depth),
            element_provenance->depth);
        return ZEND_USER_OPCODE_DISPATCH;
    }
    provenance = mark = hookphuzz_find_provenance(execute_data, opline->op1.var);
    /* Without a query string the REST query array is the empty $_GET itself: still REST input. */
    if (!hookphuzz_rest_array_is_current(execute_data, opline, opline->op1_type, provenance)
        && (hookphuzz_request_array(container, provenance, &identity)
            || hookphuzz_request_part(container, provenance, &identity, stack))) provenance = &identity;
    /* $text[0] asks for a character, not for the parameter text[0]. */
    if (mark != NULL && mark->cleaned && container != NULL && Z_TYPE_P(container) == IS_STRING
        && (Z_TYPE_P(key) == IS_LONG || ZEND_HANDLE_NUMERIC(Z_STR_P(key), offset))) provenance = NULL;
    if (provenance == NULL) {
        hookphuzz_clear_provenance_for_opline_result(execute_data, opline);
        return ZEND_USER_OPCODE_DISPATCH;
    }
    path = hookphuzz_append_path(provenance, key);
    hookphuzz_record_event(execute_data, opline, provenance,
        hookphuzz_copy_path(path, provenance->depth + 1), operation);
    /* $this->params['JSON'] in WP_REST_Request; a part of such an array is not followed. */
    rest_array = provenance->source == HOOKPHUZZ_SOURCE_REST && provenance->depth == 0;
    hookphuzz_set_provenance(execute_data, opline, provenance->source, path, provenance->depth + 1);
    if (rest_array) hookphuzz_set_rest_array(execute_data, opline->result.var, NULL);
    return ZEND_USER_OPCODE_DISPATCH;
}

static int hookphuzz_fetch_dim_r_handler(zend_execute_data *execute_data)
{
    return hookphuzz_fetch_dim_handler(execute_data, "read");
}

static int hookphuzz_fetch_dim_is_handler(zend_execute_data *execute_data)
{
    const zend_op *opline = execute_data->opline;
    return hookphuzz_fetch_dim_handler(execute_data,
        (opline + 1)->opcode == ZEND_COALESCE ? "null_coalesce" : "silent_read");
}

/* The mark of an array operand, or NULL when only the address of the array can tell its origin: OPcache reuses
 * CV slots, and nothing clears the slot of a call result. */
static hookphuzz_provenance *hookphuzz_array_mark(const zend_execute_data *frame, const zend_op *use,
    zend_uchar operand_type, const znode_op *operand)
{
    hookphuzz_provenance *mark = hookphuzz_find_operand_provenance(frame, operand_type, operand);

    if (mark == NULL || hookphuzz_rest_array_is_current(frame, use, operand_type, mark)) return mark;
    return operand_type != IS_CV && hookphuzz_producer_keeps_provenance(&frame->func->op_array, use, operand->var)
        ? mark : NULL;
}

static int hookphuzz_fetch_list_r_handler(zend_execute_data *execute_data)
{
    const zend_op *opline = execute_data->opline;

    /* [$a, $b] = explode(...) is common, and the slot can still hold the mark of an older value. */
    if (HOOKPHUZZ_PHASE5_G(artifact_enabled) && (opline->op1_type == IS_TMP_VAR || opline->op1_type == IS_VAR)
        && hookphuzz_array_mark(execute_data, opline, opline->op1_type, &opline->op1) == NULL) {
        hookphuzz_clear_provenance_for_result(execute_data, opline->op1.var);
    }
    return hookphuzz_fetch_dim_handler(execute_data, "read");
}

/* Records a check that key is in container. provenance is the mark of container if it can be trusted, hint is the
 * mark in any case; rest_array tells that it is current. */
static void hookphuzz_record_key_check(const zend_execute_data *execute_data, const zend_op *opline,
    zval *container, const zval *key, hookphuzz_provenance *provenance, const hookphuzz_provenance *hint,
    zend_bool rest_array, const char *operation)
{
    hookphuzz_provenance identity = {0};
    hookphuzz_path_key stack[HOOKPHUZZ_VALUE_MATCH_MAX_DEPTH];
    zend_ulong offset;
    const hookphuzz_element_provenance *element = NULL;

    if (container == NULL || key == NULL) return;
    ZVAL_DEREF(container);
    ZVAL_DEREF(key);
    if (Z_TYPE_P(key) != IS_STRING && Z_TYPE_P(key) != IS_LONG) return;
    if (!rest_array && hookphuzz_request_array(container, provenance, &identity)) {
        provenance = &identity;
    } else if (!rest_array && hookphuzz_request_part(container, hint, &identity, stack)) {
        /* isset($phone[0]) asks for a character: phone[0] as a parameter would replace phone. */
        if (provenance == NULL && Z_TYPE_P(container) == IS_STRING
            && (Z_TYPE_P(key) == IS_LONG || ZEND_HANDLE_NUMERIC(Z_STR_P(key), offset))) return;
        provenance = &identity;
    }
    if (provenance == NULL) return;
    /* A key of get_params() that was sent still knows its bucket. */
    if (provenance->rest_array && Z_TYPE_P(container) == IS_ARRAY) {
        element = hookphuzz_find_element_provenance(Z_ARRVAL_P(container), key);
    }
    if (element != NULL) {
        identity.source = element->source;
        hookphuzz_record_event_with_depth(execute_data, opline, &identity,
            hookphuzz_copy_path(element->path, element->depth), element->depth, operation);
    } else {
        hookphuzz_record_event(execute_data, opline, provenance,
            hookphuzz_append_path(provenance, key), operation);
    }
}

static int hookphuzz_isempty_dim_obj_handler(zend_execute_data *execute_data)
{
    const zend_op *opline = execute_data->opline;
    hookphuzz_provenance *mark, *provenance;
    zend_bool rest_array;

    if (!HOOKPHUZZ_PHASE5_G(artifact_enabled)) return ZEND_USER_OPCODE_DISPATCH;
    if (opline->op1_type != IS_TMP_VAR && opline->op1_type != IS_VAR && opline->op1_type != IS_CV) {
        return ZEND_USER_OPCODE_DISPATCH;
    }
    /* A CV is matched by address: OPcache reuses slots, so its mark may be stale. A REST array has no known
     * address, and is null when the request has no JSON body, so its mark is checked wherever it is copied. */
    mark = hookphuzz_find_provenance(execute_data, opline->op1.var);
    rest_array = hookphuzz_rest_array_is_current(execute_data, opline, opline->op1_type, mark);
    provenance = !rest_array && opline->op1_type == IS_CV ? NULL : mark;
    hookphuzz_record_key_check(execute_data, opline,
        hookphuzz_operand_zval(execute_data, opline, opline->op1_type, &opline->op1),
        zend_get_zval_ptr(opline, opline->op2_type, &opline->op2, execute_data), provenance, mark, rest_array,
        (opline->extended_value & ZEND_ISEMPTY) ? "empty" : "isset");
    return ZEND_USER_OPCODE_DISPATCH;
}

/* Reported as isset: both ask whether the client sent the key, and differ only for a JSON null. */
static void hookphuzz_record_array_key_exists(const zend_execute_data *execute_data, const zend_op *opline,
    const zend_op *use, zend_uchar operand_type, const znode_op *operand, zval *container, const zval *key)
{
    hookphuzz_provenance *mark = hookphuzz_array_mark(execute_data, use, operand_type, operand);

    hookphuzz_record_key_check(execute_data, opline, container, key, mark,
        hookphuzz_find_operand_provenance(execute_data, operand_type, operand),
        hookphuzz_rest_array_is_current(execute_data, use, operand_type, mark), "isset");
    /* The result is a boolean: a mark its slot still holds would make it look like a request value. */
    hookphuzz_clear_provenance_for_opline_result(execute_data, opline);
}

static int hookphuzz_array_key_exists_handler(zend_execute_data *execute_data)
{
    const zend_op *opline = execute_data->opline;

    if (!HOOKPHUZZ_PHASE5_G(artifact_enabled)) return ZEND_USER_OPCODE_DISPATCH;
    hookphuzz_record_array_key_exists(execute_data, opline, opline, opline->op2_type, &opline->op2,
        hookphuzz_operand_zval(execute_data, opline, opline->op2_type, &opline->op2),
        hookphuzz_operand_zval(execute_data, opline, opline->op1_type, &opline->op1));
    return ZEND_USER_OPCODE_DISPATCH;
}

static zend_bool hookphuzz_is_array_key_exists(const zend_function *function)
{
    const zend_string *name = function->common.function_name;

    return function->common.scope == NULL && name != NULL
        && (zend_string_equals_literal(name, "array_key_exists") || zend_string_equals_literal(name, "key_exists"));
}

/* An unqualified call in a namespace, and key_exists() anywhere, compile to a function call instead of the opcode. */
static void hookphuzz_array_key_exists_end_handler(zend_execute_data *call, zval *retval)
{
    const zend_execute_data *caller = hookphuzz_guard_caller(call);
    const zend_op *send;

    (void) retval;
    if (!HOOKPHUZZ_PHASE5_G(artifact_enabled) || caller == NULL || ZEND_CALL_NUM_ARGS(call) != 2) return;
    send = hookphuzz_find_send(caller, 2);
    if (send == NULL) return;
    hookphuzz_record_array_key_exists(caller, caller->opline, send, send->op1_type, &send->op1,
        ZEND_CALL_ARG(call, 2), ZEND_CALL_ARG(call, 1));
}

static int hookphuzz_return_handler(zend_execute_data *execute_data)
{
    hookphuzz_propagate_return_provenance(execute_data);
    /* The next call can reuse this frame address and its slots. */
    if (HOOKPHUZZ_PHASE5_G(artifact_enabled)) hookphuzz_remove_frame_provenance(execute_data);
    return ZEND_USER_OPCODE_DISPATCH;
}

static void hookphuzz_frame_end_handler(zend_execute_data *execute_data, zval *retval)
{
    (void) retval;
    hookphuzz_remove_frame_provenance(execute_data);
    hookphuzz_context_end(execute_data);
}

static void hookphuzz_stripslashes_end_handler(zend_execute_data *execute_data, zval *retval)
{
    hookphuzz_copy_end_handler(execute_data, retval);
    hookphuzz_frame_end_handler(execute_data, retval);
}

static void hookphuzz_text_frame_end_handler(zend_execute_data *execute_data, zval *retval)
{
    hookphuzz_text_end_handler(execute_data, retval);
    hookphuzz_frame_end_handler(execute_data, retval);
}

static void hookphuzz_frame_begin_handler(zend_execute_data *execute_data)
{
    hookphuzz_context_begin(execute_data);
}

static zend_observer_fcall_handlers hookphuzz_observer_init(zend_execute_data *execute_data)
{
    zend_observer_fcall_handlers handlers = {NULL, NULL};
    zend_string *name;
    zend_bool observe;

    if (!HOOKPHUZZ_PHASE5_G(artifact_enabled) || execute_data == NULL || execute_data->func == NULL) return handlers;
    if (execute_data->func->type == ZEND_INTERNAL_FUNCTION) {
        /* Init results are cached per function for the whole request, and these
         * functions are usually first called outside any callback, so enable by
         * name; the end handler itself returns at once without a callback context. */
        if (hookphuzz_guard_function_for(execute_data->func) != NULL) {
            handlers.end = hookphuzz_function_guard_end_handler;
        } else if (hookphuzz_copy_function_for(execute_data->func) != HOOKPHUZZ_COPY_NONE) {
            handlers.end = hookphuzz_copy_end_handler;
        } else if (hookphuzz_is_array_key_exists(execute_data->func)) {
            handlers.end = hookphuzz_array_key_exists_end_handler;
        } else if (hookphuzz_is_text_function(execute_data->func)) {
            handlers.end = hookphuzz_text_end_handler;
        }
        return handlers;
    }
    if (!ZEND_USER_CODE(execute_data->func->type)) return handlers;
    name = hookphuzz_normalize_function(execute_data);
    observe = hookphuzz_is_target(name) || HOOKPHUZZ_G(context_count) > 0;
    if (name != NULL) zend_string_release(name);
    if (observe) {
        handlers.begin = hookphuzz_frame_begin_handler;
        handlers.end = hookphuzz_frame_end_handler;
    }
    /* Also when first called outside a callback, for the same reason as above. */
    if (hookphuzz_copy_function_for(execute_data->func) != HOOKPHUZZ_COPY_NONE) {
        handlers.end = hookphuzz_stripslashes_end_handler;
    } else if (hookphuzz_is_text_function(execute_data->func)) {
        handlers.end = hookphuzz_text_frame_end_handler;
    }
    return handlers;
}

static zend_bool hookphuzz_valid_request_id(const zend_string *request_id, size_t max_length)
{
    size_t index;
    const unsigned char *value = (const unsigned char *) ZSTR_VAL(request_id);

    if (ZSTR_LEN(request_id) == 0 || ZSTR_LEN(request_id) > max_length) return 0;
    if (!isalnum(value[0])) return 0;
    for (index = 1; index < ZSTR_LEN(request_id); index++) {
        if (!isalnum(value[index]) && value[index] != '.' && value[index] != '_' && value[index] != '-') return 0;
    }
    return 1;
}

static zend_string *hookphuzz_redact_uri(const char *request_uri)
{
    const char *query;
    const char *cursor;
    smart_str output = {0};

    if (request_uri == NULL || request_uri[0] == '\0') return zend_string_init("/", 1, 0);
    query = strchr(request_uri, '?');
    if (query == NULL) return zend_string_init(request_uri, strlen(request_uri), 0);
    smart_str_appendl(&output, request_uri, query - request_uri + 1);
    cursor = query + 1;
    while (*cursor != '\0') {
        const char *end = cursor;
        const char *equals;
        while (*end != '\0' && *end != '&' && *end != ';') end++;
        equals = memchr(cursor, '=', end - cursor);
        if (equals != NULL) smart_str_appendl(&output, cursor, equals - cursor + 1);
        else if (end != cursor) {
            smart_str_appendl(&output, cursor, end - cursor);
            smart_str_appendc(&output, '=');
        }
        if (end != cursor) smart_str_appends(&output, "<redacted>");
        if (*end != '\0') smart_str_appendc(&output, *end);
        cursor = *end == '\0' ? end : end + 1;
    }
    smart_str_0(&output);
    return output.s == NULL ? zend_string_init("/", 1, 0) : output.s;
}

static void hookphuzz_log(const char *message)
{
    if (sapi_module.log_message != NULL) sapi_module.log_message(message, 0);
}

static zend_string *hookphuzz_request_id_from_server(void)
{
    zval *server;
    zval *header;

    if (!zend_is_auto_global_str(ZEND_STRL("_SERVER"))) return NULL;
    server = &PG(http_globals)[TRACK_VARS_SERVER];
    if (Z_TYPE_P(server) != IS_ARRAY) return NULL;
    header = zend_hash_str_find(Z_ARRVAL_P(server), ZEND_STRL("HTTP_X_FUZZER_COVID"));
    if (header == NULL || Z_TYPE_P(header) != IS_STRING) return NULL;
    return zend_string_copy(Z_STR_P(header));
}

static zend_string *hookphuzz_controlled_marker_from_server(void)
{
    zval *server;
    zval *header;

    if (!zend_is_auto_global_str(ZEND_STRL("_SERVER"))) return NULL;
    server = &PG(http_globals)[TRACK_VARS_SERVER];
    if (Z_TYPE_P(server) != IS_ARRAY) return NULL;
    header = zend_hash_str_find(Z_ARRVAL_P(server), ZEND_STRL("HTTP_X_HOOKPHUZZ_MARKER"));
    if (header == NULL || Z_TYPE_P(header) != IS_STRING
        || Z_STRLEN_P(header) < sizeof("HOOKPHUZZ_") - 1
        || memcmp(Z_STRVAL_P(header), "HOOKPHUZZ_", sizeof("HOOKPHUZZ_") - 1) != 0) return NULL;
    return zend_string_copy(Z_STR_P(header));
}

/* The run id is correlation metadata only.  Parameter proof remains the
 * marker returned by the fixture after reading hookphuzz_key. */
static zend_string *hookphuzz_run_id_from_server(void)
{
    zval *server;
    zval *header;

    if (!zend_is_auto_global_str(ZEND_STRL("_SERVER"))) return NULL;
    server = &PG(http_globals)[TRACK_VARS_SERVER];
    if (Z_TYPE_P(server) != IS_ARRAY) return NULL;
    header = zend_hash_str_find(Z_ARRVAL_P(server), ZEND_STRL("HTTP_X_HOOKPHUZZ_RUN_ID"));
    if (header == NULL || Z_TYPE_P(header) != IS_STRING || !hookphuzz_valid_request_id(Z_STR_P(header), 256)) return NULL;
    return zend_string_copy(Z_STR_P(header));
}

static zend_string *hookphuzz_parameter_key(const hookphuzz_event *event)
{
    smart_str key = {0};
    uint32_t index;

    smart_str_appends(&key, hookphuzz_source_name(event->source));
    smart_str_appendc(&key, '|');
    smart_str_appends(&key, event->operation);
    for (index = 0; index < event->depth; index++) {
        smart_str_appendc(&key, '|');
        if (event->path[index].type == IS_STRING) {
            smart_str_appendc(&key, 's');
            smart_str_append_long(&key, ZSTR_LEN(event->path[index].string_value));
            smart_str_appendc(&key, ':');
            smart_str_append(&key, event->path[index].string_value);
        } else {
            smart_str_appendc(&key, 'i');
            smart_str_append_long(&key, event->path[index].int_value);
        }
    }
    smart_str_0(&key);
    return key.s;
}

static void hookphuzz_add_summaries(zval *document)
{
    zval by_root, summaries;
    zval *summary;
    uint32_t index, path_index;

    array_init(&by_root);
    for (index = 0; index < HOOKPHUZZ_PHASE5_G(event_count); index++) {
        const hookphuzz_event *event = &HOOKPHUZZ_PHASE5_G(events)[index];
        zval *summary, *count, *seen;
        zend_string *parameter_key;
        if (!event->attributed) continue;
        summary = zend_hash_find(Z_ARRVAL(by_root), event->root_callback);
        if (summary == NULL) {
            zval entry, unique_seen;
            array_init(&entry);
            add_assoc_str(&entry, "callback", zend_string_copy(event->root_callback));
            add_assoc_long(&entry, "event_count", 0);
            array_init(&unique_seen);
            add_assoc_zval(&entry, "unique_seen", &unique_seen);
            summary = zend_hash_update(Z_ARRVAL(by_root), event->root_callback, &entry);
        }
        count = zend_hash_str_find(Z_ARRVAL_P(summary), ZEND_STRL("event_count"));
        Z_LVAL_P(count)++;
        seen = zend_hash_str_find(Z_ARRVAL_P(summary), ZEND_STRL("unique_seen"));
        parameter_key = hookphuzz_parameter_key(event);
        if (!zend_hash_exists(Z_ARRVAL_P(seen), parameter_key)) {
            zval parameter, path;
            array_init(&parameter);
            add_assoc_string(&parameter, "source", (char *) hookphuzz_source_name(event->source));
            {
                zval forms;
                array_init(&forms);
                add_next_index_string(&forms, (char *) event->operation);
                add_assoc_zval(&parameter, "access_forms", &forms);
            }
            add_assoc_long(&parameter, "observed_count", 0);
            add_assoc_long(&parameter, "helper_depth", event->callback_depth);
            array_init_size(&path, event->depth);
            for (path_index = 0; path_index < event->depth; path_index++) {
                if (event->path[path_index].type == IS_STRING) {
                    add_next_index_str(&path, zend_string_copy(event->path[path_index].string_value));
                } else {
                    add_next_index_long(&path, event->path[path_index].int_value);
                }
            }
            add_assoc_zval(&parameter, "path", &path);
            zend_hash_update(Z_ARRVAL_P(seen), parameter_key, &parameter);
        }
        {
            zval *parameter = zend_hash_find(Z_ARRVAL_P(seen), parameter_key);
            zval *observed = parameter == NULL ? NULL : zend_hash_str_find(Z_ARRVAL_P(parameter), ZEND_STRL("observed_count"));
            if (observed != NULL) Z_LVAL_P(observed)++;
        }
        zend_string_release(parameter_key);
    }
    array_init(&summaries);
    ZEND_HASH_FOREACH_VAL(Z_ARRVAL(by_root), summary) {
        zval output, parameters;
        zval *callback = zend_hash_str_find(Z_ARRVAL_P(summary), ZEND_STRL("callback"));
        zval *count = zend_hash_str_find(Z_ARRVAL_P(summary), ZEND_STRL("event_count"));
        zval *seen = zend_hash_str_find(Z_ARRVAL_P(summary), ZEND_STRL("unique_seen"));
        array_init(&output);
        add_assoc_str(&output, "callback", zend_string_copy(Z_STR_P(callback)));
        add_assoc_long(&output, "event_count", Z_LVAL_P(count));
        array_init(&parameters);
        zval *parameter;
        ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(seen), parameter) {
            zval copy;
            ZVAL_COPY(&copy, parameter);
            add_next_index_zval(&parameters, &copy);
        } ZEND_HASH_FOREACH_END();
        add_assoc_zval(&output, "unique_parameters", &parameters);
        add_next_index_zval(&summaries, &output);
    } ZEND_HASH_FOREACH_END();
    add_assoc_zval(document, "callback_summaries", &summaries);
    zval_ptr_dtor(&by_root);
}

static void hookphuzz_add_target_loading(zval *document)
{
    zval loading, loaded_callbacks;
    uint32_t index;

    array_init(&loading);
    add_assoc_long(&loading, "static_target_count", HOOKPHUZZ_G(static_target_count));
    add_assoc_long(&loading, "file_target_count", HOOKPHUZZ_G(file_target_count));
    add_assoc_long(&loading, "effective_target_count", HOOKPHUZZ_G(target_callback_count));
    add_assoc_long(&loading, "target_capacity", HOOKPHUZZ_MAX_TARGETS);
    add_assoc_long(&loading, "requested_target_count", HOOKPHUZZ_G(requested_target_count));
    add_assoc_string(&loading, "load_status", HOOKPHUZZ_G(target_load_status) == NULL ? "disabled"
        : ZSTR_VAL(HOOKPHUZZ_G(target_load_status)));
    if (HOOKPHUZZ_G(registry_schema_version) > 0) {
        add_assoc_long(&loading, "registry_schema_version", HOOKPHUZZ_G(registry_schema_version));
    } else add_assoc_null(&loading, "registry_schema_version");
    add_assoc_long(&loading, "duplicate_count", HOOKPHUZZ_G(target_duplicate_count));
    add_assoc_long(&loading, "rejected_count", HOOKPHUZZ_G(target_rejected_count));
    add_assoc_long(&loading, "capacity_exhausted_count", HOOKPHUZZ_G(target_capacity_exhausted_count));
    array_init_size(&loaded_callbacks, HOOKPHUZZ_G(target_callback_count));
    for (index = 0; index < HOOKPHUZZ_G(target_callback_count); index++) {
        add_next_index_str(&loaded_callbacks, zend_string_copy(HOOKPHUZZ_G(target_callbacks)[index]));
    }
    add_assoc_zval(&loading, "loaded_callbacks", &loaded_callbacks);
    add_assoc_zval(document, "target_loading", &loading);
}

static zend_bool hookphuzz_rest_events_export_allowed(void)
{
    if (HOOKPHUZZ_PHASE5_G(dropped_event_count) > 0) return 0;
    if (HOOKPHUZZ_G(target_callbacks_file_ini) == NULL || HOOKPHUZZ_G(target_callbacks_file_ini)[0] == '\0') return 1;
    return HOOKPHUZZ_G(target_load_status) != NULL
        && zend_string_equals_literal(HOOKPHUZZ_G(target_load_status), "loaded");
}

static void hookphuzz_add_rest_parameter_events(zval *document)
{
    zval rest_events;
    uint32_t index, path_index;

    array_init(&rest_events);
    if (!hookphuzz_rest_events_export_allowed()) {
        add_assoc_zval(document, "rest_parameter_events", &rest_events);
        return;
    }
    for (index = 0; index < HOOKPHUZZ_PHASE5_G(event_count); index++) {
        const hookphuzz_event *event = &HOOKPHUZZ_PHASE5_G(events)[index];
        zval rest_event, path;
        smart_str parameter = {0};
        zend_bool supported_path = 1;
        if (event->source != HOOKPHUZZ_SOURCE_REST || event->depth < 2
            || event->path[0].type != IS_STRING
            || strcmp(event->operation, "read") != 0 || !event->attributed) {
            continue;
        }
        for (path_index = 1; path_index < event->depth; path_index++) {
            if (event->path[path_index].type != IS_STRING && event->path[path_index].type != IS_LONG) {
                supported_path = 0;
                break;
            }
            if (path_index > 1) smart_str_appendc(&parameter, '[');
            if (event->path[path_index].type == IS_STRING) {
                smart_str_append(&parameter, event->path[path_index].string_value);
            } else {
                smart_str_append_long(&parameter, event->path[path_index].int_value);
            }
            if (path_index > 1) smart_str_appendc(&parameter, ']');
        }
        if (!supported_path) {
            smart_str_free(&parameter);
            continue;
        }
        smart_str_0(&parameter);
        if (parameter.s == NULL) continue;
        array_init(&rest_event);
        add_assoc_string(&rest_event, "source", "REST");
        add_assoc_str(&rest_event, "bucket", zend_string_copy(event->path[0].string_value));
        add_assoc_str(&rest_event, "parameter", parameter.s);
        add_assoc_str(&rest_event, "callback", zend_string_copy(event->root_callback));
        add_assoc_long(&rest_event, "observed_count", 1);
        array_init_size(&path, event->depth);
        for (path_index = 0; path_index < event->depth; path_index++) {
            if (event->path[path_index].type == IS_STRING) {
                add_next_index_str(&path, zend_string_copy(event->path[path_index].string_value));
            } else {
                add_next_index_long(&path, event->path[path_index].int_value);
            }
        }
        add_assoc_zval(&rest_event, "path", &path);
        add_next_index_zval(&rest_events, &rest_event);
    }
    add_assoc_zval(document, "rest_parameter_events", &rest_events);
}

static void hookphuzz_path_zval(zval *output, const hookphuzz_path_key *path, uint32_t depth)
{
    uint32_t index;

    array_init_size(output, depth);
    for (index = 0; index < depth; index++) {
        if (path[index].type == IS_STRING) add_next_index_str(output, zend_string_copy(path[index].string_value));
        else add_next_index_long(output, path[index].int_value);
    }
}

/* FUNCTION_GUARD fields (spec §1); an ambiguous value match has candidate_paths instead of path. */
static void hookphuzz_add_function_guard_fields(zval *comparison, const hookphuzz_comparison_event *event)
{
    zval path, result;
    uint32_t index;

    add_assoc_string(comparison, "function", (char *) event->function);
    add_assoc_string(comparison, "source", (char *) hookphuzz_source_name(event->source));
    if (event->candidate_paths != NULL) {
        zval candidates;
        add_assoc_null(comparison, "path");
        array_init_size(&candidates, event->candidate_path_count);
        for (index = 0; index < event->candidate_path_count; index++) {
            hookphuzz_path_zval(&path, event->candidate_paths[index].path, event->candidate_paths[index].depth);
            add_next_index_zval(&candidates, &path);
        }
        add_assoc_zval(comparison, "candidate_paths", &candidates);
    } else {
        hookphuzz_path_zval(&path, event->path, event->depth);
        add_assoc_zval(comparison, "path", &path);
    }
    add_assoc_str(comparison, "runtime_value", zend_string_copy(event->runtime_value));
    if (event->comparison_value != NULL) add_assoc_str(comparison, "comparison_value", zend_string_copy(event->comparison_value));
    else add_assoc_null(comparison, "comparison_value");
    if (Z_TYPE(event->allowed_values) == IS_ARRAY) {
        zval allowed;
        ZVAL_COPY(&allowed, &event->allowed_values);
        add_assoc_zval(comparison, "allowed_values", &allowed);
    } else add_assoc_null(comparison, "allowed_values");
    add_assoc_bool(comparison, "allowed_values_truncated", event->allowed_values_truncated);
    if (event->strict < 0) add_assoc_null(comparison, "strict");
    else add_assoc_bool(comparison, "strict", event->strict);
    ZVAL_COPY_VALUE(&result, &event->result);
    add_assoc_zval(comparison, "result", &result);
    add_assoc_string(comparison, "link", (char *) event->link);
}

static void hookphuzz_add_comparison_events(zval *document)
{
    zval comparison_events;
    uint32_t index, path_index;

    if (HOOKPHUZZ_G(comparison_event_count) == 0) return;
    array_init_size(&comparison_events, HOOKPHUZZ_G(comparison_event_count));
    for (index = 0; index < HOOKPHUZZ_G(comparison_event_count); index++) {
        const hookphuzz_comparison_event *event = &HOOKPHUZZ_G(comparison_events)[index];
        zval comparison, path, context;

        array_init(&comparison);
        add_assoc_str(&comparison, "request_id", zend_string_copy(HOOKPHUZZ_PHASE5_G(request_id)));
        if (event->root_callback != NULL) add_assoc_str(&comparison, "callback", zend_string_copy(event->root_callback));
        else add_assoc_null(&comparison, "callback");
        add_assoc_string(&comparison, "opcode", (char *) event->opcode);
        if (event->function != NULL) {
            hookphuzz_add_function_guard_fields(&comparison, event);
        } else {
            add_assoc_string(&comparison, "source", (char *) hookphuzz_source_name(event->source));
            array_init_size(&path, event->depth);
            for (path_index = 0; path_index < event->depth; path_index++) {
                if (event->path[path_index].type == IS_STRING) {
                    add_next_index_str(&path, zend_string_copy(event->path[path_index].string_value));
                } else {
                    add_next_index_long(&path, event->path[path_index].int_value);
                }
            }
            add_assoc_zval(&comparison, "path", &path);
            add_assoc_str(&comparison, "runtime_value", zend_string_copy(event->runtime_value));
            if (event->comparison_is_null) add_assoc_null(&comparison, "comparison_value");
            else add_assoc_str(&comparison, "comparison_value", zend_string_copy(event->comparison_value));
            add_assoc_string(&comparison, "provenance_operand", (char *) event->provenance_operand);
        }
        add_assoc_long(&comparison, "line", event->line);
        array_init(&context);
        add_assoc_bool(&context, "attributed", event->attributed);
        if (event->current_function != NULL) add_assoc_str(&context, "current_function", zend_string_copy(event->current_function));
        else add_assoc_null(&context, "current_function");
        add_assoc_long(&context, "depth", event->callback_depth);
        add_assoc_zval(&comparison, "callback_context", &context);
        add_next_index_zval(&comparison_events, &comparison);
    }
    add_assoc_zval(document, "comparison_events", &comparison_events);
}

static zend_result hookphuzz_encode_artifact(smart_str *json)
{
    zval document, events;
    uint32_t index, path_index;

    array_init(&document);
    add_assoc_long(&document, "schema_version", 4);
    add_assoc_str(&document, "request_id", zend_string_copy(HOOKPHUZZ_PHASE5_G(request_id)));
    add_assoc_long(&document, "pid", (zend_long) getpid());
    add_assoc_str(&document, "method", zend_string_copy(HOOKPHUZZ_PHASE5_G(request_method)));
    add_assoc_str(&document, "uri", zend_string_copy(HOOKPHUZZ_PHASE5_G(request_uri)));
    {
        zend_string *marker = hookphuzz_controlled_marker_from_server();
        if (marker != NULL) add_assoc_str(&document, "controlled_marker", marker);
    }
    {
        zend_string *run_id = hookphuzz_run_id_from_server();
        if (run_id != NULL) add_assoc_str(&document, "run_id", run_id);
    }
    add_assoc_long(&document, "event_capacity", HOOKPHUZZ_OPCODE_PHASE5_MAX_EVENTS);
    add_assoc_long(&document, "event_count", HOOKPHUZZ_PHASE5_G(event_count));
    add_assoc_long(&document, "dropped_event_count", HOOKPHUZZ_PHASE5_G(dropped_event_count));
    array_init_size(&events, HOOKPHUZZ_PHASE5_G(event_count));
    for (index = 0; index < HOOKPHUZZ_PHASE5_G(event_count); index++) {
        const hookphuzz_event *event = &HOOKPHUZZ_PHASE5_G(events)[index];
        zval event_array, path;
        array_init(&event_array);
        add_assoc_string(&event_array, "source", (char *) hookphuzz_source_name(event->source));
        array_init_size(&path, event->depth);
        for (path_index = 0; path_index < event->depth; path_index++) {
            if (event->path[path_index].type == IS_STRING) {
                add_next_index_str(&path, zend_string_copy(event->path[path_index].string_value));
            } else {
                add_next_index_long(&path, event->path[path_index].int_value);
            }
        }
        add_assoc_zval(&event_array, "path", &path);
        add_assoc_string(&event_array, "operation", (char *) event->operation);
        add_assoc_str(&event_array, "file", zend_string_copy(event->filename));
        add_assoc_long(&event_array, "line", event->line);
        if (event->function_name != NULL) add_assoc_str(&event_array, "function", zend_string_copy(event->function_name));
        else add_assoc_null(&event_array, "function");
        if (event->class_name != NULL) add_assoc_str(&event_array, "class", zend_string_copy(event->class_name));
        else add_assoc_null(&event_array, "class");
        {
            zval context;
            array_init(&context);
            add_assoc_bool(&context, "attributed", event->attributed);
            if (event->root_callback != NULL) add_assoc_str(&context, "root_callback", zend_string_copy(event->root_callback));
            else add_assoc_null(&context, "root_callback");
            if (event->current_function != NULL) add_assoc_str(&context, "current_function", zend_string_copy(event->current_function));
            else add_assoc_null(&context, "current_function");
            if (event->attributed) add_assoc_long(&context, "depth", event->callback_depth);
            else add_assoc_null(&context, "depth");
            add_assoc_zval(&event_array, "callback_context", &context);
        }
        add_next_index_zval(&events, &event_array);
    }
    add_assoc_zval(&document, "events", &events);
    hookphuzz_add_target_loading(&document);
    hookphuzz_add_summaries(&document);
    hookphuzz_add_rest_parameter_events(&document);
    hookphuzz_add_comparison_events(&document);
    php_json_encode(json, &document, PHP_JSON_UNESCAPED_SLASHES);
    zval_ptr_dtor(&document);
    smart_str_0(json);
    return json->s == NULL ? FAILURE : SUCCESS;
}

static zend_result hookphuzz_write_all(int fd, const char *bytes, size_t length)
{
    size_t offset = 0;
    while (offset < length) {
        ssize_t written = write(fd, bytes + offset, length - offset);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) return FAILURE;
        offset += (size_t) written;
    }
    return SUCCESS;
}

static void hookphuzz_flush_artifact(void)
{
    char final_path[512], temp_path[640], message[768];
    smart_str json = {0};
    int fd = -1;

    HOOKPHUZZ_PHASE5_G(artifact_flushed) = 1;
    if (hookphuzz_encode_artifact(&json) != SUCCESS) {
        hookphuzz_log("hookphuzz_opcode: artifact JSON encoding failed");
        return;
    }
    snprintf(final_path, sizeof(final_path), HOOKPHUZZ_ARTIFACT_DIR "/%s.json", ZSTR_VAL(HOOKPHUZZ_PHASE5_G(request_id)));
    snprintf(temp_path, sizeof(temp_path), HOOKPHUZZ_ARTIFACT_DIR "/.%s.%ld.tmp",
        ZSTR_VAL(HOOKPHUZZ_PHASE5_G(request_id)), (long) getpid());
    fd = open(temp_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0 || hookphuzz_write_all(fd, ZSTR_VAL(json.s), ZSTR_LEN(json.s)) != SUCCESS || fsync(fd) != 0 || close(fd) != 0) {
        int error_code = errno;
        if (fd >= 0) close(fd);
        unlink(temp_path);
        snprintf(message, sizeof(message), "hookphuzz_opcode: artifact write failed for %s: %s",
            ZSTR_VAL(HOOKPHUZZ_PHASE5_G(request_id)), strerror(error_code));
        hookphuzz_log(message);
        smart_str_free(&json);
        return;
    }
    fd = -1;
    if (syscall(SYS_renameat2, AT_FDCWD, temp_path, AT_FDCWD, final_path, RENAME_NOREPLACE) != 0) {
        int error_code = errno;
        unlink(temp_path);
        snprintf(message, sizeof(message), "hookphuzz_opcode: artifact finalization failed for %s: %s",
            ZSTR_VAL(HOOKPHUZZ_PHASE5_G(request_id)), strerror(error_code));
        hookphuzz_log(message);
    }
    smart_str_free(&json);
}

PHP_MINIT_FUNCTION(hookphuzz_opcode)
{
    size_t index;

    if (zend_get_user_opcode_handler(ZEND_FETCH_R) != NULL
        || zend_get_user_opcode_handler(ZEND_FETCH_FUNC_ARG) != NULL
        || zend_get_user_opcode_handler(ZEND_FETCH_OBJ_R) != NULL
        || zend_get_user_opcode_handler(ZEND_FETCH_DIM_R) != NULL
        || zend_get_user_opcode_handler(ZEND_FETCH_DIM_FUNC_ARG) != NULL
        || zend_get_user_opcode_handler(ZEND_FE_RESET_R) != NULL
        || zend_get_user_opcode_handler(ZEND_FE_FETCH_R) != NULL
        || zend_get_user_opcode_handler(ZEND_SEND_VAR) != NULL
        || zend_get_user_opcode_handler(ZEND_SEND_VAR_EX) != NULL
        || zend_get_user_opcode_handler(ZEND_ASSIGN_DIM) != NULL
        || zend_get_user_opcode_handler(ZEND_FETCH_IS) != NULL
        || zend_get_user_opcode_handler(ZEND_FETCH_DIM_IS) != NULL
        || zend_get_user_opcode_handler(ZEND_ISSET_ISEMPTY_DIM_OBJ) != NULL
        || zend_get_user_opcode_handler(ZEND_ARRAY_KEY_EXISTS) != NULL
        || zend_get_user_opcode_handler(ZEND_FETCH_LIST_R) != NULL
        || zend_get_user_opcode_handler(ZEND_RETURN) != NULL
        || zend_get_user_opcode_handler(ZEND_RETURN_BY_REF) != NULL
        || zend_get_user_opcode_handler(ZEND_COALESCE) != NULL
        || zend_get_user_opcode_handler(ZEND_QM_ASSIGN) != NULL
        || zend_get_user_opcode_handler(ZEND_CAST) != NULL
        || zend_get_user_opcode_handler(ZEND_ASSIGN) != NULL
        || zend_get_user_opcode_handler(ZEND_JMP_SET) != NULL
        || zend_get_user_opcode_handler(ZEND_IS_EQUAL) != NULL
        || zend_get_user_opcode_handler(ZEND_IS_NOT_EQUAL) != NULL
        || zend_get_user_opcode_handler(ZEND_IS_IDENTICAL) != NULL
        || zend_get_user_opcode_handler(ZEND_IS_NOT_IDENTICAL) != NULL
        || zend_get_user_opcode_handler(ZEND_BOOL_NOT) != NULL
        || zend_get_user_opcode_handler(ZEND_TYPE_CHECK) != NULL
        || zend_get_user_opcode_handler(ZEND_JMPZ) != NULL
        || zend_get_user_opcode_handler(ZEND_JMPNZ) != NULL
        || zend_get_user_opcode_handler(ZEND_SWITCH_STRING) != NULL
        || zend_get_user_opcode_handler(ZEND_IN_ARRAY) != NULL) return FAILURE;
    REGISTER_INI_ENTRIES();
    for (index = 0; index < HOOKPHUZZ_REQUEST_GLOBAL_COUNT; index++) {
        hookphuzz_request_global_names[index] = zend_string_init_interned(hookphuzz_request_globals[index].name,
            hookphuzz_request_globals[index].length, 1);
    }
    zend_observer_fcall_register(hookphuzz_observer_init);
    if (zend_set_user_opcode_handler(ZEND_FETCH_R, hookphuzz_fetch_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_FETCH_FUNC_ARG, hookphuzz_fetch_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_FETCH_OBJ_R, hookphuzz_fetch_obj_r_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_FETCH_DIM_R, hookphuzz_fetch_dim_r_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_FETCH_DIM_FUNC_ARG, hookphuzz_fetch_dim_r_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_FE_RESET_R, hookphuzz_fe_reset_r_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_FE_FETCH_R, hookphuzz_fe_fetch_r_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_SEND_VAR, hookphuzz_send_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_SEND_VAR_EX, hookphuzz_send_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_ASSIGN_DIM, hookphuzz_assign_dim_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_FETCH_IS, hookphuzz_fetch_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_FETCH_DIM_IS, hookphuzz_fetch_dim_is_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_ISSET_ISEMPTY_DIM_OBJ, hookphuzz_isempty_dim_obj_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_ARRAY_KEY_EXISTS, hookphuzz_array_key_exists_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_FETCH_LIST_R, hookphuzz_fetch_list_r_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_RETURN, hookphuzz_return_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_RETURN_BY_REF, hookphuzz_return_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_COALESCE, hookphuzz_copy_provenance_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_QM_ASSIGN, hookphuzz_copy_provenance_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_CAST, hookphuzz_copy_provenance_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_ASSIGN, hookphuzz_copy_provenance_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_JMP_SET, hookphuzz_copy_provenance_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_IS_EQUAL, hookphuzz_comparison_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_IS_NOT_EQUAL, hookphuzz_comparison_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_IS_IDENTICAL, hookphuzz_comparison_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_IS_NOT_IDENTICAL, hookphuzz_comparison_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_BOOL_NOT, hookphuzz_bool_not_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_TYPE_CHECK, hookphuzz_null_check_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_JMPZ, hookphuzz_bool_not_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_JMPNZ, hookphuzz_bool_not_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_SWITCH_STRING, hookphuzz_switch_string_handler) != SUCCESS
        || zend_set_user_opcode_handler(ZEND_IN_ARRAY, hookphuzz_in_array_handler) != SUCCESS) return FAILURE;
    for (index = 0; index < sizeof(hookphuzz_clear_result_opcodes); index++) {
        zend_uchar opcode = hookphuzz_clear_result_opcodes[index];
        hookphuzz_previous_handlers[opcode] = zend_get_user_opcode_handler(opcode);
        if (zend_set_user_opcode_handler(opcode, hookphuzz_clear_result_handler) != SUCCESS) return FAILURE;
    }
    return SUCCESS;
}

PHP_MSHUTDOWN_FUNCTION(hookphuzz_opcode)
{
    size_t index;

    for (index = 0; index < sizeof(hookphuzz_clear_result_opcodes); index++) {
        zend_uchar opcode = hookphuzz_clear_result_opcodes[index];
        if (zend_get_user_opcode_handler(opcode) == hookphuzz_clear_result_handler) {
            zend_set_user_opcode_handler(opcode, hookphuzz_previous_handlers[opcode]);
        }
    }
    if (zend_get_user_opcode_handler(ZEND_FETCH_R) == hookphuzz_fetch_handler) zend_set_user_opcode_handler(ZEND_FETCH_R, NULL);
    if (zend_get_user_opcode_handler(ZEND_FETCH_FUNC_ARG) == hookphuzz_fetch_handler) zend_set_user_opcode_handler(ZEND_FETCH_FUNC_ARG, NULL);
    if (zend_get_user_opcode_handler(ZEND_FETCH_OBJ_R) == hookphuzz_fetch_obj_r_handler) zend_set_user_opcode_handler(ZEND_FETCH_OBJ_R, NULL);
    if (zend_get_user_opcode_handler(ZEND_FETCH_DIM_R) == hookphuzz_fetch_dim_r_handler) zend_set_user_opcode_handler(ZEND_FETCH_DIM_R, NULL);
    if (zend_get_user_opcode_handler(ZEND_FETCH_DIM_FUNC_ARG) == hookphuzz_fetch_dim_r_handler) zend_set_user_opcode_handler(ZEND_FETCH_DIM_FUNC_ARG, NULL);
    if (zend_get_user_opcode_handler(ZEND_FE_RESET_R) == hookphuzz_fe_reset_r_handler) zend_set_user_opcode_handler(ZEND_FE_RESET_R, NULL);
    if (zend_get_user_opcode_handler(ZEND_FE_FETCH_R) == hookphuzz_fe_fetch_r_handler) zend_set_user_opcode_handler(ZEND_FE_FETCH_R, NULL);
    if (zend_get_user_opcode_handler(ZEND_SEND_VAR) == hookphuzz_send_handler) zend_set_user_opcode_handler(ZEND_SEND_VAR, NULL);
    if (zend_get_user_opcode_handler(ZEND_SEND_VAR_EX) == hookphuzz_send_handler) zend_set_user_opcode_handler(ZEND_SEND_VAR_EX, NULL);
    if (zend_get_user_opcode_handler(ZEND_ASSIGN_DIM) == hookphuzz_assign_dim_handler) zend_set_user_opcode_handler(ZEND_ASSIGN_DIM, NULL);
    if (zend_get_user_opcode_handler(ZEND_FETCH_IS) == hookphuzz_fetch_handler) zend_set_user_opcode_handler(ZEND_FETCH_IS, NULL);
    if (zend_get_user_opcode_handler(ZEND_FETCH_DIM_IS) == hookphuzz_fetch_dim_is_handler) zend_set_user_opcode_handler(ZEND_FETCH_DIM_IS, NULL);
    if (zend_get_user_opcode_handler(ZEND_ISSET_ISEMPTY_DIM_OBJ) == hookphuzz_isempty_dim_obj_handler) zend_set_user_opcode_handler(ZEND_ISSET_ISEMPTY_DIM_OBJ, NULL);
    if (zend_get_user_opcode_handler(ZEND_ARRAY_KEY_EXISTS) == hookphuzz_array_key_exists_handler) zend_set_user_opcode_handler(ZEND_ARRAY_KEY_EXISTS, NULL);
    if (zend_get_user_opcode_handler(ZEND_FETCH_LIST_R) == hookphuzz_fetch_list_r_handler) zend_set_user_opcode_handler(ZEND_FETCH_LIST_R, NULL);
    if (zend_get_user_opcode_handler(ZEND_RETURN) == hookphuzz_return_handler) zend_set_user_opcode_handler(ZEND_RETURN, NULL);
    if (zend_get_user_opcode_handler(ZEND_RETURN_BY_REF) == hookphuzz_return_handler) zend_set_user_opcode_handler(ZEND_RETURN_BY_REF, NULL);
    if (zend_get_user_opcode_handler(ZEND_COALESCE) == hookphuzz_copy_provenance_handler) zend_set_user_opcode_handler(ZEND_COALESCE, NULL);
    if (zend_get_user_opcode_handler(ZEND_QM_ASSIGN) == hookphuzz_copy_provenance_handler) zend_set_user_opcode_handler(ZEND_QM_ASSIGN, NULL);
    if (zend_get_user_opcode_handler(ZEND_CAST) == hookphuzz_copy_provenance_handler) zend_set_user_opcode_handler(ZEND_CAST, NULL);
    if (zend_get_user_opcode_handler(ZEND_ASSIGN) == hookphuzz_copy_provenance_handler) zend_set_user_opcode_handler(ZEND_ASSIGN, NULL);
    if (zend_get_user_opcode_handler(ZEND_JMP_SET) == hookphuzz_copy_provenance_handler) zend_set_user_opcode_handler(ZEND_JMP_SET, NULL);
    if (zend_get_user_opcode_handler(ZEND_IS_EQUAL) == hookphuzz_comparison_handler) zend_set_user_opcode_handler(ZEND_IS_EQUAL, NULL);
    if (zend_get_user_opcode_handler(ZEND_IS_NOT_EQUAL) == hookphuzz_comparison_handler) zend_set_user_opcode_handler(ZEND_IS_NOT_EQUAL, NULL);
    if (zend_get_user_opcode_handler(ZEND_IS_IDENTICAL) == hookphuzz_comparison_handler) zend_set_user_opcode_handler(ZEND_IS_IDENTICAL, NULL);
    if (zend_get_user_opcode_handler(ZEND_IS_NOT_IDENTICAL) == hookphuzz_comparison_handler) zend_set_user_opcode_handler(ZEND_IS_NOT_IDENTICAL, NULL);
    if (zend_get_user_opcode_handler(ZEND_BOOL_NOT) == hookphuzz_bool_not_handler) zend_set_user_opcode_handler(ZEND_BOOL_NOT, NULL);
    if (zend_get_user_opcode_handler(ZEND_TYPE_CHECK) == hookphuzz_null_check_handler) zend_set_user_opcode_handler(ZEND_TYPE_CHECK, NULL);
    if (zend_get_user_opcode_handler(ZEND_JMPZ) == hookphuzz_bool_not_handler) zend_set_user_opcode_handler(ZEND_JMPZ, NULL);
    if (zend_get_user_opcode_handler(ZEND_JMPNZ) == hookphuzz_bool_not_handler) zend_set_user_opcode_handler(ZEND_JMPNZ, NULL);
    if (zend_get_user_opcode_handler(ZEND_SWITCH_STRING) == hookphuzz_switch_string_handler) zend_set_user_opcode_handler(ZEND_SWITCH_STRING, NULL);
    if (zend_get_user_opcode_handler(ZEND_IN_ARRAY) == hookphuzz_in_array_handler) zend_set_user_opcode_handler(ZEND_IN_ARRAY, NULL);
    UNREGISTER_INI_ENTRIES();
    return SUCCESS;
}

PHP_RINIT_FUNCTION(hookphuzz_opcode)
{
    zend_string *header;

#if defined(ZTS) && defined(COMPILE_DL_HOOKPHUZZ_OPCODE)
    ZEND_TSRMLS_CACHE_UPDATE();
#endif
    HOOKPHUZZ_PHASE5_G(dropped_event_count) = 0;
    HOOKPHUZZ_PHASE5_G(event_count) = 0;
    HOOKPHUZZ_PHASE5_G(events) = NULL;
    HOOKPHUZZ_G(dropped_comparison_event_count) = 0;
    HOOKPHUZZ_G(comparison_event_count) = 0;
    HOOKPHUZZ_G(comparison_events) = NULL;
    HOOKPHUZZ_PHASE5_G(provenance_count) = 0;
    HOOKPHUZZ_PHASE5_G(provenance) = NULL;
    HOOKPHUZZ_PHASE5_G(element_provenance_count) = 0;
    HOOKPHUZZ_PHASE5_G(element_provenance) = NULL;
    HOOKPHUZZ_G(request_copy_count) = 0;
    HOOKPHUZZ_G(request_copy_bytes) = 0;
    HOOKPHUZZ_PHASE5_G(request_id) = NULL;
    HOOKPHUZZ_PHASE5_G(request_method) = NULL;
    HOOKPHUZZ_PHASE5_G(request_uri) = NULL;
    HOOKPHUZZ_PHASE5_G(artifact_enabled) = 0;
    HOOKPHUZZ_PHASE5_G(artifact_flushed) = 0;
    HOOKPHUZZ_G(context_count) = 0;
    HOOKPHUZZ_G(contexts) = NULL;
    HOOKPHUZZ_G(target_callbacks) = NULL;
    HOOKPHUZZ_G(target_callback_count) = 0;
    HOOKPHUZZ_G(static_target_count) = 0;
    HOOKPHUZZ_G(file_target_count) = 0;
    HOOKPHUZZ_G(requested_target_count) = 0;
    HOOKPHUZZ_G(target_duplicate_count) = 0;
    HOOKPHUZZ_G(target_rejected_count) = 0;
    HOOKPHUZZ_G(target_capacity_exhausted_count) = 0;
    HOOKPHUZZ_G(registry_schema_version) = 0;
    HOOKPHUZZ_G(target_load_status) = NULL;
    HOOKPHUZZ_G(file_targets_loaded) = 1;
    hookphuzz_parse_targets();
    hookphuzz_load_file_targets();

    header = hookphuzz_request_id_from_server();
    if (header == NULL) {
        hookphuzz_log("hookphuzz_opcode: request artifact skipped: missing X-Fuzzer-Covid");
        return SUCCESS;
    }
    if (!hookphuzz_valid_request_id(header, 128)) {
        hookphuzz_log("hookphuzz_opcode: request artifact skipped: invalid X-Fuzzer-Covid");
        zend_string_release(header);
        return SUCCESS;
    }
    HOOKPHUZZ_PHASE5_G(request_id) = header;
    HOOKPHUZZ_PHASE5_G(request_method) = zend_string_init(
        SG(request_info).request_method == NULL ? "" : SG(request_info).request_method,
        SG(request_info).request_method == NULL ? 0 : strlen(SG(request_info).request_method), 0);
    HOOKPHUZZ_PHASE5_G(request_uri) = hookphuzz_redact_uri(SG(request_info).request_uri);
    HOOKPHUZZ_PHASE5_G(artifact_enabled) = 1;
    return SUCCESS;
}

PHP_RSHUTDOWN_FUNCTION(hookphuzz_opcode)
{
    /* First, so that the trace can use their memory; events own their paths and need no copy. */
    hookphuzz_release_request_copies();
    if (HOOKPHUZZ_PHASE5_G(artifact_enabled) && !HOOKPHUZZ_PHASE5_G(artifact_flushed)) hookphuzz_flush_artifact();
    hookphuzz_release_events();
    hookphuzz_release_comparison_events();
    hookphuzz_release_element_provenance();
    hookphuzz_release_provenance();
    hookphuzz_release_contexts();
    hookphuzz_release_targets();
    hookphuzz_release_request_metadata();
    HOOKPHUZZ_PHASE5_G(dropped_event_count) = 0;
    return SUCCESS;
}

PHP_MINFO_FUNCTION(hookphuzz_opcode)
{
    php_info_print_table_start();
    php_info_print_table_header(2, "hookphuzz_opcode support", "enabled");
    php_info_print_table_row(2, "configured user opcodes", "ZEND_FETCH_R, ZEND_FETCH_FUNC_ARG, ZEND_FETCH_OBJ_R, ZEND_FETCH_OBJ_IS, ZEND_FETCH_OBJ_FUNC_ARG, ZEND_FETCH_STATIC_PROP_R, ZEND_FETCH_STATIC_PROP_IS, ZEND_FETCH_STATIC_PROP_FUNC_ARG, ZEND_FETCH_CLASS_CONSTANT, ZEND_FETCH_CONSTANT, ZEND_FETCH_LIST_R, ZEND_INIT_ARRAY, ZEND_FETCH_DIM_R, ZEND_FETCH_DIM_FUNC_ARG, ZEND_FE_RESET_R, ZEND_FE_FETCH_R, ZEND_SEND_VAR, ZEND_SEND_VAR_EX, ZEND_ASSIGN_DIM, ZEND_FETCH_IS, ZEND_FETCH_DIM_IS, ZEND_ISSET_ISEMPTY_DIM_OBJ, ZEND_ARRAY_KEY_EXISTS, ZEND_RETURN, ZEND_RETURN_BY_REF, ZEND_COALESCE, ZEND_QM_ASSIGN, ZEND_CAST, ZEND_ASSIGN, ZEND_JMP_SET, ZEND_IS_EQUAL, ZEND_IS_NOT_EQUAL, ZEND_IS_IDENTICAL, ZEND_IS_NOT_IDENTICAL, ZEND_BOOL_NOT, ZEND_TYPE_CHECK, ZEND_JMPZ, ZEND_JMPNZ, ZEND_SWITCH_STRING, ZEND_IN_ARRAY");
    php_info_print_table_row(2, "artifact output", HOOKPHUZZ_ARTIFACT_DIR);
    php_info_print_table_row(2, "event limit per request", "65536");
    php_info_print_table_end();
}

zend_module_entry hookphuzz_opcode_module_entry = {
    STANDARD_MODULE_HEADER, "hookphuzz_opcode", NULL,
    PHP_MINIT(hookphuzz_opcode), PHP_MSHUTDOWN(hookphuzz_opcode),
    PHP_RINIT(hookphuzz_opcode), PHP_RSHUTDOWN(hookphuzz_opcode),
    PHP_MINFO(hookphuzz_opcode), PHP_HOOKPHUZZ_OPCODE_VERSION, STANDARD_MODULE_PROPERTIES
};

#ifdef COMPILE_DL_HOOKPHUZZ_OPCODE
# ifdef ZTS
ZEND_TSRMLS_CACHE_DEFINE();
# endif
ZEND_GET_MODULE(hookphuzz_opcode)
#endif
