/*
 * FSMP 0.10.0 — Standard C99/C++11 ABI header for libfsmp.so / libfsmp.a / fsmp.dll.
 *
 * Every char* returned by an fsmp_* function is heap-allocated UTF-8 JSON
 * ({"ok":true,...} or {"ok":false,"error":"..."}) and MUST be freed with
 * fsmp_string_free().
 */
#ifndef FSMP_H
#define FSMP_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct FsmpClientHandle FsmpClientHandle;

uint32_t fsmp_abi_version(void);
char *fsmp_version(void);
void fsmp_string_free(char *ptr);

char *fsmp_validate_address(const char *address);

FsmpClientHandle *fsmp_client_open(
    const char *data_dir,
    const char *passphrase,
    bool allow_local,
    bool strict_dnssec,
    char **err_out
);
void fsmp_client_close(FsmpClientHandle *handle);

char *fsmp_client_create_self_certifying(
    FsmpClientHandle *handle,
    const char *local_part,
    const char *hint,
    const char *dropbox_url,
    const char *ohttp_url
);
char *fsmp_client_register_open_json(
    FsmpClientHandle *handle,
    const char *req_json
);
char *fsmp_client_list_accounts_json(FsmpClientHandle *handle);
char *fsmp_client_import_contact_card(
    FsmpClientHandle *handle,
    const char *account,
    const char *card_uri
);
char *fsmp_client_send_json(
    FsmpClientHandle *handle,
    const char *req_json
);
char *fsmp_client_poll_json(
    FsmpClientHandle *handle,
    const char *account
);
char *fsmp_client_list_messages_json(
    FsmpClientHandle *handle,
    const char *account,
    const char *folder
);
char *fsmp_client_read_message_json(
    FsmpClientHandle *handle,
    const char *account,
    int64_t uid
);
char *fsmp_client_move_message_json(
    FsmpClientHandle *handle,
    const char *account,
    int64_t uid,
    const char *folder
);
char *fsmp_client_delete_message_json(
    FsmpClientHandle *handle,
    const char *account,
    int64_t uid
);
char *fsmp_client_export_backup_json(
    FsmpClientHandle *handle,
    const char *account,
    const char *password
);
char *fsmp_client_export_shamir_json(
    FsmpClientHandle *handle,
    const char *account
);

char *fsmp_totp_generate_json(const char *fqdn, const char *issuer);
char *fsmp_totp_verify_json(const char *secret_b32, const char *code, uint64_t now_s);

#ifdef __cplusplus
}
#endif

#endif /* FSMP_H */
