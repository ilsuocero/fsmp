#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "fsmp.h"

static void check_contains(char *json, const char *needle, const char *label) {
    assert(json != NULL);
    if (strstr(json, needle) == NULL) {
        fprintf(stderr, "FAIL [%s]: expected '%s' in '%s'\n", label, needle, json);
        fsmp_string_free(json);
        exit(1);
    }
    printf("PASS [%s]\n", label);
    fsmp_string_free(json);
}

int main(void) {
    assert(fsmp_abi_version() == 1);
    printf("PASS [abi_version=1]\n");

    char *ver = fsmp_version();
    assert(ver != NULL && strstr(ver, "0.11.0") != NULL);
    printf("PASS [version=%s]\n", ver);
    fsmp_string_free(ver);

    /* Fail-closed address validation */
    check_contains(
        fsmp_validate_address("john.doe@acme.com.fsmp.alt"),
        "\"ok\":true",
        "accept .fsmp.alt"
    );
    check_contains(
        fsmp_validate_address("victim@gmail.com"),
        "\"ok\":false",
        "reject legacy SMTP"
    );

    /* Open encrypted vault in a temporary path */
    char dir_tmpl[] = "/tmp/fsmp-c-smoke-XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    assert(dir != NULL);

    char *open_err = NULL;
    FsmpClientHandle *h = fsmp_client_open(dir, "smoke-pass-2026", true, false, &open_err);
    if (h == NULL) {
        fprintf(stderr, "FAIL [client_open]: %s\n", open_err ? open_err : "unknown");
        if (open_err) fsmp_string_free(open_err);
        return 1;
    }
    printf("PASS [client_open]\n");

    char *created = fsmp_client_create_self_certifying(
        h,
        "john.doe",
        "example",
        "https://dbx.example.org",
        "https://ohttp.example.org"
    );
    assert(created != NULL && strstr(created, "\"ok\":true") != NULL);
    /* Extract "address":"..." */
    char *addr_pos = strstr(created, "\"address\":\"");
    assert(addr_pos != NULL);
    addr_pos += strlen("\"address\":\"");
    char *addr_end = strchr(addr_pos, '"');
    assert(addr_end != NULL);
    char address[256];
    size_t len = (size_t)(addr_end - addr_pos);
    assert(len < sizeof(address));
    memcpy(address, addr_pos, len);
    address[len] = '\0';
    printf("PASS [create_self_certifying=%s]\n", address);
    fsmp_string_free(created);

    check_contains(fsmp_client_list_accounts_json(h), address, "list_accounts");
    check_contains(
        fsmp_client_export_backup_json(h, address, "strong-backup-pw"),
        "fsmp-backup-password-v1",
        "export_password_backup"
    );
    check_contains(
        fsmp_client_export_shamir_json(h, address),
        "fsmp-backup-shamir-share-v1",
        "export_shamir_3of5"
    );

    char *totp = fsmp_totp_generate_json("acme.com", "FSMP Test");
    check_contains(totp, "otpauth://totp/", "totp_generate");

    fsmp_client_close(h);
    printf("PASS [client_close]\n");
    return 0;
}
