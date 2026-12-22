#define _POSIX_C_SOURCE 200809L
/*
 * Run the stock Debian "login" PAM service with a diagnostic conversation.
 *
 * This fixture-only probe supplies the known disposable test password through
 * PAM's normal prompt callback, then reports whether the untouched PAM stack
 * accepts it. Stock /bin/login still runs afterward and remains the acceptance
 * test; this helper does not modify PAM policy or verifier state.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>

typedef struct pam_handle pam_handle_t;

struct pam_message {
    int msg_style;
    const char *msg;
};

struct pam_response {
    char *resp;
    int resp_retcode;
};

struct pam_conv {
    int (*conv)(int, const struct pam_message **, struct pam_response **, void *);
    void *appdata_ptr;
};

enum {
    PAM_SUCCESS = 0,
    PAM_CONV_ERR = 19,
    PAM_USER = 2,
    PAM_TTY = 3,
    PAM_PROMPT_ECHO_OFF = 1,
    PAM_PROMPT_ECHO_ON = 2,
    PAM_ERROR_MSG = 3,
    PAM_TEXT_INFO = 4,
};

extern int pam_start(const char *, const char *, const struct pam_conv *, pam_handle_t **);
extern int pam_set_item(pam_handle_t *, int, const void *);
extern int pam_get_item(const pam_handle_t *, int, const void **);
extern int pam_authenticate(pam_handle_t *, int);
extern int pam_acct_mgmt(pam_handle_t *, int);
extern int pam_end(pam_handle_t *, int);
extern const char *pam_strerror(pam_handle_t *, int);

static void inspect_auth_module(const char *name) {
    char path[256];
    int length = snprintf(path, sizeof(path),
        "/lib/x86_64-linux-gnu/security/%s", name);
    if (length < 0 || (size_t)length >= sizeof(path)) {
        fprintf(stderr, "PA_PAM_PROBE_PATH_INVALID=%s\n", name);
        return;
    }

    dlerror();
    void *handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) {
        const char *error = dlerror();
        fprintf(stderr, "PA_PAM_PROBE_DLOPEN_FAILED=%s %s\n",
            name, error != NULL ? error : "unknown loader error");
        return;
    }

    dlerror();
    void *function = dlsym(handle, "pam_sm_authenticate");
    const char *error = dlerror();
    if (error != NULL || function == NULL) {
        fprintf(stderr, "PA_PAM_PROBE_SYMBOL_MISSING=%s %s\n",
            name, error != NULL ? error : "null symbol");
    } else {
        fprintf(stderr, "PA_PAM_PROBE_SYMBOL_OK=%s\n", name);
    }

    /* Keep the module reference live until process exit. The same PAM
       modules are opened again by pam_authenticate() immediately below;
       unloading and reloading them in this probe would exercise an extra
       dlclose/dlopen cycle that stock login does not perform. */
}

static void inspect_auth_modules(void) {
    static const char *const modules[] = {
        "pam_faildelay.so",
        "pam_nologin.so",
        "pam_unix.so",
        "pam_deny.so",
        "pam_permit.so",
    };
    for (size_t index = 0; index < sizeof(modules) / sizeof(modules[0]); ++index) {
        inspect_auth_module(modules[index]);
    }
}

static int diagnostic_conversation(
    int count,
    const struct pam_message **messages,
    struct pam_response **responses,
    void *appdata
) {
    if (count <= 0 || count > 32 || messages == NULL || responses == NULL) {
        return PAM_CONV_ERR;
    }

    const char *password = (const char *)appdata;
    struct pam_response *reply = calloc((size_t)count, sizeof(*reply));
    if (reply == NULL) {
        return PAM_CONV_ERR;
    }

    for (int i = 0; i < count; ++i) {
        if (messages[i] == NULL) {
            fprintf(stderr, "PA_PAM_PROBE_CONV_NULL_MESSAGE\n");
            goto fail;
        }

        fprintf(stderr, "PA_PAM_PROBE_CONV_STYLE=%d\n", messages[i]->msg_style);
        switch (messages[i]->msg_style) {
            case PAM_PROMPT_ECHO_OFF:
            case PAM_PROMPT_ECHO_ON:
                if (password == NULL) {
                    fprintf(stderr, "PA_PAM_PROBE_PASSWORD_UNAVAILABLE\n");
                    goto fail;
                }
                reply[i].resp = strdup(password);
                if (reply[i].resp == NULL) {
                    goto fail;
                }
                break;
            case PAM_ERROR_MSG:
            case PAM_TEXT_INFO:
                break;
            default:
                fprintf(stderr, "PA_PAM_PROBE_UNSUPPORTED_STYLE=%d\n", messages[i]->msg_style);
                goto fail;
        }
    }

    *responses = reply;
    return PAM_SUCCESS;

fail:
    for (int i = 0; i < count; ++i) {
        free(reply[i].resp);
    }
    free(reply);
    *responses = NULL;
    return PAM_CONV_ERR;
}

int main(void) {
    inspect_auth_modules();
    const char *password = getenv("PA_STAGE7_PROBE_PASSWORD");
    const struct pam_conv conversation = {
        .conv = diagnostic_conversation,
        .appdata_ptr = (void *)password,
    };
    pam_handle_t *handle = NULL;

    int status = pam_start("login", "stage7", &conversation, &handle);
    fprintf(stderr, "PA_PAM_PROBE_START_STATUS=%d\n", status);
    if (status != PAM_SUCCESS || handle == NULL) {
        return 0;
    }

    status = pam_set_item(handle, PAM_TTY, "/dev/ttyS0");
    fprintf(stderr, "PA_PAM_PROBE_SET_TTY_STATUS=%d\n", status);

    const void *pam_user = NULL;
    status = pam_get_item(handle, PAM_USER, &pam_user);
    fprintf(stderr, "PA_PAM_PROBE_GET_USER_STATUS=%d\n", status);
    if (status == PAM_SUCCESS && pam_user != NULL) {
        fprintf(stderr, "PA_PAM_PROBE_USER=%s\n", (const char *)pam_user);
    }

    status = pam_authenticate(handle, 0);
    fprintf(stderr, "PA_PAM_PROBE_AUTH_STATUS=%d\n", status);
    fprintf(stderr, "PA_PAM_PROBE_AUTH_RESULT=%s\n", pam_strerror(handle, status));

    if (status == PAM_SUCCESS) {
        status = pam_acct_mgmt(handle, 0);
        fprintf(stderr, "PA_PAM_PROBE_ACCOUNT_STATUS=%d\n", status);
        fprintf(stderr, "PA_PAM_PROBE_ACCOUNT_RESULT=%s\n", pam_strerror(handle, status));
    } else {
        fprintf(stderr, "PA_PAM_PROBE_ACCOUNT_SKIPPED\n");
    }

    int end_status = pam_end(handle, status);
    fprintf(stderr, "PA_PAM_PROBE_END_STATUS=%d\n", end_status);
    return 0;
}
