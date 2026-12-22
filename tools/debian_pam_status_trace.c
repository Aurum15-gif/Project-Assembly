#define _GNU_SOURCE
/*
 * Fixture-only interposer that records the return codes from stock libpam.
 * It forwards every call to the next definition unchanged and never inspects
 * or logs usernames, prompts, responses, or password bytes.
 */
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <unistd.h>

typedef struct pam_handle pam_handle_t;
typedef int (*pam_status_function)(pam_handle_t *, int);

static void write_bytes(const char *buffer, size_t length) {
    while (length != 0) {
        ssize_t written = write(STDERR_FILENO, buffer, length);
        if (written <= 0) {
            return;
        }
        buffer += (size_t)written;
        length -= (size_t)written;
    }
}

typedef void *(*pam_dlopen_function)(const char *, int);

void *dlopen(const char *filename, int flags) {
    static pam_dlopen_function next;
    if (next == NULL) {
        dlerror();
        next = (pam_dlopen_function)dlsym(RTLD_NEXT, "dlopen");
        const char *error = dlerror();
        if (error != NULL || next == NULL) {
            static const char marker[] = "PA_LOGIN_DLOPEN_RESOLVE_FAILED\n";
            write_bytes(marker, sizeof(marker) - 1);
            return NULL;
        }
    }

    void *handle = next(filename, flags);
    int saved_errno = errno;
    if (handle == NULL) {
        char line[384];
        int length = snprintf(line, sizeof(line),
            "PA_LOGIN_DLOPEN_FAILED=%s errno=%d\n",
            filename != NULL ? filename : "(null)", saved_errno);
        if (length > 0) {
            size_t count = (size_t)length;
            if (count >= sizeof(line)) {
                count = sizeof(line) - 1;
            }
            write_bytes(line, count);
        }
    }
    errno = saved_errno;
    return handle;
}

static void record_status(const char *operation, int status) {
    char line[112];
    int length = snprintf(line, sizeof(line),
        "PA_LOGIN_%s_STATUS=%d\n", operation, status);
    if (length > 0) {
        size_t count = (size_t)length;
        if (count >= sizeof(line)) {
            count = sizeof(line) - 1;
        }
        write_bytes(line, count);
    }
}

static pam_status_function next_function(const char *name) {
    dlerror();
    pam_status_function function = (pam_status_function)dlsym(RTLD_NEXT, name);
    const char *error = dlerror();
    if (error != NULL || function == NULL) {
        static const char marker[] = "PA_LOGIN_PAM_TRACE_RESOLVE_FAILED\n";
        write_bytes(marker, sizeof(marker) - 1);
        return NULL;
    }
    return function;
}

int pam_authenticate(pam_handle_t *handle, int flags) {
    pam_status_function next = next_function("pam_authenticate");
    if (next == NULL) {
        record_status("AUTH", 4); /* PAM_SYSTEM_ERR */
        return 4;
    }
    int status = next(handle, flags);
    record_status("AUTH", status);
    return status;
}

int pam_acct_mgmt(pam_handle_t *handle, int flags) {
    pam_status_function next = next_function("pam_acct_mgmt");
    if (next == NULL) {
        record_status("ACCOUNT", 4);
        return 4;
    }
    int status = next(handle, flags);
    record_status("ACCOUNT", status);
    return status;
}

int pam_setcred(pam_handle_t *handle, int flags) {
    pam_status_function next = next_function("pam_setcred");
    if (next == NULL) {
        record_status("SETCRED", 4);
        return 4;
    }
    int status = next(handle, flags);
    record_status("SETCRED", status);
    return status;
}

int pam_open_session(pam_handle_t *handle, int flags) {
    pam_status_function next = next_function("pam_open_session");
    if (next == NULL) {
        record_status("OPEN_SESSION", 4);
        return 4;
    }
    int status = next(handle, flags);
    record_status("OPEN_SESSION", status);
    return status;
}

int pam_close_session(pam_handle_t *handle, int flags) {
    pam_status_function next = next_function("pam_close_session");
    if (next == NULL) {
        record_status("CLOSE_SESSION", 4);
        return 4;
    }
    int status = next(handle, flags);
    record_status("CLOSE_SESSION", status);
    return status;
}
