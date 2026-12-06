#include "pcrypt/filecrypt.h"
#include "pcrypt/secure.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <termios.h>
#include <unistd.h>

#define PASSWORD_CAPACITY 4096

static void usage(FILE *stream)
{
    fprintf(stream,
        "pcrypt 1.0 — file encryption with AES and HMAC-SHA256\n"
        "\n"
        "Usage:\n"
        "  pcrypt encrypt --in FILE --out FILE [--mode cbc|ctr] [--bits 128|256]\n"
        "                 [--iterations N] [--password-env VARIABLE]\n"
        "  pcrypt decrypt --in FILE --out FILE [--password-env VARIABLE]\n"
        "  pcrypt inspect --in FILE\n"
        "  pcrypt --help\n"
        "\n"
        "Defaults: AES-256-CBC, 200000 PBKDF2 iterations.\n"
        "If --password-env is absent, the password is read from the terminal.\n"
        "Existing output files are never overwritten.\n"
        "Educational implementation; do not use for important secrets.\n");
}

static int parse_unsigned(const char *string, uint32_t *value)
{
    if (!string || !*string || *string == '-' || *string == '+') {
        return 0;
    }
    errno = 0;
    char *end = NULL;
    unsigned long number = strtoul(string, &end, 10);
    if (errno || !end || *end || number > UINT32_MAX) {
        return 0;
    }
    *value = (uint32_t)number;
    return 1;
}

static volatile sig_atomic_t password_signal;

static void interrupt_password(int signum)
{
    password_signal = signum;
}

static int read_password_line(int fd, const sigset_t *mask, uint8_t *password, size_t *length)
{
    size_t count = 0;
    while (count < PASSWORD_CAPACITY && !password_signal) {
        fd_set readable;
        FD_ZERO(&readable);
        FD_SET(fd, &readable);
        if (pselect(fd + 1, &readable, NULL, NULL, NULL, mask) < 0) {
            if (errno == EINTR) {
                continue;
            }
            return 0;
        }
        if (password_signal) {
            return 0;
        }

        ssize_t received = read(fd, password + count, PASSWORD_CAPACITY - count);
        if (received < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            continue;
        }
        if (received <= 0) {
            return 0;
        }
        uint8_t *newline = memchr(password + count, '\n', (size_t)received);
        if (newline) {
            *length = (size_t)(newline - password);
            secure_zero(newline, PASSWORD_CAPACITY - *length);
            return *length != 0;
        }
        count += (size_t)received;
    }
    return 0;
}

static int terminal_attributes(int fd, const struct termios *attributes)
{
    int result;
    do {
        result = tcsetattr(fd, TCSAFLUSH, attributes);
    } while (result < 0 && errno == EINTR);
    return result;
}

static int read_password(const char *prompt, uint8_t *password, size_t *length)
{
    int fd = open("/dev/tty", O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return 0;
    }

    struct termios original;
    if (fd >= FD_SETSIZE || tcgetpgrp(fd) != getpgrp() || tcgetattr(fd, &original) != 0) {
        close(fd);
        return 0;
    }

    static const int signals[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGTSTP};
    struct sigaction previous[sizeof(signals) / sizeof(signals[0])];
    sigset_t blocked;
    sigset_t previous_mask;
    sigemptyset(&blocked);
    for (size_t i = 0; i < sizeof(signals) / sizeof(signals[0]); ++i) {
        sigaddset(&blocked, signals[i]);
    }
    if (sigprocmask(SIG_BLOCK, &blocked, &previous_mask) != 0) {
        close(fd);
        return 0;
    }

    struct sigaction action = {0};
    action.sa_handler = interrupt_password;
    sigfillset(&action.sa_mask);
    password_signal = 0;
    size_t installed = 0;
    while (installed < sizeof(signals) / sizeof(signals[0]) &&
           sigaction(signals[installed], &action, &previous[installed]) == 0) {
        ++installed;
    }

    struct termios hidden = original;
    hidden.c_lflag &= (tcflag_t)~(ECHO | ECHONL);
    int ok = 0;
    if (installed == sizeof(signals) / sizeof(signals[0]) && terminal_attributes(fd, &hidden) == 0) {
        size_t prompt_size = strlen(prompt);
        if (write(fd, prompt, prompt_size) == (ssize_t)prompt_size) {
            ok = read_password_line(fd, &previous_mask, password, length);
        }
        int restored = terminal_attributes(fd, &original) == 0;
        if (write(fd, "\n", 1) != 1 || !restored) {
            ok = 0;
        }
    }
    close(fd);

    int interrupted = password_signal;
    while (installed > 0) {
        --installed;
        sigaction(signals[installed], &previous[installed], NULL);
    }
    if (!ok || interrupted) {
        secure_zero(password, PASSWORD_CAPACITY);
    }
    sigprocmask(SIG_SETMASK, &previous_mask, NULL);
    return ok && !interrupted;
}

int main(int argc, char **argv)
{
    if (argc < 2 || strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        usage(argc < 2 ? stderr : stdout);
        return argc < 2 ? 2 : 0;
    }
    if (strcmp(argv[1], "--version") == 0) {
        puts("pcrypt 1.0.0");
        return 0;
    }

    int encrypt = strcmp(argv[1], "encrypt") == 0;
    int decrypt = strcmp(argv[1], "decrypt") == 0;
    int inspect = strcmp(argv[1], "inspect") == 0;
    if (!encrypt && !decrypt && !inspect) {
        fprintf(stderr, "Unknown command: %s\n", argv[1]);
        usage(stderr);
        return 2;
    }

    const char *input = NULL;
    const char *output = NULL;
    const char *password_env = NULL;
    fc_options options = fc_default_options();
    int configured_mode = 0;
    int configured_bits = 0;
    int configured_iterations = 0;

    for (int i = 2; i < argc; ++i) {
        if (i + 1 >= argc) {
            fprintf(stderr, "Missing value for %s\n", argv[i]);
            return 2;
        }
        const char *flag = argv[i];
        const char *value = argv[++i];
        if (strcmp(flag, "--in") == 0) {
            input = value;
        } else if (strcmp(flag, "--out") == 0) {
            output = value;
        } else if (strcmp(flag, "--password-env") == 0) {
            password_env = value;
        } else if (strcmp(flag, "--mode") == 0) {
            configured_mode = 1;
            if (strcmp(value, "cbc") == 0) {
                options.mode = FC_CBC;
            } else if (strcmp(value, "ctr") == 0) {
                options.mode = FC_CTR;
            } else {
                fprintf(stderr, "Invalid mode: %s\n", value);
                return 2;
            }
        } else if (strcmp(flag, "--bits") == 0) {
            configured_bits = 1;
            if (strcmp(value, "128") == 0) {
                options.key_bits = 128;
            } else if (strcmp(value, "256") == 0) {
                options.key_bits = 256;
            } else {
                fprintf(stderr, "Invalid AES key size: %s\n", value);
                return 2;
            }
        } else if (strcmp(flag, "--iterations") == 0) {
            configured_iterations = 1;
            if (!parse_unsigned(value, &options.iterations) ||
                options.iterations < FC_MIN_ITERATIONS || options.iterations > FC_MAX_ITERATIONS) {
                fprintf(stderr, "Iterations must be between %u and %u\n",
                        FC_MIN_ITERATIONS, FC_MAX_ITERATIONS);
                return 2;
            }
        } else {
            fprintf(stderr, "Unknown option: %s\n", flag);
            return 2;
        }
    }

    if (!input || (!inspect && !output) || (inspect && (output || password_env)) ||
        (!encrypt && (configured_mode || configured_bits || configured_iterations))) {
        fprintf(stderr, "Invalid combination of command options\n");
        usage(stderr);
        return 2;
    }

    if (inspect) {
        fc_info info;
        fc_result result = fc_inspect_file(input, &info);
        if (result != FC_OK) {
            fprintf(stderr, "Error: %s\n", fc_result_string(result));
            return 1;
        }
        printf("Format: PCRYPT01, version 1\n");
        printf("Mode: AES-%u-%s\n", info.key_bits, info.mode == FC_CBC ? "CBC" : "CTR");
        printf("KDF: PBKDF2-HMAC-SHA256, %" PRIu32 " iterations\n", info.iterations);
        printf("Ciphertext: %" PRIu64 " bytes\n", info.ciphertext_size);
        puts("Authentication: HMAC-SHA256 (metadata not verified by inspect)");
        return 0;
    }

    uint8_t password[PASSWORD_CAPACITY] = {0};
    uint8_t confirmation[PASSWORD_CAPACITY] = {0};
    size_t password_size = 0;
    size_t confirmation_size = 0;
    int password_ok = 0;

    if (password_env) {
        const char *value = getenv(password_env);
        if (value && *value && strlen(value) < PASSWORD_CAPACITY) {
            password_size = strlen(value);
            memcpy(password, value, password_size);
            password_ok = 1;
        }
    } else {
        password_ok = read_password("Password: ", password, &password_size);
        if (password_ok && encrypt) {
            password_ok = read_password("Repeat password: ", confirmation, &confirmation_size) &&
                          password_size == confirmation_size &&
                          secure_equal(password, confirmation, password_size);
        }
    }
    secure_zero(confirmation, sizeof(confirmation));

    if (!password_ok) {
        secure_zero(password, sizeof(password));
        if (password_signal) {
            raise(password_signal);
            return 2;
        }
        fprintf(stderr, "Could not read a nonempty password or passwords do not match\n");
        return 2;
    }

    fc_result result = encrypt
        ? fc_encrypt_file(input, output, password, password_size, &options)
        : fc_decrypt_file(input, output, password, password_size);
    secure_zero(password, sizeof(password));

    if (result != FC_OK) {
        fprintf(stderr, "Error: %s\n", fc_result_string(result));
        return 1;
    }
    printf("%s: %s -> %s\n", encrypt ? "Encrypted" : "Decrypted", input, output);
    return 0;
}
