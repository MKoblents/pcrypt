#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "FAILED: %s at line %d\n", #condition, __LINE__); \
    exit(1); \
} } while (0)

static char directory[512];
static char source[544];
static char encrypted[544];
static char decrypted[544];
static const char contents[] = "interactive encryption\n";
static const char password[] = "terminal-only password\n";
static int master = -1;
static int slave = -1;
static pid_t child = -1;

static void cleanup(void)
{
    if (child > 0) {
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
    }
    if (slave >= 0) {
        close(slave);
    }
    if (master >= 0) {
        close(master);
    }
    if (*source) {
        unlink(source);
        unlink(encrypted);
        unlink(decrypted);
        rmdir(directory);
    }
}

static void start(char *const args[])
{
    master = posix_openpt(O_RDWR | O_NOCTTY);
    CHECK(master >= 0 && fcntl(master, F_SETFD, FD_CLOEXEC) == 0);
    CHECK(grantpt(master) == 0 && unlockpt(master) == 0);
    char *name = ptsname(master);
    CHECK(name != NULL);
    slave = open(name, O_RDWR | O_NOCTTY | O_CLOEXEC);
    CHECK(slave >= 0);

    struct termios attributes;
    CHECK(tcgetattr(slave, &attributes) == 0);
    attributes.c_lflag |= ECHO | ICANON | ISIG;
    attributes.c_cc[VINTR] = 3;
    CHECK(tcsetattr(slave, TCSANOW, &attributes) == 0);

    child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        if (setsid() < 0 || ioctl(slave, TIOCSCTTY, 0) == -1 ||
            dup2(slave, STDIN_FILENO) < 0 || dup2(slave, STDOUT_FILENO) < 0 ||
            dup2(slave, STDERR_FILENO) < 0) {
            _exit(126);
        }
        execv(args[0], args);
        _exit(127);
    }
}

static int echo_enabled(void)
{
    struct termios attributes;
    CHECK(tcgetattr(slave, &attributes) == 0);
    return (attributes.c_lflag & ECHO) != 0;
}

static void expect(const char *text)
{
    char output[2048] = {0};
    size_t used = 0;
    while (!strstr(output, text)) {
        struct pollfd readable = {master, POLLIN, 0};
        CHECK(used < sizeof(output) - 1);
        CHECK(poll(&readable, 1, 2000) == 1 && (readable.revents & POLLIN));
        ssize_t received = read(master, output + used, sizeof(output) - 1 - used);
        CHECK(received > 0);
        used += (size_t)received;
    }
    CHECK(strstr(output, "terminal-only password") == NULL);
}

static void finish(int interrupted)
{
    int status;
    pid_t result = 0;
    const struct timespec delay = {0, 10000000};
    for (unsigned attempt = 0; attempt < 200 && result == 0; ++attempt) {
        result = waitpid(child, &status, WNOHANG);
        if (result == 0) {
            nanosleep(&delay, NULL);
        }
    }
    CHECK(result == child);
    child = -1;
    CHECK(echo_enabled());
    CHECK(close(slave) == 0);
    slave = -1;
    CHECK(close(master) == 0);
    master = -1;
    if (interrupted) {
        CHECK(WIFSIGNALED(status) && WTERMSIG(status) == interrupted);
        CHECK(access(decrypted, F_OK) == -1);
    } else {
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
}

static void submit_password(void)
{
    CHECK(!echo_enabled());
    CHECK(write(master, password, sizeof(password) - 1) == (ssize_t)(sizeof(password) - 1));
}

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    const char *tmp = getenv("TMPDIR");
    int length = snprintf(directory, sizeof(directory), "%s/pcrypt-terminal-XXXXXX",
                          tmp && *tmp ? tmp : "/tmp");
    CHECK(length > 0 && (size_t)length < sizeof(directory));
    CHECK(atexit(cleanup) == 0 && mkdtemp(directory) != NULL);
    snprintf(source, sizeof(source), "%s/source.txt", directory);
    snprintf(encrypted, sizeof(encrypted), "%s/encrypted.pcr", directory);
    snprintf(decrypted, sizeof(decrypted), "%s/decrypted.txt", directory);
    FILE *stream = fopen(source, "wb");
    CHECK(stream && fwrite(contents, 1, sizeof(contents) - 1, stream) == sizeof(contents) - 1);
    CHECK(fclose(stream) == 0);

    char *encrypt[] = {argv[1], "encrypt", "--in", source, "--out", encrypted, "--iterations", "1000", NULL};
    char *decrypt[] = {argv[1], "decrypt", "--in", encrypted, "--out", decrypted, NULL};

    start(encrypt);
    expect("Password: ");
    submit_password();
    expect("Repeat password: ");
    submit_password();
    expect("Encrypted: ");
    finish(0);

    const int interruptions[] = {SIGINT, SIGTERM};
    for (size_t i = 0; i < sizeof(interruptions) / sizeof(interruptions[0]); ++i) {
        start(decrypt);
        expect("Password: ");
        CHECK(!echo_enabled());
        if (interruptions[i] == SIGINT) {
            CHECK(write(master, "\003", 1) == 1);
        } else {
            CHECK(kill(child, interruptions[i]) == 0);
        }
        finish(interruptions[i]);
    }

    start(decrypt);
    expect("Password: ");
    submit_password();
    expect("Decrypted: ");
    finish(0);

    char actual[sizeof(contents)];
    stream = fopen(decrypted, "rb");
    CHECK(stream && fread(actual, 1, sizeof(actual), stream) == sizeof(contents) - 1 && feof(stream));
    CHECK(memcmp(actual, contents, sizeof(contents) - 1) == 0);
    CHECK(fclose(stream) == 0);
    return 0;
}
