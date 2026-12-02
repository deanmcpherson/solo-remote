// claude-tee: run Claude Code in a pty and tee the raw byte stream (ANSI intact)
// to ~/.solo-remote-tee/<pid>.log for Solo Remote's colored terminal view.
//
// Why a native binary instead of `exec script -qF ...`: Solo probes agents by
// re-running the *live process's executable* (`<exe> agents --json --cwd <dir>`).
// With script(1) exec'd in place, that executable was /usr/bin/script, so every
// probe wrote a junk typescript file named `agents` into the project. Here the
// live process stays claude-tee, and probes are passed straight through to claude.
//
// Build: cc -O2 -Wall -o ~/.local/bin/claude-tee tools/claude-tee.c -lutil
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#include <util.h>

static pid_t child = -1;
static volatile sig_atomic_t winch = 0;
static struct termios saved;
static int raw_set = 0;

static void restore(void) { if (raw_set) tcsetattr(0, TCSAFLUSH, &saved); }
static void on_winch(int s) { (void)s; winch = 1; }
static void on_fwd(int s) { if (child > 0) kill(child, s); }

static const char *claude_path(void) {
  static char p[1024];
  const char *home = getenv("HOME");
  if (home) {
    snprintf(p, sizeof p, "%s/.local/bin/claude", home);
    if (access(p, X_OK) == 0) return p;
  }
  return "claude";
}

static void exec_claude(char **argv) {
  const char *c = claude_path();
  argv[0] = (char *)"claude";
  if (strchr(c, '/')) execv(c, argv); else execvp(c, argv);
  perror("claude-tee: exec claude");
  _exit(127);
}

// Non-interactive invocations go straight to claude, never through a pty.
static int passthrough(int argc, char **argv) {
  if (!isatty(0) || !isatty(1)) return 1;
  if (argc < 2) return 0;
  const char *a = argv[1];
  static const char *sub[] = {"agents", "mcp", "config", "doctor", "update", "install",
                              "plugin", "migrate-installer", "setup-token", "-v", "--version",
                              "-h", "--help", "-p", "--print", NULL};
  for (int i = 0; sub[i]; i++) if (!strcmp(a, sub[i])) return 1;
  for (int i = 1; i < argc; i++) if (!strcmp(argv[i], "-p") || !strcmp(argv[i], "--print")) return 1;
  return 0;
}

static int write_all(int fd, const char *b, ssize_t n) {
  while (n > 0) {
    ssize_t w = write(fd, b, n);
    if (w < 0) { if (errno == EINTR) continue; return -1; }
    b += w; n -= w;
  }
  return 0;
}

int main(int argc, char **argv) {
  if (passthrough(argc, argv)) exec_claude(argv);

  // No args: give the session a known UUID (Solo Remote uses it for titles/resume).
  char uuid[40];
  char *noargs[] = {"claude", "--session-id", uuid, NULL};
  if (argc < 2) {
    unsigned char r[16];
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0 || read(fd, r, 16) != 16) { perror("claude-tee: urandom"); return 1; }
    close(fd);
    r[6] = (r[6] & 0x0f) | 0x40; r[8] = (r[8] & 0x3f) | 0x80;
    snprintf(uuid, sizeof uuid,
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9], r[10], r[11], r[12], r[13], r[14], r[15]);
    argv = noargs;
  }

  // Log file: <pid>.log, pid being this process (the one Solo tracks).
  char dir[1024], logp[1100];
  snprintf(dir, sizeof dir, "%s/.solo-remote-tee", getenv("HOME") ? getenv("HOME") : "/tmp");
  mkdir(dir, 0755);
  snprintf(logp, sizeof logp, "%s/%d.log", dir, (int)getpid());
  int log = open(logp, O_WRONLY | O_CREAT | O_TRUNC, 0644);  // tee is best effort

  struct winsize ws;
  int have_ws = ioctl(0, TIOCGWINSZ, &ws) == 0;
  tcgetattr(0, &saved);

  int master;
  child = forkpty(&master, NULL, &saved, have_ws ? &ws : NULL);
  if (child < 0) { perror("claude-tee: forkpty"); return 1; }
  if (child == 0) exec_claude(argv);

  struct termios raw = saved;
  cfmakeraw(&raw);
  if (tcsetattr(0, TCSAFLUSH, &raw) == 0) raw_set = 1;
  atexit(restore);

  struct sigaction sa = {0};
  sa.sa_handler = on_winch; sigaction(SIGWINCH, &sa, NULL);
  sa.sa_handler = on_fwd;
  sigaction(SIGTERM, &sa, NULL); sigaction(SIGHUP, &sa, NULL);
  sigaction(SIGINT, &sa, NULL); sigaction(SIGQUIT, &sa, NULL);

  char buf[65536];
  int stdin_open = 1;
  for (;;) {
    if (winch) {
      winch = 0;
      if (ioctl(0, TIOCGWINSZ, &ws) == 0) ioctl(master, TIOCSWINSZ, &ws);
    }
    struct pollfd p[2] = {{master, POLLIN, 0}, {0, POLLIN, 0}};
    int n = poll(p, stdin_open ? 2 : 1, -1);
    if (n < 0) { if (errno == EINTR) continue; break; }
    if (p[0].revents & (POLLIN | POLLHUP | POLLERR)) {
      ssize_t r = read(master, buf, sizeof buf);
      if (r <= 0) { if (r < 0 && errno == EINTR) continue; break; }  // EIO: child gone
      write_all(1, buf, r);
      if (log >= 0 && write_all(log, buf, r) < 0) { close(log); log = -1; }
    }
    if (stdin_open && (p[1].revents & (POLLIN | POLLHUP | POLLERR))) {
      ssize_t r = read(0, buf, sizeof buf);
      if (r < 0 && errno == EINTR) continue;
      if (r <= 0) stdin_open = 0; else write_all(master, buf, r);
    }
  }

  int status = 0;
  while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
  restore(); raw_set = 0;
  if (WIFEXITED(status)) return WEXITSTATUS(status);
  if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
  return 1;
}
