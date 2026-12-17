/*
 * Assay libc observer (LD_PRELOAD).
 * Language-agnostic telemetry for runtimes the language shims do not cover
 * (shell utilities, Bun/Deno, native binaries). Writes with raw syscalls so the
 * logger itself does not recurse through interposed libc functions.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

static __thread int g_busy = 0;

static void write_all(int fd, const char *buf, size_t len) {
  size_t off = 0;
  while (off < len) {
    long n = syscall(SYS_write, fd, buf + off, len - off);
    if (n <= 0) break;
    off += (size_t)n;
  }
}

static void jescape(const char *in, char *out, size_t outsz) {
  size_t o = 0;
  if (!in) in = "";
  for (const unsigned char *p = (const unsigned char *)in; *p && o + 8 < outsz; p++) {
    unsigned char c = *p;
    if (c == '"' || c == '\\') { out[o++] = '\\'; out[o++] = (char)c; }
    else if (c == '\n') { out[o++] = '\\'; out[o++] = 'n'; }
    else if (c == '\r') { out[o++] = '\\'; out[o++] = 'r'; }
    else if (c == '\t') { out[o++] = '\\'; out[o++] = 't'; }
    else if (c < 0x20 || c > 0x7e) { out[o++] = '?'; }
    else out[o++] = (char)c;
  }
  out[o] = '\0';
}

static void emit(const char *fmt, ...) {
  if (g_busy) return;
  const char *path = getenv("ASSAY_EVENT_LOG");
  if (!path || !*path) return;
  g_busy = 1;
  char buf[1536];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(buf, sizeof(buf) - 2, fmt, ap);
  va_end(ap);
  if (n > 0) {
    if (n > (int)sizeof(buf) - 2) n = (int)sizeof(buf) - 2;
    buf[n++] = '\n';
    int fd = (int)syscall(SYS_openat, AT_FDCWD, path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd >= 0) {
      write_all(fd, buf, (size_t)n);
      syscall(SYS_close, fd);
    }
  }
  g_busy = 0;
}

static int sensitive_path(const char *p) {
  if (!p) return 0;
  const char *home = getenv("HOME");
  if (home && *home && strncmp(p, home, strlen(home)) == 0) return 1;
  static const char *needles[] = {
      ".npmrc", ".aws", ".ssh", ".git-credentials", ".netrc", ".docker", ".kube",
      "gcloud", "id_rsa", "id_ed25519", ".bashrc", ".bash_profile", ".profile",
      ".zshrc", ".pypirc", ".env", NULL};
  for (int i = 0; needles[i]; i++) {
    if (strstr(p, needles[i])) return 1;
  }
  return 0;
}

static int noisy_path(const char *p) {
  if (!p) return 1;
  if (p[0] != '/') return 0;
  return strncmp(p, "/usr", 4) == 0 || strncmp(p, "/lib", 4) == 0 || strncmp(p, "/proc", 5) == 0 ||
         strncmp(p, "/dev", 4) == 0 || strncmp(p, "/sys", 4) == 0 || strncmp(p, "/etc/ld", 7) == 0 ||
         strncmp(p, "/opt/assay", 10) == 0;
}

static void log_open(const char *path, int flags) {
  if (!path || noisy_path(path)) return;
  int writing = (flags & (O_WRONLY | O_RDWR | O_CREAT | O_APPEND)) != 0;
  if (writing) {
    char esc[512];
    jescape(path, esc, sizeof(esc));
    emit("{\"src\":\"c\",\"t\":\"fs.write\",\"path\":\"%s\",\"via\":\"libc.open\"}", esc);
  } else if (sensitive_path(path)) {
    char esc[512];
    jescape(path, esc, sizeof(esc));
    emit("{\"src\":\"c\",\"t\":\"fs.read\",\"path\":\"%s\",\"via\":\"libc.open\"}", esc);
  }
}

int open(const char *pathname, int flags, ...) {
  static int (*real)(const char *, int, ...) = NULL;
  if (!real) real = dlsym(RTLD_NEXT, "open");
  mode_t mode = 0;
  if (flags & (O_CREAT | O_TMPFILE)) {
    va_list ap;
    va_start(ap, flags);
    mode = (mode_t)va_arg(ap, int);
    va_end(ap);
  }
  log_open(pathname, flags);
  return real(pathname, flags, mode);
}

int open64(const char *pathname, int flags, ...) {
  static int (*real)(const char *, int, ...) = NULL;
  if (!real) real = dlsym(RTLD_NEXT, "open64");
  mode_t mode = 0;
  if (flags & (O_CREAT | O_TMPFILE)) {
    va_list ap;
    va_start(ap, flags);
    mode = (mode_t)va_arg(ap, int);
    va_end(ap);
  }
  log_open(pathname, flags);
  return real(pathname, flags, mode);
}

int openat(int dirfd, const char *pathname, int flags, ...) {
  static int (*real)(int, const char *, int, ...) = NULL;
  if (!real) real = dlsym(RTLD_NEXT, "openat");
  mode_t mode = 0;
  if (flags & (O_CREAT | O_TMPFILE)) {
    va_list ap;
    va_start(ap, flags);
    mode = (mode_t)va_arg(ap, int);
    va_end(ap);
  }
  log_open(pathname, flags);
  return real(dirfd, pathname, flags, mode);
}

int openat64(int dirfd, const char *pathname, int flags, ...) {
  static int (*real)(int, const char *, int, ...) = NULL;
  if (!real) real = dlsym(RTLD_NEXT, "openat64");
  mode_t mode = 0;
  if (flags & (O_CREAT | O_TMPFILE)) {
    va_list ap;
    va_start(ap, flags);
    mode = (mode_t)va_arg(ap, int);
    va_end(ap);
  }
  log_open(pathname, flags);
  return real(dirfd, pathname, flags, mode);
}

int connect(int fd, const struct sockaddr *addr, socklen_t len) {
  static int (*real)(int, const struct sockaddr *, socklen_t) = NULL;
  if (!real) real = dlsym(RTLD_NEXT, "connect");
  if (addr && addr->sa_family == AF_INET) {
    char ip[64];
    struct sockaddr_in *s = (struct sockaddr_in *)addr;
    if (inet_ntop(AF_INET, &s->sin_addr, ip, sizeof(ip))) {
      emit("{\"src\":\"c\",\"t\":\"connect\",\"host\":\"%s\",\"port\":%d,\"via\":\"libc.connect\"}", ip,
           (int)ntohs(s->sin_port));
    }
  } else if (addr && addr->sa_family == AF_INET6) {
    char ip[96];
    struct sockaddr_in6 *s = (struct sockaddr_in6 *)addr;
    if (inet_ntop(AF_INET6, &s->sin6_addr, ip, sizeof(ip))) {
      emit("{\"src\":\"c\",\"t\":\"connect\",\"host\":\"[%s]\",\"port\":%d,\"via\":\"libc.connect\"}", ip,
           (int)ntohs(s->sin6_port));
    }
  }
  return real(fd, addr, len);
}

int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints,
                struct addrinfo **res) {
  static int (*real)(const char *, const char *, const struct addrinfo *, struct addrinfo **) = NULL;
  if (!real) real = dlsym(RTLD_NEXT, "getaddrinfo");
  if (node) {
    char esc[320];
    jescape(node, esc, sizeof(esc));
    emit("{\"src\":\"c\",\"t\":\"dns\",\"host\":\"%s\",\"via\":\"libc.getaddrinfo\"}", esc);
  }
  return real(node, service, hints, res);
}

struct hostent *gethostbyname(const char *name) {
  static struct hostent *(*real)(const char *) = NULL;
  if (!real) real = dlsym(RTLD_NEXT, "gethostbyname");
  if (name) {
    char esc[320];
    jescape(name, esc, sizeof(esc));
    emit("{\"src\":\"c\",\"t\":\"dns\",\"host\":\"%s\",\"via\":\"libc.gethostbyname\"}", esc);
  }
  return real(name);
}

int execve(const char *pathname, char *const argv[], char *const envp[]) {
  static int (*real)(const char *, char *const[], char *const[]) = NULL;
  if (!real) real = dlsym(RTLD_NEXT, "execve");
  char escp[300];
  jescape(pathname, escp, sizeof(escp));
  char args[700];
  size_t o = 0;
  args[0] = '\0';
  if (argv) {
    for (int i = 0; argv[i] && i < 8 && o < sizeof(args) - 340; i++) {
      if (i) args[o++] = ' ';
      char tmp[260];
      jescape(argv[i], tmp, sizeof(tmp));
      size_t l = strlen(tmp);
      if (o + l >= sizeof(args) - 1) break;
      memcpy(args + o, tmp, l);
      o += l;
    }
    args[o] = '\0';
  }
  emit("{\"src\":\"c\",\"t\":\"spawn\",\"cmd\":\"%s\",\"args\":[\"%s\"],\"via\":\"libc.execve\"}", escp, args);
  return real(pathname, argv, envp);
}
