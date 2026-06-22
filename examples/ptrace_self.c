#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>

int main(void) {
  errno = 0;
  long first = ptrace(PTRACE_TRACEME, 0, NULL, NULL);
  if (first == -1) {
    perror("first ptrace(PTRACE_TRACEME)");
    return 1;
  }
  puts("first ptrace(PTRACE_TRACEME) succeeded");
  fflush(stdout);

  errno = 0;
  long second = ptrace(PTRACE_TRACEME, 0, NULL, NULL);
  if (second != -1) {
    fputs("second ptrace(PTRACE_TRACEME) unexpectedly succeeded\n", stderr);
    return 1;
  }
  if (errno != EPERM) {
    fprintf(stderr, "second ptrace(PTRACE_TRACEME) failed with unexpected errno %d: %s\n", errno, strerror(errno));
    return 1;
  }
  puts("second ptrace(PTRACE_TRACEME) failed with EPERM");
  fflush(stdout);

  puts("ptrace behavior matched");
  fflush(stdout);
  return 0;
}
