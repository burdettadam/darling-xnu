// sigpending() stores the set of signals that are blocked and pending for the caller (POSIX sigpending,
// sigpending(2)). It reports no errors and accepts a NULL set. A blocked signal sent to the process
// stays pending, other blocked signals do not show up, and once the signal is unblocked its handler runs and
// the pending set is empty again.
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#define CHECK(x)                                                               \
  do {                                                                         \
    if (!(x)) {                                                                \
      fprintf(stderr, "line %d: %s errno=%d\n", __LINE__, #x, errno);          \
      return 1;                                                                \
    }                                                                          \
  } while (0)

static volatile sig_atomic_t received, runs;

static void on_signal(int sig) {
  received = sig;
  runs++;
}

static int check_pending(int signo) {
  received = runs = 0;
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = on_signal;
  sigemptyset(&sa.sa_mask);
  CHECK(sigaction(signo, &sa, NULL) == 0);

  sigset_t block, pending, saved;
  sigemptyset(&block);
  sigaddset(&block, signo);
  sigaddset(&block, SIGUSR2);
  sigaddset(&block, SIGKILL);
  sigaddset(&block, SIGSTOP);
  CHECK(sigprocmask(SIG_BLOCK, &block, &saved) == 0);
  sigset_t current;
  CHECK(sigprocmask(SIG_BLOCK, NULL, &current) == 0);
  CHECK(sigismember(&current, signo) && sigismember(&current, SIGUSR2));
  CHECK(!sigismember(&current, SIGKILL) && !sigismember(&current, SIGSTOP));

  sigfillset(&pending);
  CHECK(sigpending(&pending) == 0);
  CHECK(!sigismember(&pending, signo));
  CHECK(!sigismember(&pending, SIGUSR2));

  CHECK(kill(getpid(), signo) == 0);
  CHECK(runs == 0);

  sigemptyset(&pending);
  CHECK(sigpending(&pending) == 0);
  CHECK(sigismember(&pending, signo));
  CHECK(!sigismember(&pending, SIGUSR2));

  sigset_t one;
  sigemptyset(&one);
  sigaddset(&one, signo);
  sigset_t previous;
  CHECK(sigprocmask(SIG_UNBLOCK, &one, &previous) == 0);
  CHECK(sigismember(&previous, signo) && sigismember(&previous, SIGUSR2));
  CHECK(!sigismember(&previous, SIGKILL) && !sigismember(&previous, SIGSTOP));
  CHECK(runs == 1 && received == signo);

  sigfillset(&pending);
  CHECK(sigpending(&pending) == 0);
  CHECK(!sigismember(&pending, signo));
  CHECK(!sigismember(&pending, SIGUSR2));

  // Preserve any other signals that were blocked on entry.
  sigaddset(&current, SIGKILL);
  sigaddset(&current, SIGSTOP);
  CHECK(sigprocmask(SIG_SETMASK, &current, &previous) == 0);
  CHECK(!sigismember(&previous, signo) && sigismember(&previous, SIGUSR2));
  CHECK(sigprocmask(SIG_SETMASK, &saved, &previous) == 0);
  CHECK(sigismember(&previous, signo) && sigismember(&previous, SIGUSR2));
  CHECK(!sigismember(&previous, SIGKILL) && !sigismember(&previous, SIGSTOP));
  return 0;
}

int main(void) {
  CHECK(check_pending(SIGUSR1) == 0);
#ifdef SIGINFO
  CHECK(check_pending(SIGINFO) == 0);
#endif
  CHECK(sigpending(NULL) == 0);

  printf("OK\n");
  return 0;
}
