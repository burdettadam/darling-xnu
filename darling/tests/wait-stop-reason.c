// Check the default stop reason without requiring a terminal or a tracer.
// Build with cc -Wall -Wextra wait-stop-reason.c -o wait-stop-reason
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

static void stop_in_handler(int sig, siginfo_t* info, void* context)
{
	(void) sig;
	(void) info;
	(void) context;
	// Never return from the handler. If the full mask defers SIGSTOP,
	// the parent will see an exit instead of a stop.
	_exit(kill(getpid(), SIGSTOP) == 0 ? 0 : 5);
}

static void stop_child(int sig, int trigger)
{
	// The parent stays in another group in this session so SIGTSTP isn't
	// discarded as a job-control stop in an orphaned group.
	if (setpgid(0, 0) != 0)
		_exit(2);
	if (trigger || sig == SIGTSTP) {
		struct sigaction action = { .sa_handler = SIG_DFL };
		if (trigger) {
			sig = trigger;
			action.sa_sigaction = stop_in_handler;
			action.sa_flags = SA_SIGINFO | SA_RESTART;
			sigfillset(&action.sa_mask);
		} else {
			sigemptyset(&action.sa_mask);
		}
		sigset_t one;
		sigemptyset(&one);
		sigaddset(&one, sig);
		if (sigaction(sig, &action, NULL) != 0 || sigprocmask(SIG_UNBLOCK, &one, NULL) != 0)
			_exit(3);
	}
	_exit(raise(sig) == 0 ? 0 : 4);
}

static int check_stop(int sig, int trigger)
{
	pid_t child = fork();
	if (child < 0) {
		perror("fork");
		return 1;
	}
	if (child == 0)
		stop_child(sig, trigger);

	// Observe the event twice. Include exits so setup failures are visible.
	siginfo_t info = { 0 };
	int status = 0;
	pid_t result;
	for (int i = 0; i < 500; i++) {
		if (waitid(P_PID, child, &info, WSTOPPED | WEXITED | WNOWAIT | WNOHANG) < 0) {
			perror("waitid");
			goto failed;
		}
		if (info.si_pid == child)
			break;
		usleep(10000);
	}
	if (info.si_pid != child) {
		fprintf(stderr, "signal %d: missing waitid event\n", sig);
		goto failed;
	}
	if (waitpid(child, &status, WUNTRACED | WNOHANG) != child) {
		fprintf(stderr, "signal %d: missing waitpid event\n", sig);
		goto failed;
	}
	if (!WIFSTOPPED(status)) {
		fprintf(stderr, "signal %d, trigger %d: child exited before stop (0x%x)\n", sig, trigger, status);
		return 1;
	}
	if (info.si_signo != SIGCHLD || info.si_code != CLD_STOPPED ||
			info.si_status != sig || WSTOPSIG(status) != sig) {
		fprintf(stderr, "signal %d: waitid code=%d status=%d, waitpid signal=%d\n",
			sig, info.si_code, info.si_status, WSTOPSIG(status));
		goto failed;
	}

	if (kill(child, SIGCONT) != 0) {
		perror("SIGCONT");
		goto failed;
	}
	for (int i = 0; i < 500; i++) {
		result = waitpid(child, &status, WUNTRACED | WNOHANG);
		if (result == child) {
			if (WIFSTOPPED(status))
				break;
			return !(WIFEXITED(status) && WEXITSTATUS(status) == 0);
		}
		if (result < 0 && errno != EINTR) {
			perror("waitpid");
			break;
		}
		usleep(10000);
	}
	fprintf(stderr, "signal %d: failed to exit after SIGCONT\n", sig);
failed:
	// Only signal a child that is still ours and hasn't exited.
	do {
		result = waitpid(child, NULL, WNOHANG);
	} while (result < 0 && errno == EINTR);
	if (result == 0) {
		kill(child, SIGKILL);
		while (waitpid(child, NULL, 0) == -1 && errno == EINTR) {}
	}
	return 1;
}

int main(void)
{
	if (signal(SIGCHLD, SIG_DFL) == SIG_ERR)
		return 1;
	int failed = check_stop(SIGSTOP, 0);
	failed |= check_stop(SIGTSTP, 0);
	failed |= check_stop(SIGSTOP, SIGUSR1);
	failed |= check_stop(SIGSTOP, SIGCHLD);
	failed |= check_stop(SIGSTOP, SIGTSTP);
	failed |= check_stop(SIGSTOP, SIGTTIN);
	failed |= check_stop(SIGSTOP, SIGTTOU);
	if (!failed)
		puts("PASS");
	return failed;
}
