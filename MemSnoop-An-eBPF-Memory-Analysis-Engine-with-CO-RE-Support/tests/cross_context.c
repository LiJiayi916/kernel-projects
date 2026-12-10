// Controlled workload: pipe objects allocated by the parent are released by a child.
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>
#define PIPES 128
static volatile sig_atomic_t go;
static void start(int sig) { (void)sig; go = 1; }
int main(void)
{
    int pipes[PIPES][2];
    signal(SIGUSR1, start);
    printf("%d\n", getpid()); fflush(stdout);
    while (!go) pause();
    for (int i = 0; i < PIPES; i++) if (pipe(pipes[i])) return 2;
    pid_t child = fork();
    if (child < 0) return 3;
    if (!child) {
        if (prctl(PR_SET_NAME, "memsnoop-child", 0, 0, 0)) _exit(4);
        printf("child=%d\n", getpid()); fflush(stdout);
        sleep(1);
        for (int i = 0; i < PIPES; i++) { close(pipes[i][0]); close(pipes[i][1]); }
        _exit(0);
    }
    for (int i = 0; i < PIPES; i++) { close(pipes[i][0]); close(pipes[i][1]); }
    int status;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 5;
    sleep(1);
    return 0;
}
