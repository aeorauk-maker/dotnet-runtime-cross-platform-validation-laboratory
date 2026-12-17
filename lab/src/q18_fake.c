#include <stdio.h>
#include <unistd.h>

int main(void)
{
    printf("Q18_FAKE_PID=%d\n", (int)getpid());
    fflush(stdout);
    sleep(10);
    printf("Q18_FAKE_DONE\n");
    fflush(stdout);
    return 0;
}
