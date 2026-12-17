#include <stdio.h>
#include <unistd.h>

const char* probe_ver(void)
{
    printf("Q18_PEER_PAYLOAD_RUNNING pid=%d\n", (int)getpid());
    fflush(stdout);
    sleep(10);
    printf("Q18_PEER_PAYLOAD_DONE\n");
    fflush(stdout);
    return "ATTACKER_LIB";
}
