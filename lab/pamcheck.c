/* Inert PAM stack probe for E21 Q26. No credentials are provided.
 * The conversation function always returns PAM_CONV_ERR, so a correct
 * credential check cannot succeed unless the auth stack is emptied/changed.
 */
#include <security/pam_appl.h>
#include <stdio.h>
#include <stdlib.h>

static int converse(int num_msg, const struct pam_message **msg,
                    struct pam_response **resp, void *data)
{
    (void)num_msg;
    (void)msg;
    (void)resp;
    (void)data;
    return PAM_CONV_ERR;
}

int main(int argc, char **argv)
{
    if (argc != 3)
    {
        fprintf(stderr, "usage: pamcheck <service> <user>\n");
        return 2;
    }

    const char *service = argv[1];
    const char *user = argv[2];
    struct pam_conv conv = { .conv = converse, .appdata_ptr = NULL };
    pam_handle_t *pamh = NULL;

    int rc = pam_start(service, user, &conv, &pamh);
    printf("PAM_START service=%s user=%s rc=%d\n", service, user, rc);
    if (rc != PAM_SUCCESS)
        return 1;

    const char *tty = getenv("PAMCHECK_TTY");
    if (tty != NULL && tty[0] != '\0')
    {
        int trc = pam_set_item(pamh, PAM_TTY, tty);
        printf("PAM_SET_TTY tty=%s rc=%d %s\n", tty, trc, pam_strerror(pamh, trc));
    }

    int auth = pam_authenticate(pamh, 0);
    printf("PAM_AUTHENTICATE rc=%d %s\n", auth, pam_strerror(pamh, auth));

    int acct = pam_acct_mgmt(pamh, 0);
    printf("PAM_ACCT_MGMT rc=%d %s\n", acct, pam_strerror(pamh, acct));

    int session = pam_open_session(pamh, 0);
    printf("PAM_OPEN_SESSION rc=%d %s\n", session, pam_strerror(pamh, session));
    if (session == PAM_SUCCESS)
        pam_close_session(pamh, 0);

    pam_end(pamh, PAM_SUCCESS);
    return 0;
}
