/* Test fixture: the second question of sshd-code (SC-359). Asks `Verification code: ` and accepts
 * the code that /etc/pam.d/sshd-code gives as the only argument. */
#include <stdlib.h>
#include <string.h>

#include <security/pam_ext.h>
#include <security/pam_modules.h>

int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    char *answer = NULL;
    int result;

    (void)flags;
    if (argc != 1)
        return PAM_SERVICE_ERR;
    result = pam_prompt(pamh, PAM_PROMPT_ECHO_OFF, &answer, "Verification code: ");
    if (result == PAM_SUCCESS && (!answer || strcmp(answer, argv[0]) != 0))
        result = PAM_AUTH_ERR;
    free(answer);
    return result;
}

int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)pamh, (void)flags, (void)argc, (void)argv;
    return PAM_SUCCESS;
}
