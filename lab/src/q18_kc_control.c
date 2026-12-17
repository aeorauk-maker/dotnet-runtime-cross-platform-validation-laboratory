#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <Security/Security.h>

int main(int argc, char** argv)
{
    const char* kcpath = argc > 1 ? argv[1] : getenv("Q18_KEYCHAIN");
    const char* kcpass = argc > 2 ? argv[2] : (getenv("Q18_KC_PASS") ? getenv("Q18_KC_PASS") : "");
    const char* svc = getenv("Q18_KC_SVC");
    const char* acct = getenv("Q18_KC_ACCT");
    if (svc == NULL) svc = "q18svc";
    if (acct == NULL) acct = "q18acct";

    SecKeychainSetUserInteractionAllowed(false);
    SecKeychainRef kc = NULL;
    OSStatus openStatus = SecKeychainOpen(kcpath ? kcpath : "", &kc);
    printf("Q18_CONTROL_KC_OPEN_STATUS=%d\n", (int)openStatus);
    if (openStatus != errSecSuccess || kc == NULL)
        return 0;

    OSStatus unlockStatus = SecKeychainUnlock(kc, (UInt32)strlen(kcpass), kcpass, true);
    printf("Q18_CONTROL_KC_UNLOCK_STATUS=%d\n", (int)unlockStatus);

    UInt32 pwLen = 0;
    void* pwData = NULL;
    SecKeychainItemRef item = NULL;
    OSStatus findStatus = SecKeychainFindGenericPassword(
        kc, (UInt32)strlen(svc), svc, (UInt32)strlen(acct), acct,
        &pwLen, &pwData, &item);
    printf("Q18_CONTROL_KC_FIND_STATUS=%d\n", (int)findStatus);
    if (findStatus == errSecSuccess && pwData != NULL)
    {
        printf("Q18_CONTROL_KC_SECRET=%.*s\n", (int)pwLen, (char*)pwData);
        SecKeychainItemFreeContent(NULL, pwData);
    }
    fflush(stdout);
    return 0;
}
