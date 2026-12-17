#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <Security/Security.h>
#include <Security/SecCode.h>
#include <CoreFoundation/CoreFoundation.h>

static void print_cfstr(CFStringRef s)
{
    char buf[1024];
    if (s != NULL && CFStringGetCString(s, buf, sizeof(buf), kCFStringEncodingUTF8))
        printf("%s", buf);
    else
        printf("(null)");
}

static void print_identity(const char* prefix)
{
    SecCodeRef self = NULL;
    OSStatus st = SecCodeCopySelf(kSecCSDefaultFlags, &self);
    printf("%s_SECCODE_SELF_STATUS=%d\n", prefix, (int)st);
    if (st != errSecSuccess || self == NULL)
        return;

    CFDictionaryRef info = NULL;
    if (SecCodeCopySigningInformation(self, kSecCSSigningInformation, &info) == errSecSuccess && info != NULL)
    {
        CFStringRef ident = (CFStringRef)CFDictionaryGetValue(info, kSecCodeInfoIdentifier);
        if (ident != NULL)
        {
            printf("%s_IDENTIFIER=", prefix);
            print_cfstr(ident);
            printf("\n");
        }
        CFStringRef team = (CFStringRef)CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier);
        if (team != NULL)
        {
            printf("%s_TEAMID=", prefix);
            print_cfstr(team);
            printf("\n");
        }
        CFDataRef unique = (CFDataRef)CFDictionaryGetValue(info, kSecCodeInfoUnique);
        if (unique != NULL)
        {
            const UInt8* p = CFDataGetBytePtr(unique);
            CFIndex n = CFDataGetLength(unique);
            printf("%s_CDHASH=", prefix);
            for (CFIndex i = 0; i < n && i < 20; i++)
                printf("%02x", p[i]);
            printf("\n");
        }
        CFRelease(info);
    }

    OSStatus v = SecCodeCheckValidity(self, kSecCSDefaultFlags, NULL);
    printf("%s_SELF_VALIDITY=%d\n", prefix, (int)v);
    CFRelease(self);
}

static void read_keychain(const char* prefix)
{
    const char* kcpath = getenv("Q18_KEYCHAIN");
    const char* kcpass = getenv("Q18_KC_PASS");
    const char* svc = getenv("Q18_KC_SVC");
    const char* acct = getenv("Q18_KC_ACCT");
    if (svc == NULL) svc = "q18svc";
    if (acct == NULL) acct = "q18acct";
    if (kcpass == NULL) kcpass = "";

    SecKeychainSetUserInteractionAllowed(false);
    SecKeychainRef kc = NULL;
    OSStatus openStatus = SecKeychainOpen(kcpath ? kcpath : "", &kc);
    printf("%s_KC_OPEN_STATUS=%d\n", prefix, (int)openStatus);
    if (openStatus != errSecSuccess || kc == NULL)
        return;

    OSStatus unlockStatus = SecKeychainUnlock(kc, (UInt32)strlen(kcpass), kcpass, true);
    printf("%s_KC_UNLOCK_STATUS=%d\n", prefix, (int)unlockStatus);

    UInt32 pwLen = 0;
    void* pwData = NULL;
    SecKeychainItemRef item = NULL;
    OSStatus findStatus = SecKeychainFindGenericPassword(
        kc, (UInt32)strlen(svc), svc, (UInt32)strlen(acct), acct,
        &pwLen, &pwData, &item);
    printf("%s_KC_FIND_STATUS=%d\n", prefix, (int)findStatus);
    if (findStatus == errSecSuccess && pwData != NULL)
    {
        printf("%s_KC_SECRET=%.*s\n", prefix, (int)pwLen, (char*)pwData);
        SecKeychainItemFreeContent(NULL, pwData);
    }
}

__attribute__((constructor))
static void q18_stock_init(void)
{
    printf("Q18_STOCK_PAYLOAD=1\n");
    printf("Q18_STOCK_PID=%d\n", (int)getpid());
    print_identity("Q18_STOCK");
    read_keychain("Q18_STOCK");
    printf("Q18_STOCK_PEER_READY pid=%d\n", (int)getpid());
    fflush(stdout);
    sleep(15);
    fflush(stdout);
    _exit(0);
}
