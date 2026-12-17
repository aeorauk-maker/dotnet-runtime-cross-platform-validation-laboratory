#include <stdio.h>
#include <stdlib.h>
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>

int main(int argc, char** argv)
{
    if (argc < 3)
    {
        fprintf(stderr, "usage: %s pid requirement\n", argv[0]);
        return 64;
    }
    int pid = atoi(argv[1]);
    const char* reqstr = argv[2];

    CFMutableDictionaryRef attrs = CFDictionaryCreateMutable(
        NULL, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFNumberRef pidref = CFNumberCreate(NULL, kCFNumberIntType, &pid);
    CFDictionaryAddValue(attrs, kSecGuestAttributePid, pidref);
    CFRelease(pidref);

    SecCodeRef code = NULL;
    OSStatus cg = SecCodeCopyGuestWithAttributes(NULL, attrs, kSecCSDefaultFlags, &code);
    CFRelease(attrs);
    printf("Q18_PEER_COPY_STATUS=%d\n", (int)cg);
    if (cg != errSecSuccess || code == NULL)
        return 1;

    CFStringRef reqcf = CFStringCreateWithCString(NULL, reqstr, kCFStringEncodingUTF8);
    SecRequirementRef sreq = NULL;
    OSStatus rs = SecRequirementCreateWithString(reqcf, kSecCSDefaultFlags, &sreq);
    CFRelease(reqcf);
    printf("Q18_PEER_REQ_PARSE_STATUS=%d\n", (int)rs);
    if (rs != errSecSuccess || sreq == NULL)
        return 1;

    OSStatus vs = SecCodeCheckValidity(code, kSecCSDefaultFlags, sreq);
    printf("Q18_PEER_CHECK_STATUS=%d\n", (int)vs);
    printf("Q18_PEER_REQ=%s\n", reqstr);

    CFRelease(sreq);
    CFRelease(code);
    return vs == errSecSuccess ? 0 : 2;
}
