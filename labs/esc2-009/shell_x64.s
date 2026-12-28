.intel_syntax noprefix
.text
.global _start
_start:
    lea rdi, [rip + path]
    mov esi, 0x241
    mov edx, 0x1A4
    mov eax, 2
    syscall
    mov r8, rax
    lea rsi, [rip + msg]
    mov edx, 38
    mov rdi, r8
    mov eax, 1
    syscall
    mov rdi, r8
    mov eax, 3
    syscall
    xor eax, eax
    ret
path:
    .asciz "/root/esc2-009-shellcode-proof"
msg:
    .ascii "ATTACKER-NATIVE-X64-SHELLCODE-ESC2-009"
