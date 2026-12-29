.intel_syntax noprefix
.text
.globl __chkstk
__chkstk:
    push ecx
    cmp eax, 4096
    lea ecx, [esp + 8]
    jb .Llast
.Lprobe:
    sub ecx, 4096
    test dword ptr [ecx], ecx
    sub eax, 4096
    cmp eax, 4096
    ja .Lprobe
.Llast:
    sub ecx, eax
    test dword ptr [ecx], ecx

    # MSVC i386 _chkstk allocates the frame itself. Move the return address
    # from the old stack top to the newly allocated stack top, restore ECX,
    # and restore EAX to the original requested allocation size.
    lea eax, [esp + 4]
    mov esp, ecx
    mov ecx, dword ptr [eax - 4]
    push dword ptr [eax]
    sub eax, esp
    ret
