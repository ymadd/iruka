@ P-256 point multiplication and ECDSA signing. Small size comes first.
@
@ A tiny machine (p256_run) only executes "r[out] = r[a] ? r[b] (mod m)" on a table of sixteen 256-bit numbers.
@ The formulas are stored as tables of its instructions.
@
@ - Products are Montgomery products (a b 2^-256). (x λ : y λ : λ) is the same point for any λ, so inputs are not converted.
@ - Point addition uses only a formula that is also right for the point at infinity and for doubling
@   (Renes-Costello-Batina, eprint 2015/1060, simplified with a = -3).
@ - The key k becomes e = (k - 1) / 2 + 2^255 (mod n). Each of the 256 bits of e always doubles, then adds P or -P.
@   The sum is (2 e - 2^256 + 1) P = k P. Adding 0 in some rounds would fill the computation with zeros,
@   and the power consumption would reveal the key bits.
@ - Branches and memory addresses depend only on the instruction tables and digit numbers, never on values.
@
@ See p256.rs for how to call these functions, and tests/p256.py for the tests.

    .macro p256op kind, out, a, b, last=0
    .hword \last << 15 | \kind << 13 | \a << 9 | \b << 5 | \out << 1
    .endm
    .macro mul_ out, a, b, last=0
    p256op 0, \out, \a, \b, \last
    .endm
    .macro sub_ out, a, b, last=0
    p256op 2, \out, \a, \b, \last
    .endm
    .macro add_ out, a, b, last=0
    p256op 3, \out, \a, \b, \last
    .endm

    .pushsection .text.p256, "ax", %progbits
    .balign 4
    .global p256_reset, p256_multiply, p256_step, p256_sign, p256_is_scalar, p256_reverse, p256_run, p256_p, p256_n
    .thumb_func
p256_reset:
    movs r1, #0
    movs r2, #16*8
1:  stmia r0!, {r1}
    subs r2, #1
    bne 1b
    subs r0, #4*32
    adr r3, .Lconstants
    movs r2, #3*8
2:  ldmia r3!, {r1}
    stmia r0!, {r1}
    subs r2, #1
    bne 2b
    movs r1, #1
    str r1, [r0]
    bx lr

    .thumb_func
p256_reverse:
    movs r2, #31
1:  ldrb r3, [r0, r2]
    strb r3, [r1], #1
    subs r2, #1
    bpl 1b
    bx lr

    .thumb_func
p256_is_scalar:             @ subtracting n from 0 borrows if below n. r3 checks for nonzero
    push {r4, r5}
    adr r1, .Ln
    movs r2, #0
    movs r3, #0
    cmp r0, r0              @ no borrow
1:  ldr r4, [r0, r2]
    ldr r5, [r1, r2]
    orrs r3, r4
    sbcs r4, r5
    add r2, r2, #4
    teq r2, #32
    bne 1b
    sbcs r0, r0
    ands r0, r3
    it ne
    movne r0, #1
    pop {r4, r5}
    bx lr

    .thumb_func
p256_multiply:
    push {r4, r5, r6, lr}
    mov r6, r0
    adr r1, .Lcheck
    bl .Lmod_p
    add r1, r6, #7*32
    movs r2, #24
    movs r0, #0
1:  ldmia r1!, {r3}
    orrs r0, r3
    subs r2, #1
    bne 1b
    cbnz r0, 3f
    mov r3, #0x80000000     @ r4 = 2^255
    str r3, [r6, #4*32+28]
    mov r0, r6
    adr r1, .Lrecode
    adr.w r2, .Ln
    bl .Lrun
    movs r4, #255
p256_step:                  @ named so that tests can find where each bit starts
2:  adr r1, .Ldouble
    bl .Lmod_p
    adr r1, .Laddend
    bl .Lmod_p
    lsrs r0, r4, #5         @ if bit r4 of e is 1, turn -y back into y
    add r0, r6, r0, lsl #2
    ldr r0, [r0, #6*32]
    rors r0, r4
    sbfx r0, r0, #0, #1
    add r1, r6, #14*32
    add r2, r6, #4*32
    movs r3, #8
1:  ldr r5, [r1], #4
    ldr r12, [r2]
    eor r5, r5, r12
    ands r5, r0
    eor r5, r5, r12
    stmia r2!, {r5}
    subs r3, #1
    bne 1b
    adr.w r1, .Ladd
    bl .Lmod_p
    subs r4, #1
    bpl 2b
    adr r1, .Laffine
    bl .Lmod_p
    movs r0, #0
3:  clz r0, r0              @ 1 if 0, otherwise 0
    lsrs r0, r0, #5
    pop {r4, r5, r6, pc}

    .thumb_func
p256_sign:
    adr r1, .Lsign
    adr r2, .Ln
    b .Lrun

.Lmod_p:
    mov r0, r6
    adr r2, .Lp
    @ Runs the instruction table r1 up to the end mark. r0 = Registers, r2 = modulus.
    @ For the last instruction, returns all ones if the value before reduction was below the modulus, otherwise 0
    .thumb_func
p256_run:
.Lrun:
    push {r0-r2, r4-r11, lr}
    sub sp, #36             @ sp[0] is a discarded word, sp[1..9] is t
    mov r11, r1
.Lnext:                     @ r0 = result, r1 = a, r2 = b, r3 = modulus, r12 = the 2^256 digit
    ldrh r4, [r11], #2
    str r4, [sp, #40]
    ldr r5, [sp, #36]
    ldr r3, [sp, #44]
    mov r2, #0x1e0
    and r0, r2, r4, lsl #4
    and r1, r2, r4, lsr #4
    ands r2, r4
    add r0, r5
    add r1, r5
    add r2, r5
    mov r12, #0
    lsls r4, r4, #18
    bcc .Lmultiply
    bpl .Lsubtract
    push {r0, r1}         @ addition: a - (m - b). m - b never borrows
    add r0, sp, #8
    mov r1, r3
    bl .Ldifference
    subs r3, #32
    pop {r0, r1}
    mov r2, sp
.Lsubtract:
    bl .Ldifference
.Ldone:
    ldr r4, [sp, #40]
    lsls r4, r4, #17
    bcc .Lnext
    mov r0, r12
    add sp, #48
    pop {r4-r11, pc}

.Ldifference:               @ r0[..] = r1[..] - r2[..]. If it borrows, add r3[..] back
    add r5, r0, #32
    cmp r0, r0              @ no borrow
1:  ldmia r1!, {r6}
    ldmia r2!, {r7}
    sbcs r6, r7
    stmia r0!, {r6}
    teq r0, r5
    bne 1b
    sbc r12, r12, #0
    subs r0, #32
    adds r6, #0             @ no carry
2:  ldr r6, [r0]
    ldmia r3!, {r7}
    and r7, r7, r12
    adcs r6, r7
    stmia r0!, {r6}
    teq r0, r5
    bne 2b
    bx lr

.Lmultiply:                 @ t = (t + a[i] b + q m) / 2^32, 8 times. Finally tries t - m
    bmi .Linvert
    mov r4, sp
    movs r5, #9
    movs r6, #0
1:  stmia r4!, {r6}
    subs r5, #1
    bne 1b
    mov r12, #0x01000000    @ a mark pushed out of the top after 8 rows. The lowest bit is the 2^256 digit
2:  mov r4, sp
    ldr r10, [r1], #4
    movs r5, #0
    mov r8, r5
    mov r9, r5
3:  ldr r6, [r2, r5]
    ldr r7, [r4, #4]
    umaal r7, r8, r10, r6
    cbnz r5, 4f
    ldr r6, [r3, #32]
    mul lr, r7, r6
4:  ldr r6, [r3, r5]
    umaal r7, r9, lr, r6
    stmia r4!, {r7}
    adds r5, #4
    cmp r5, #32
    bne 3b
    lsrs r6, r12, #1
    adcs r7, r8, r9
    str r7, [r4]
    adcs r12, r12, r12
    bcc 2b
    and r12, r12, #1
    add r1, sp, #4
    mov r2, r3
    b .Lsubtract

.Linvert:                   @ r2 = r2^(m-2). r3 is a copy of r2. The exponent is public
    movs r4, #254
1:  adr r1, .Lpower
    ldr r0, [sp, #36]
    ldr r2, [sp, #44]
    lsrs r5, r4, #5
    ldr r5, [r2, r5, lsl #2]
    cmp r4, #32
    it lo
    sublo r5, #2
    rors r5, r4
    lsls r5, r5, #31
    it pl
    addpl r1, #4
    bl .Lrun
    subs r4, #1
    bpl 1b
    b .Ldone

    .balign 4
.Lpower:
    mul_ 2, 2, 2
    mul_ 2, 2, 3, 1
    mul_ 2, 2, 2, 1

    .balign 4
.Lcheck:                    @ if the point (r13, r14) is valid, r7..r9 all become 0
    sub_ 6, 6, 6
    add_ 0, 6, 6            @ the accumulator starts as the point at infinity (0 : 1 : 0)
    add_ 1, 15, 6
    add_ 2, 6, 6
    add_ 4, 6, 6
    add_ 7, 13, 6
    sub_ 7, 13, 7           @ p remains if x is not below p
    add_ 8, 14, 6
    sub_ 8, 14, 8
    mul_ 9, 13, 13
    mul_ 10, 15, 15
    sub_ 9, 9, 10
    sub_ 9, 9, 10
    sub_ 9, 9, 10
    mul_ 9, 13, 9           @ x^3 - 3 x
    mul_ 10, 12, 10
    mul_ 11, 14, 14
    sub_ 10, 10, 11
    mul_ 10, 10, 15         @ b - y^2
    add_ 9, 9, 10, 1

    .balign 4
.Lrecode:                   @ r6 = e. r3 = k, r4 = 2^255. A Montgomery product with 2^255 divides by 2
    sub_ 6, 3, 15
    mul_ 6, 6, 4
    add_ 6, 6, 4, 1

    .balign 4
.Laddend:                   @ (r3 : r4 : r5) = -P = (x : -y : 1)
    sub_ 7, 7, 7
    add_ 3, 13, 7
    sub_ 4, 7, 14
    add_ 5, 15, 7, 1

    .balign 4
.Ldouble:
    sub_ 7, 7, 7
    add_ 3, 0, 7
    add_ 4, 1, 7
    add_ 5, 2, 7
.Ladd:                      @ (r0 : r1 : r2) += (r3 : r4 : r5). Also copies r2 to r3
    mul_ 7, 0, 3            @ A = X1 X2
    mul_ 8, 2, 5            @ C = Z1 Z2
    mul_ 9, 0, 5
    mul_ 10, 3, 2
    add_ 9, 9, 10           @ F = X1 Z2 + X2 Z1
    mul_ 10, 0, 4
    mul_ 11, 3, 1
    add_ 10, 10, 11         @ D = X1 Y2 + X2 Y1
    mul_ 0, 1, 5
    mul_ 3, 4, 2
    add_ 0, 0, 3            @ E = Y1 Z2 + Y2 Z1
    mul_ 1, 1, 4            @ B = Y1 Y2
    mul_ 2, 12, 8
    sub_ 2, 9, 2
    add_ 3, 2, 2
    add_ 2, 3, 2            @ U = 3 (F - b C)
    add_ 3, 1, 2            @ S = B + U
    sub_ 4, 1, 2            @ T = B - U
    mul_ 9, 12, 9
    sub_ 9, 9, 7
    sub_ 9, 9, 8
    sub_ 9, 9, 8
    sub_ 9, 9, 8
    add_ 5, 9, 9
    add_ 9, 5, 9            @ V = 3 (b F - A - 3 C)
    sub_ 7, 7, 8
    add_ 5, 7, 7
    add_ 7, 5, 7            @ W = 3 (A - C)
    mul_ 1, 7, 9
    mul_ 5, 3, 4
    add_ 1, 1, 5            @ Y3 = W V + S T
    mul_ 5, 0, 9
    mul_ 8, 0, 4
    mul_ 0, 10, 3
    sub_ 0, 0, 5            @ X3 = D S - E V
    mul_ 5, 10, 7
    add_ 2, 8, 5            @ Z3 = E T + D W
    add_ 3, 8, 5, 1

    .balign 4
.Laffine:
    p256op 1, 0, 0, 0
    mul_ 2, 2, 15
    mul_ 0, 0, 2
    mul_ 1, 1, 2, 1

    .balign 4
.Lsign:
    sub_ 6, 6, 6
    add_ 3, 2, 6
    p256op 1, 0, 0, 0
    mul_ 5, 5, 15
    mul_ 4, 0, 4
    add_ 4, 4, 5
    mul_ 1, 2, 4            @ s = (hash + x private key) / k
    add_ 0, 0, 6            @ r = x mod n
    mul_ 4, 0, 1
    sub_ 4, 6, 4, 1         @ borrows if r s is not 0

    .balign 4
p256_p:
.Lp:                        @ the field order, and -p^-1 mod 2^32
    .word 0xffffffff, 0xffffffff, 0xffffffff, 0, 0, 0, 1, 0xffffffff, 1
p256_n:
.Ln:                        @ the group order, and -n^-1 mod 2^32
    .word 0xfc632551, 0xf3b9cac2, 0xa7179e84, 0xbce6faad, 0xffffffff, 0xffffffff, 0, 0xffffffff, 0xee00bc4f
.Lconstants:                @ b 2^256 mod p, and x and y of the base point
    .word 0x29c4bddf, 0xd89cdf62, 0x78843090, 0xacf005cd, 0xf7212ed6, 0xe5a220ab, 0x04874834, 0xdc30061d
    .word 0xd898c296, 0xf4a13945, 0x2deb33a0, 0x77037d81, 0x63a440f2, 0xf8bce6e5, 0xe12c4247, 0x6b17d1f2
    .word 0x37bf51f5, 0xcbb64068, 0x6b315ece, 0x2bce3357, 0x7c0f9e16, 0x8ee7eb4a, 0xfe1a7f9b, 0x4fe342e2
    .popsection
