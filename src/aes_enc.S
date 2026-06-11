@ aes_enc.S — AES-128 encrypt, ARMv6-M (Cortex-M0+)

    .section .text
    .align  2

@ ═══════════════════════════════════════════════════════════════
@ aes128_encrypt
@ ═══════════════════════════════════════════════════════════════
    .thumb_func
    .globl  aes128_encrypt
aes128_encrypt:
    push    {r4, r5, r6, r7, lr}
    
    @ Sauvegarder les callee-saved r8/r9 en utilisant r4/r5 comme ponts
    mov     r4, r8
    mov     r5, r9
    push    {r4, r5}

    @ Initialisation : r8 = out, r9 = rk
    mov     r8, r0          
    mov     r9, r2          
    @ r1 contient déjà le pointeur 'in', intact pour la suite

    @ Charger l'état initial
    bl      load_be32x4

    @ AddRoundKey initial (round 0)
    mov     r2, r9
    bl      add_round_key
    mov     r9, r2

    @ 9 rounds complets — compteur sur la pile
    movs    r0, #9
    push    {r0}

.Lround_loop:
    bl      sub_shift_mix
    mov     r2, r9
    bl      add_round_key
    mov     r9, r2
    ldr     r0, [sp, #0]
    sub     r0, r0, #1
    str     r0, [sp, #0]
    bne     .Lround_loop

    add     sp, sp, #4          @ dépiler le compteur

    @ Round final (sans MixColumns)
    bl      sub_shift_only
    mov     r2, r9
    bl      add_round_key

    @ Écrire le ciphertext de sortie
    mov     r0, r8
    bl      store_be32x4

    @ Épilogue (Restauration stricte)
    pop     {r4, r5}
    mov     r8, r4
    mov     r9, r5
    pop     {r4, r5, r6, r7, pc}

@ ═══════════════════════════════════════════════════════════════
@ load_be32x4 : charge [r1..r1+15] en big-endian dans r4-r7
@ ═══════════════════════════════════════════════════════════════
    .thumb_func
load_be32x4:
    ldr     r4, [r1, #0]
    ldr     r5, [r1, #4]
    ldr     r6, [r1, #8]
    ldr     r7, [r1, #12]
    rev     r4, r4
    rev     r5, r5
    rev     r6, r6
    rev     r7, r7
    bx      lr

@ ═══════════════════════════════════════════════════════════════
@ store_be32x4 : écrit r4-r7 en big-endian vers [r0..r0+15]
@ ═══════════════════════════════════════════════════════════════
    .thumb_func
store_be32x4:
    rev     r4, r4
    rev     r5, r5
    rev     r6, r6
    rev     r7, r7
    str     r4, [r0, #0]
    str     r5, [r0, #4]
    str     r6, [r0, #8]
    str     r7, [r0, #12]
    bx      lr

@ ═══════════════════════════════════════════════════════════════
@ add_round_key : r4-r7 ^= rk[r2..r2+15], avance r2 de 16
@ ═══════════════════════════════════════════════════════════════
    .thumb_func
add_round_key:
    ldr     r3, [r2, #0]
    eor     r4, r4, r3
    ldr     r3, [r2, #4]
    eor     r5, r5, r3
    ldr     r3, [r2, #8]
    eor     r6, r6, r3
    ldr     r3, [r2, #12]
    eor     r7, r7, r3
    add     r2, r2, #16
    bx      lr

@ ═══════════════════════════════════════════════════════════════
@ sub_shift_only : SubBytes + ShiftRows (round final)
@ ═══════════════════════════════════════════════════════════════
    .thumb_func
sub_shift_only:
    push    {lr}                @ Seulement lr, on garde r4-r7 modifiables
    sub     sp, sp, #16         @ zone résultat [sp+0..sp+12]

    ldr     r2, =aes_sbox

    @ ── Nouveau s0 = SubBytes(ShiftRows col 0) ──────────────────
    lsr     r0, r4, #24
    ldrb    r0, [r2, r0]
    lsl     r0, r0, #24
    lsr     r1, r5, #16
    uxtb    r1, r1
    ldrb    r1, [r2, r1]
    lsl     r1, r1, #16
    orr     r0, r0, r1
    lsr     r1, r6, #8
    uxtb    r1, r1
    ldrb    r1, [r2, r1]
    lsl     r1, r1, #8
    orr     r0, r0, r1
    uxtb    r1, r7
    ldrb    r1, [r2, r1]
    orr     r0, r0, r1
    str     r0, [sp, #0]        

    @ ── Nouveau s1 ───────────────────────────────────────────────
    lsr     r0, r5, #24
    ldrb    r0, [r2, r0]
    lsl     r0, r0, #24
    lsr     r1, r6, #16
    uxtb    r1, r1
    ldrb    r1, [r2, r1]
    lsl     r1, r1, #16
    orr     r0, r0, r1
    lsr     r1, r7, #8
    uxtb    r1, r1
    ldrb    r1, [r2, r1]
    lsl     r1, r1, #8
    orr     r0, r0, r1
    uxtb    r1, r4
    ldrb    r1, [r2, r1]
    orr     r0, r0, r1
    str     r0, [sp, #4]        

    @ ── Nouveau s2 ───────────────────────────────────────────────
    lsr     r0, r6, #24
    ldrb    r0, [r2, r0]
    lsl     r0, r0, #24
    lsr     r1, r7, #16
    uxtb    r1, r1
    ldrb    r1, [r2, r1]
    lsl     r1, r1, #16
    orr     r0, r0, r1
    lsr     r1, r4, #8
    uxtb    r1, r1
    ldrb    r1, [r2, r1]
    lsl     r1, r1, #8
    orr     r0, r0, r1
    uxtb    r1, r5
    ldrb    r1, [r2, r1]
    orr     r0, r0, r1
    str     r0, [sp, #8]        

    @ ── Nouveau s3 ───────────────────────────────────────────────
    lsr     r0, r7, #24
    ldrb    r0, [r2, r0]
    lsl     r0, r0, #24
    lsr     r1, r4, #16
    uxtb    r1, r1
    ldrb    r1, [r2, r1]
    lsl     r1, r1, #16
    orr     r0, r0, r1
    lsr     r1, r5, #8
    uxtb    r1, r1
    ldrb    r1, [r2, r1]
    lsl     r1, r1, #8
    orr     r0, r0, r1
    uxtb    r1, r6
    ldrb    r1, [r2, r1]
    orr     r0, r0, r1
    str     r0, [sp, #12]       

    @ Charger les résultats dans r4-r7
    ldr     r4, [sp, #0]
    ldr     r5, [sp, #4]
    ldr     r6, [sp, #8]
    ldr     r7, [sp, #12]

    add     sp, sp, #16
    pop     {pc}                @ Fin sans écraser r4-r7

@ ═══════════════════════════════════════════════════════════════
@ sub_shift_mix : SubBytes + ShiftRows + MixColumns
@ ═══════════════════════════════════════════════════════════════
    .thumb_func
sub_shift_mix:
    push    {lr}                @ Seulement lr

    bl      sub_shift_only

    movs    r0, r4
    bl      mix_one_col
    movs    r4, r0

    movs    r0, r5
    bl      mix_one_col
    movs    r5, r0

    movs    r0, r6
    bl      mix_one_col
    movs    r6, r0

    movs    r0, r7
    bl      mix_one_col
    movs    r7, r0

    pop     {pc}                @ Fin sans écraser r4-r7

@ ═══════════════════════════════════════════════════════════════
@ Macro m_xtime : multiplication par 2 en ligne (inline)
@ Remplace l'ancien appel de fonction pour économiser les sauts
@ ═══════════════════════════════════════════════════════════════
    .macro m_xtime reg, tmp
    movs    \tmp, \reg          @ Sauvegarde la valeur d'origine
    lsr     \tmp, \tmp, #7      @ Isole le bit 7 dans tmp
    lsl     \reg, \reg, #1      @ Multiplie reg par 2
    uxtb    \reg, \reg          @ Garde uniquement 8 bits
    cmp     \tmp, #0            @ Vérifie si le bit 7 était à 1
    beq     .L_xt_done_\@       @ S'il était à 0, on a fini
    movs    \tmp, #0x1b
    eor     \reg, \reg, \tmp    @ Sinon on XOR avec le polynôme AES
.L_xt_done_\@:
    .endm

@ ═══════════════════════════════════════════════════════════════
@ mix_one_col : MixColumns sur un mot 32 bits (Version Macro)
@ ═══════════════════════════════════════════════════════════════
    .thumb_func
mix_one_col:
    push    {r4, r5, r6, r7, lr}
    add     sp, sp, #-24

    @ Extraire les 4 octets depuis r0
    lsr     r1, r0, #24
    uxtb    r1, r1              @ a3
    lsr     r2, r0, #16
    uxtb    r2, r2              @ a2
    lsr     r3, r0, #8
    uxtb    r3, r3              @ a1
    uxtb    r4, r0              @ a0

    @ tmp = a3^a2^a1^a0
    movs    r5, r1
    eor     r5, r5, r2
    eor     r5, r5, r3
    eor     r5, r5, r4

    @ Stocker sur pile
    str     r5, [sp, #0]
    str     r1, [sp, #4]
    str     r2, [sp, #8]
    str     r3, [sp, #12]
    str     r4, [sp, #16]

    @ ── na3 = xtime(a3^a2) ^ a3 ^ tmp ──────────────────────────
    movs    r0, r1
    eor     r0, r0, r2          @ a3^a2
    m_xtime r0, r2              @ <-- Appel de la Macro inline !
    ldr     r1, [sp, #4]        @ a3
    ldr     r5, [sp, #0]        @ tmp
    eor     r0, r0, r1
    eor     r0, r0, r5
    uxtb    r0, r0
    lsl     r0, r0, #24
    str     r0, [sp, #20]       @ résultat : na3<<24

    @ ── na2 = xtime(a2^a1) ^ a2 ^ tmp ──────────────────────────
    ldr     r1, [sp, #8]        @ a2
    ldr     r2, [sp, #12]       @ a1
    movs    r0, r1
    eor     r0, r0, r2          @ a2^a1
    m_xtime r0, r2              @ <-- Appel de la Macro inline !
    ldr     r1, [sp, #8]        @ a2
    ldr     r5, [sp, #0]        @ tmp
    eor     r0, r0, r1
    eor     r0, r0, r5
    uxtb    r0, r0
    lsl     r0, r0, #16
    ldr     r1, [sp, #20]
    orr     r0, r0, r1
    str     r0, [sp, #20]       @ résultat : |na2<<16

    @ ── na1 = xtime(a1^a0) ^ a1 ^ tmp ──────────────────────────
    ldr     r1, [sp, #12]       @ a1
    ldr     r2, [sp, #16]       @ a0
    movs    r0, r1
    eor     r0, r0, r2          @ a1^a0
    m_xtime r0, r2              @ <-- Appel de la Macro inline !
    ldr     r1, [sp, #12]       @ a1
    ldr     r5, [sp, #0]        @ tmp
    eor     r0, r0, r1
    eor     r0, r0, r5
    uxtb    r0, r0
    lsl     r0, r0, #8
    ldr     r1, [sp, #20]
    orr     r0, r0, r1
    str     r0, [sp, #20]       @ résultat : |na1<<8

    @ ── na0 = xtime(a0^a3) ^ a0 ^ tmp ──────────────────────────
    ldr     r1, [sp, #16]       @ a0
    ldr     r2, [sp, #4]        @ a3
    movs    r0, r1
    eor     r0, r0, r2          @ a0^a3
    m_xtime r0, r2              @ <-- Appel de la Macro inline !
    ldr     r1, [sp, #16]       @ a0
    ldr     r5, [sp, #0]        @ tmp
    eor     r0, r0, r1
    eor     r0, r0, r5
    uxtb    r0, r0              @ na0 (octet bas)
    ldr     r1, [sp, #20]
    orr     r0, r0, r1          @ résultat final

    add     sp, sp, #24
    pop     {r4, r5, r6, r7, pc}