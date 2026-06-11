.syntax unified
    .cpu cortex-m0plus
    .thumb

    .section .text
    .global _start

_start:
    .word 0x20004000        @ SP
    .word reset_handler + 1 @ PC (Reset Vector)

    .thumb_func
reset_handler:
    bl elmo_main            
    bkpt #0                 