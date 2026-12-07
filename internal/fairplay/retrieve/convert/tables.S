/* tables.S — embed the FairPlay white-box constant tables byte-for-byte.
 *
 * These are reverse-engineered constants (DESIGN.md section 5): they must match
 * FairPlay bit-for-bit, so we embed the original .bin blobs verbatim with
 * .incbin rather than transcribing them. Start/end labels let version.c compute
 * each length at link time. The .bin files sit next to this file; the Makefile
 * also passes `-I` at this directory for the assembler's include search.
 */
    .section __TEXT,__const
    .p2align 4
    .globl _static_key_table
_static_key_table:
    .incbin "static-key-table.bin"
    .globl _static_key_table_end
_static_key_table_end:

    .p2align 4
    .globl _core4_word_table
_core4_word_table:
    .incbin "core4-word-table.bin"
    .globl _core4_word_table_end
_core4_word_table_end:
