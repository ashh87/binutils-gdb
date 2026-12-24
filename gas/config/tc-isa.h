/* Assemble an instruction set from a description.
   Copyright (C) 2026 The authors of the HLS project.

   This file is part of a modified GNU Binutils.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program; see the file COPYING3.  If not see
   <http://www.gnu.org/licenses/>.  */

#include "isa-tables.h"

#define TC_ISA 1
#define TARGET_BYTES_BIG_ENDIAN 0
#define TARGET_ARCH bfd_arch_isa
#define TARGET_FORMAT (ISA_ADDRESS_BITS == 64 ? "elf64-isa" : "elf32-isa")
#define WORKING_DOT_WORD 1
#define LOCAL_LABELS_FB 1

#define LISTING_HEADER ISA_NAME " GAS "

#define md_undefined_symbol(name) 0
#define md_operand(x)
#define md_section_align(seg, size) (size)
#define md_number_to_chars number_to_chars_littleendian

/* Jumps to a symbol are short where that is near, and branches of two
   instructions where it is far.  */
extern long isa_relax_frag (segT, struct frag *, long);
#define md_relax_frag(SEG, FRAG, STRETCH) isa_relax_frag (SEG, FRAG, STRETCH)

/* The names of directives are in the description too.  */
#define elf_tc_final_processing isa_elf_final_processing
extern void isa_elf_final_processing (void);

extern void isa_pop_insert (void);
#define md_pop_insert() isa_pop_insert ()

/* The labels of steps, and of debug information: local, and distinct from what
   anyone can write.  */
#define LOCAL_LABEL_PREFIX '.'
#define FAKE_LABEL_NAME ".L0 "
#define FAKE_LABEL_CHAR ' '

/* `symbol - .' is a relocation, and the distance between any two symbols is a
   pair of them.  */
#define DIFF_EXPR_OK 1
extern int isa_has_difference (struct fix *);
#define TC_VALIDATE_FIX_SUB(FIX, SEG) isa_has_difference (FIX)
#define RELOC_EXPANSION_POSSIBLE
#define MAX_RELOC_EXPANSION 2

#define MD_APPLY_SYM_VALUE(FIX) 0

/* Parts of an address are for the linker; only a jump can be complete.  */
extern int isa_force_relocation (struct fix *);
#define TC_FORCE_RELOCATION(FIX) isa_force_relocation (FIX)
#define tc_fix_adjustable(FIX) \
  ((FIX)->fx_r_type <= BFD_RELOC_UNUSED)

/* Gaps in code.  */
#define MAX_MEM_FOR_RS_ALIGN_CODE(P2ALIGN, MAX) (2 * ISA_INSN_BYTES)
extern void isa_handle_align (struct frag *);
#define HANDLE_ALIGN(seg, frag) isa_handle_align (frag)

/* A quote after a name is of the name, if the description has such names.  */
#define tc_quote_ends_name ISA_QUOTES

#define DWARF2_LINE_MIN_INSN_LENGTH ISA_CODE_UNIT

#if ISA_STACK_POINTER >= 0
#define TARGET_USE_CFIPOP 1
#define DWARF2_DEFAULT_RETURN_COLUMN ISA_RETURN_ADDRESS
#define DWARF2_CIE_DATA_ALIGNMENT (-ISA_ADDRESS_BITS / 8)
extern void isa_cfi_frame_initial_instructions (void);
#define tc_cfi_frame_initial_instructions isa_cfi_frame_initial_instructions
extern int isa_regname_to_dw2regnum (char *);
#define tc_regname_to_dw2regnum isa_regname_to_dw2regnum
#endif
