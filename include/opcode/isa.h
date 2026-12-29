/* An instruction set from a description: the tables that hls-isa writes.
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

#ifndef OPCODE_ISA_H
#define OPCODE_ISA_H

#include <stdint.h>
#include <stdbool.h>

/* A field of the instruction word: high and low bits of its parts, the top
   part first.  */
struct isa_field
{
  const char *name;
  unsigned width;
  const unsigned char *bits;
  unsigned nbits;		/* Two for each part.  */
};

struct isa_file
{
  const char *const *names;	/* What the disassembler prints.  */
  unsigned size;
  unsigned dwarf;		/* The number of its first register.  */
};

/* A name of a register; one may have several.  */
struct isa_register
{
  const char *name;
  int file, index;
};

struct isa_name
{
  const char *name;
  uint64_t value;
};

enum isa_radix { ISA_SIGNED, ISA_UNSIGNED, ISA_HEX };

/* A number in the text: the field, SHIFT zeros below it, and above it copies
   of its top bit if IS_SIGNED, else zeros.  */
struct isa_number
{
  unsigned field;
  unsigned shift;
  bool is_signed;
  bool is_relative;		/* A symbol stands for the distance to it.  */
  int bias;			/* That is from so far after the instruction.  */
  int data;			/* The field is whole bytes, and this relocation
				   of data puts a symbol there; or -1.  */
  enum isa_radix radix;
  bool only_names;		/* It cannot be written as a number.  */
  const struct isa_name *names;	/* For some of its values.  */
  unsigned nnames;
};

/* `%name(symbol)'.  */
struct isa_relocation
{
  const char *name;
  uint64_t (*compute) (uint64_t address); /* What the field gets.  */
  unsigned width;		/* So many bits of the address are for this and
				   its other part.  */
  bool is_relative;		/* To the instruction.  */
  bool is_paired;		/* The symbol is the label of the instruction
				   with the rest.  */
  bool is_got;
  bool is_thread;		/* The distance of a thread-local variable from
				   the start of them all.  */
  bool is_file;			/* The table has two words for it: which file it
				   is in, and where there.  */
};

/* A symbol in a field.  */
struct isa_fixup
{
  const char *name;
  unsigned field;
  int relocation;		/* -1: the distance to the symbol.  */
  unsigned shift;		/* Of that distance.  */
  bool is_signed;
  int elf_type;			/* -1: only the assembler can resolve it.  */
};

enum isa_data_kind
{
  ISA_DATA_ADDRESS,
  ISA_DATA_DISTANCE,		/* To a symbol.  */
  /* For what loads a file: an address in it, as it is anywhere; and the distance
     of a thread-local variable from the thread pointer; or a number for the file
     that it is in, and its place there.  */
  ISA_DATA_LOADED,
  ISA_DATA_THREAD,
  ISA_DATA_FILE,
  ISA_DATA_PLACE,
  /* An address added to what is there, or subtracted from it.  */
  ISA_DATA_SUM,
  ISA_DATA_DIFFERENCE,
  /* The rest is for what other assemblers make.  An address in place of what is
     there; the distance in a short form of an instruction; what a linker may do;
     and instructions of which it leaves as many as an alignment needs.  */
  ISA_DATA_SET,
  ISA_DATA_SHORT,
  ISA_DATA_HINT,
  ISA_DATA_PADDING,
  ISA_DATA_SHORTER		/* The linker may make one instruction of two.  */
};

struct isa_data_relocation
{
  const char *name;
  unsigned bits;		/* 0, for a sum of addresses: in LEB128.  */
  enum isa_data_kind kind;
  int elf_type;
};

/* A symbol in two instructions, one after the other.  */
struct isa_two_words
{
  const char *name;
  unsigned first, second;	/* Fixups.  */
  int elf_type;
};

enum isa_directive_kind
{
  ISA_BYTE2, ISA_BYTE4, ISA_BYTE8, ISA_ALIGN_POW2, ISA_IGNORE
};
struct isa_directive
{
  const char *name;
  enum isa_directive_kind kind;
};

/* Where an instruction has an operand: a register of FILE, or else NUMBER.  */
struct isa_place
{
  unsigned field;
  int file, number;
};

struct isa_instruction
{
  unsigned bytes;		/* All ISA_INSN_BYTES, unless ISA_LENGTHS.  */
  uint64_t mask, match;
  bool (*legal) (uint64_t word); /* 0: always.  */
  const struct isa_place *places;
  unsigned nplaces;
};

/* What the text of an operand may be.  */
struct isa_operand
{
  int file;			/* -1: a number.  */
  /* If a number: it fits WIDTH bits, as signed, unsigned, or either; and
     NUMBER, unless -1, has more to say.  */
  unsigned width;
  bool is_signed, is_unsigned;
  int number;
  const struct isa_name *names;
  unsigned nnames;
};

/* Literal text, or an operand.  */
struct isa_piece
{
  const char *text;
  int operand;
};

enum isa_argument_kind
{
  ISA_CONSTANT,			/* VALUE: as written, or a register.  */
  ISA_PARAMETER,		/* The operand as it is.  */
  ISA_FIELD,			/* Bits of the operand's value, from LOW.  */
  ISA_RELOCATED,		/* RELOCATION of the operand, or of the label
				   before step VALUE.  */
  ISA_COMPUTED			/* COMPUTE of all operands, of which it uses
				   only numbers.  */
};
struct isa_argument
{
  enum isa_argument_kind kind;
  int64_t value;
  unsigned parameter, low;
  bool is_label;
  int relocation;
  uint64_t (*compute) (const uint64_t *operands);
};

struct isa_step
{
  unsigned instruction;
  uint64_t extra;		/* Bits of fields that no text shows.  */
  const struct isa_argument *arguments;	/* One for each place.  */
  unsigned narguments;
};

/* One way to write an instruction, or several of them.  */
struct isa_form
{
  const char *mnemonic;
  const struct isa_piece *pieces;
  unsigned npieces;
  const struct isa_operand *operands;
  unsigned noperands;
  const struct isa_step *steps;
  unsigned nsteps;
  bool (*fits) (const uint64_t *operands); /* 0: always.  */
  uint64_t reads;		/* Which operands FITS and COMPUTE look at.  */
  int short_form;		/* It is only this short form, or -1.  */
};

/* The first operand of FORM is the end of its mnemonic, for the disassembler;
   other forms are for each ending.  */
#define ISA_FORM_HAS_SUFFIX(FORM) \
  ((FORM)->npieces > 1 && *(FORM)->pieces[1].text == '\t')

/* A jump to an address in a register, and one to a near place that does the same
   if that is the address.  */
struct isa_direct_jump
{
  unsigned indirect, direct;	/* Instructions.  */
  unsigned from, to;		/* Their fields for the return address.  */
  unsigned fixup;		/* Of the direct one.  */
};

/* An instruction that adds the lower part of an address to a register.  */
struct isa_lower_part
{
  unsigned instruction;
  unsigned base;		/* The field of the register.  */
};

/* What makes another instruction of one.  */
struct isa_variant
{
  unsigned instruction;
  uint64_t flip;		/* These bits.  */
};

/* Shorter words that stand for instructions.  The functions are explained where
   hls-isa writes them.  */
struct isa_short_forms
{
  unsigned bytes;		/* 0: there are none.  */
  int count;
  bool (*is_long) (unsigned start);
  bool (*expand) (unsigned word, uint64_t *to);
  bool (*bits) (int form, uint64_t word, uint64_t which, unsigned *to);
  int (*shorten) (uint64_t word, uint64_t open, int only, unsigned *to);
};

struct isa_tables
{
  const struct isa_file *files;
  unsigned nfiles;
  const struct isa_register *registers;
  unsigned nregisters;
  const struct isa_directive *directives;
  unsigned ndirectives;
  const struct isa_number *numbers;
  unsigned nnumbers;
  const struct isa_fixup *fixups;
  unsigned nfixups;
  const struct isa_relocation *relocations;
  unsigned nrelocations;
  const struct isa_data_relocation *data_relocations;
  unsigned ndata_relocations;
  const struct isa_two_words *two_words;
  unsigned ntwo_words;
  const struct isa_instruction *instructions;
  unsigned ninstructions;
  /* In the order to try them.  The first are the instructions themselves, in
     the order of INSTRUCTIONS.  */
  const struct isa_form *forms;
  unsigned nforms;
  const struct isa_direct_jump *direct_jumps;
  unsigned ndirect_jumps;
  /* If a branch does not reach so far, the opposite one over this jump.  */
  const struct isa_variant *long_branches;
  unsigned nlong_branches;
  uint64_t long_jump;		/* Its word.  */
  unsigned branch_fixup, jump_fixup;
  /* The upper part of a distance becomes that of an address.  */
  const struct isa_variant *uppers;
  unsigned nuppers;
  /* What makes the upper part of an address, or of a distance, and nothing else;
     and what adds the lower part to it.  With a register that has an address near by
     the first is not needed.  */
  const unsigned *upper_parts;
  unsigned nupper_parts;
  const struct isa_lower_part *lower_parts;
  unsigned nlower_parts;
  const struct isa_field *fields;
  unsigned nfields;
  struct isa_short_forms shorts;
};

/* In libbfd.  */
extern const struct isa_tables isa_tables;

/* The value of a field in WORD, and WORD with VALUE there.  */

static inline uint64_t
isa_extract (unsigned field, uint64_t word)
{
  const struct isa_field *f = &isa_tables.fields[field];
  uint64_t value = 0;
  for (unsigned i = 0; i < f->nbits; i += 2)
    {
      unsigned low = f->bits[i + 1], n = f->bits[i] - low + 1;
      value = (n < 64 ? value << n : 0) | ((word >> low) & (~0ull >> (64 - n)));
    }
  return value;
}

static inline uint64_t
isa_insert (unsigned field, uint64_t word, uint64_t value)
{
  const struct isa_field *f = &isa_tables.fields[field];
  unsigned rest = f->width;
  for (unsigned i = 0; i < f->nbits; i += 2)
    {
      unsigned low = f->bits[i + 1], n = f->bits[i] - low + 1;
      uint64_t mask = ~0ull >> (64 - n);
      rest -= n;
      word = (word & ~(mask << low)) | (((value >> rest) & mask) << low);
    }
  return word;
}

/* The number that BITS of a field stand for, and back.  */

static inline int64_t
isa_decode (unsigned width, unsigned shift, bool is_signed, uint64_t bits)
{
  if (is_signed)
    {
      uint64_t sign = 1ull << (width - 1);
      bits = (bits ^ sign) - sign;
    }
  return (int64_t) (bits << shift);
}

static inline uint64_t
isa_encode (unsigned width, unsigned shift, int64_t value)
{
  return ((uint64_t) value >> shift) & (~0ull >> (64 - width));
}

/* If VALUE survives that; then BITS is what the field gets.  */

static inline bool
isa_fits (unsigned field, unsigned shift, bool is_signed, int64_t value,
	  uint64_t *bits)
{
  unsigned width = isa_tables.fields[field].width;
  *bits = isa_encode (width, shift, value);
  return isa_decode (width, shift, is_signed, *bits) == value;
}

#endif /* OPCODE_ISA_H */
