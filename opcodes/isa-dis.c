/* Disassemble an instruction set from a description.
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

#include "sysdep.h"
#include "disassemble.h"
#include "libiberty.h"
#include "opcode/isa.h"
#include "isa-tables.h"

/* The instruction that WORD is, or -1.  Of several, the one that says more
   about it.  */

static int
isa_find (uint64_t word, unsigned bytes)
{
  int found = -1;
  unsigned most = 0;

  for (unsigned i = 0; i < isa_tables.ninstructions; i++)
    {
      const struct isa_instruction *insn = &isa_tables.instructions[i];
      unsigned count = 0;

      if (insn->bytes > bytes || (word & insn->mask) != insn->match)
	continue;
      for (uint64_t rest = insn->mask; rest; rest &= rest - 1)
	count++;
      if (found < 0 || count > most)
	{
	  found = i;
	  most = count;
	}
    }
  if (found >= 0
      && isa_tables.instructions[found].legal
      && !isa_tables.instructions[found].legal (word))
    return -1;
  return found;
}

static void
isa_print_number (const struct isa_number *number, uint64_t bits, bfd_vma pc,
		  disassemble_info *info)
{
  int64_t value = isa_decode (isa_tables.fields[number->field].width,
			      number->shift, number->is_signed, bits);

  if (number->is_relative)
    {
      info->insn_type = dis_branch;
      info->target = ((pc + number->bias + value)
		      & (~(bfd_vma) 0 >> (64 - ISA_ADDRESS_BITS)));
      info->print_address_func (info->target, info);
      return;
    }
  for (unsigned i = 0; i < number->nnames; i++)
    if (number->names[i].value == (uint64_t) value)
      {
	info->fprintf_styled_func (info->stream, dis_style_text, "%s",
				   number->names[i].name);
	return;
      }
  info->fprintf_styled_func (info->stream, dis_style_immediate,
			     number->radix == ISA_HEX ? "0x%" PRIx64
			     : "%" PRId64, value);
}

/* Labels that only the assembler needed are not the name of a place.  */

bool
isa_symbol_is_valid (asymbol *sym, disassemble_info *info ATTRIBUTE_UNUSED)
{
  return sym != NULL && !startswith (bfd_asymbol_name (sym), ".L");
}

int
print_insn_isa (bfd_vma pc, disassemble_info *info)
{
  bfd_byte buffer[8];
  uint64_t word = 0;
  int status, found;
  unsigned length = ISA_CODE_UNIT;

  info->bytes_per_line = ISA_INSN_BYTES;
  info->display_endian = BFD_ENDIAN_LITTLE;
  status = info->read_memory_func (pc, buffer, length, info);
  /* Which one it is says how long it is.  */
  while (ISA_LENGTHS && status == 0 && length < ISA_INSN_BYTES
	 && info->read_memory_func (pc + length, buffer + length, 1, info) == 0)
    length++;
  if (status == 0 && ISA_SHORT_BYTES)
    {
      for (unsigned i = 0; i < length; i++)
	word |= (uint64_t) buffer[i] << (8 * i);
      if (isa_tables.shorts.is_long (word))
	{
	  length = ISA_INSN_BYTES;
	  status = info->read_memory_func (pc, buffer, length, info);
	}
    }
  if (status != 0)
    {
      info->memory_error_func (status, pc, info);
      return -1;
    }
  info->bytes_per_chunk = length;
  word = 0;
  for (unsigned i = 0; i < length; i++)
    word |= (uint64_t) buffer[i] << (8 * i);

  info->insn_info_valid = 1;
  info->insn_type = dis_nonbranch;
  if (ISA_LENGTHS || length == ISA_INSN_BYTES)
    {
      found = isa_find (word, length);
      if (ISA_LENGTHS && found >= 0)
	length = isa_tables.instructions[found].bytes;
      info->bytes_per_chunk = ISA_LENGTHS ? 1 : length;
    }
  else
    {
      uint64_t whole;

      found = -1;
      if (isa_tables.shorts.expand (word, &whole))
	found = isa_find (whole, ISA_INSN_BYTES);
      if (found < 0)
	{
	  info->insn_type = dis_noninsn;
	  info->fprintf_styled_func (info->stream,
				     dis_style_assembler_directive, ".2byte\t");
	  info->fprintf_styled_func (info->stream, dis_style_immediate,
				     "0x%04x", (unsigned) word);
	  return length;
	}
      word = whole;
    }
  if (found < 0 && ISA_LENGTHS)
    {
      info->insn_type = dis_noninsn;
      info->fprintf_styled_func (info->stream, dis_style_assembler_directive,
				 ".byte\t");
      info->fprintf_styled_func (info->stream, dis_style_immediate, "0x%02x",
				 buffer[0]);
      return 1;
    }
  if (found < 0)
    {
      info->insn_type = dis_noninsn;
      for (unsigned at = 0; at < ISA_INSN_BYTES; at += 4)
	{
	  info->fprintf_styled_func (info->stream,
				     dis_style_assembler_directive, "%s",
				     at ? ", " : ".4byte\t");
	  info->fprintf_styled_func (info->stream, dis_style_immediate,
				     "0x%08x", (unsigned) (word >> (8 * at)));
	}
      return ISA_INSN_BYTES;
    }

  const struct isa_form *form = &isa_tables.forms[found];
  const struct isa_place *places = isa_tables.instructions[found].places;

  info->fprintf_styled_func (info->stream, dis_style_mnemonic, "%s",
			     form->mnemonic);
  for (unsigned i = 0; i < form->npieces; i++)
    {
      const struct isa_piece *piece = &form->pieces[i];

      if (i == 0 && !ISA_FORM_HAS_SUFFIX (form))
	info->fprintf_styled_func (info->stream, dis_style_text, "\t");
      if (piece->operand < 0)
	{
	  info->fprintf_styled_func (info->stream, dis_style_text, "%s",
				     piece->text);
	  continue;
	}

      const struct isa_place *place = &places[piece->operand];
      uint64_t bits = isa_extract (place->field, word);

      if (place->number >= 0)
	isa_print_number (&isa_tables.numbers[place->number], bits, pc, info);
      else
	info->fprintf_styled_func
	  (info->stream, dis_style_register, "%s",
	   bits < isa_tables.files[place->file].size
	   ? isa_tables.files[place->file].names[bits] : "?");
    }
  return length;
}
