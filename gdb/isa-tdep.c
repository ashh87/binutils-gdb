/* Target-dependent code for an instruction set from a description.
   Copyright (C) 2026 The authors of the HLS project.

   This file is part of a modified GDB.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program.  If not, see <http://www.gnu.org/licenses/>.  */

/* What differs from one instruction set to another, its registers and who passes
   what in which of them, is in two headers from hls-isa: configure with
   CFLAGS=-I<their directory> and the same in CXXFLAGS.  Calls are those of
   gcc/config/isa.  */

#include "arch-utils.h"
#include "dwarf2/frame.h"
#include "elf-bfd.h"
#include "extract-store-integer.h"
#include "frame.h"
#include "frame-base.h"
#include "frame-unwind.h"
#include "gdbcore.h"
#include "gdbtypes.h"
#include "regcache.h"
#include "reggroups.h"
#include "symtab.h"
#include "target.h"
#include "target-descriptions.h"
#include "user-regs.h"
#include "value.h"

#include "isa-tables.h"
#include "isa-debug.h"

/* A register: its name here, and in the description of who has it.  */

struct isa_debug_register
{
  const char *name, *there, *feature;
  int bits;
  const char *type;
  int dwarf;
};

static const isa_debug_register isa_debug_registers[]
  = { ISA_DEBUG_REGISTERS };

struct isa_debug_name
{
  const char *name;
  int number;
};

static const std::vector<isa_debug_name> isa_debug_names = { ISA_DEBUG_NAMES };

static const std::vector<int> isa_arguments = { ISA_DEBUG_ARGUMENTS };
static const std::vector<int> isa_results = { ISA_DEBUG_RESULTS };
static const std::vector<int> isa_number_arguments
  = { ISA_DEBUG_NUMBER_ARGUMENTS };
static const std::vector<int> isa_number_results = { ISA_DEBUG_NUMBER_RESULTS };

static constexpr int isa_registers = ARRAY_SIZE (isa_debug_registers);
static constexpr int isa_word = ISA_DEBUG_WORD_BYTES;

struct isa_gdbarch_tdep : gdbarch_tdep_base
{
  /* Floating-point numbers go in registers of their own.  */
  bool is_hard = false;
};

/* Registers.  */

static const char *
isa_register_name (struct gdbarch *gdbarch, int number)
{
  const char *there = tdesc_register_name (gdbarch, number);
  return (number < isa_registers && *there
	  ? isa_debug_registers[number].name : there);
}

static struct type *
isa_register_type (struct gdbarch *gdbarch, int number)
{
  if (number == ISA_DEBUG_STACK)
    return builtin_type (gdbarch)->builtin_data_ptr;
  if (number == ISA_DEBUG_COUNTER)
    return builtin_type (gdbarch)->builtin_func_ptr;
  return tdesc_register_type (gdbarch, number);
}

/* The files and the program counter are what a program works with.  A call from
   here leaves the other state as the program made it: to write all of it back
   would set the counters back, too.  */

static bool
isa_register_reggroup_p (struct gdbarch *gdbarch, int number,
			 const struct reggroup *group)
{
  bool is_state = (number >= isa_registers
		   || (isa_debug_registers[number].dwarf < 0
		       && number != ISA_DEBUG_COUNTER));
  if (*gdbarch_register_name (gdbarch, number) == '\0')
    return false;
  if (group == all_reggroup)
    return true;
  if (group == system_reggroup)
    return is_state;
  /* A union, if who has it gives it in several formats.  */
  enum type_code code = register_type (gdbarch, number)->code ();
  bool is_float = code == TYPE_CODE_FLT || code == TYPE_CODE_UNION;
  if (group == float_reggroup)
    return is_float;
  if (group == general_reggroup)
    return !is_state && !is_float;
  if (group == save_reggroup || group == restore_reggroup)
    return !is_state;
  return false;
}

static int
isa_dwarf2_reg_to_regnum (struct gdbarch *gdbarch, int dwarf)
{
  for (int i = 0; i < isa_registers; i++)
    if (dwarf >= 0 && isa_debug_registers[i].dwarf == dwarf)
      return i;
  return -1;
}

static struct value *
isa_value_of_register (const frame_info_ptr &frame, const void *baton)
{
  return value_of_register (*(const int *) baton,
			    get_next_frame_sentinel_okay (frame));
}

/* Breakpoints are for who runs the program: there need not be an instruction for
   them.  Simulators and debug hardware take them so.  */

static int
isa_breakpoint_kind_from_pc (struct gdbarch *gdbarch, CORE_ADDR *pc)
{
  return ISA_CODE_UNIT;
}

static const gdb_byte *
isa_sw_breakpoint_from_kind (struct gdbarch *gdbarch, int kind, int *size)
{
  *size = kind;
  return nullptr;
}

static int
isa_memory_insert_breakpoint (struct gdbarch *gdbarch,
			      struct bp_target_info *bp)
{
  error (_("the target must know breakpoints, as there is no instruction for "
	   "them"));
}

static int
isa_memory_remove_breakpoint (struct gdbarch *gdbarch,
			      struct bp_target_info *bp)
{
  return 0;
}

/* Frames.  */

static CORE_ADDR
isa_skip_prologue (struct gdbarch *gdbarch, CORE_ADDR pc)
{
  CORE_ADDR start;
  if (find_pc_partial_function (pc, nullptr, &start, nullptr))
    if (CORE_ADDR after = skip_prologue_using_sal (gdbarch, start))
      return std::max (pc, after);
  return pc;
}

static CORE_ADDR
isa_frame_align (struct gdbarch *gdbarch, CORE_ADDR address)
{
  return align_down (address, ISA_DEBUG_STACK_ALIGN);
}

static void
isa_dwarf2_init_reg (struct gdbarch *gdbarch, int number,
		     struct dwarf2_frame_state_reg *reg,
		     const frame_info_ptr &this_frame)
{
  if (number == ISA_DEBUG_COUNTER)
    reg->how = DWARF2_FRAME_REG_RA;
  else if (number == ISA_DEBUG_STACK)
    reg->how = DWARF2_FRAME_REG_CFA;
}

/* Where nothing says how a frame looks, as in assembly: it has just been called,
   and nothing is on the stack.  That can only be so for the innermost one.  */

static enum unwind_stop_reason
isa_frame_stop_reason (const frame_info_ptr &this_frame, void **cache)
{
  frame_info_ptr next = get_next_frame (this_frame);
  return (next != nullptr && get_frame_type (next) == NORMAL_FRAME
	  ? UNWIND_OUTERMOST : UNWIND_NO_REASON);
}

static void
isa_frame_this_id (const frame_info_ptr &this_frame, void **cache,
		   struct frame_id *id)
{
  *id = frame_id_build (get_frame_register_unsigned (this_frame,
						     ISA_DEBUG_STACK),
			get_frame_func (this_frame));
}

static struct value *
isa_frame_prev_register (const frame_info_ptr &this_frame, void **cache,
			 int number)
{
  if (ISA_DEBUG_RETURN >= 0)
    return frame_unwind_got_register (this_frame, number,
				      number == ISA_DEBUG_COUNTER
				      ? ISA_DEBUG_RETURN : number);
  CORE_ADDR stack = get_frame_register_unsigned (this_frame, ISA_DEBUG_STACK);
  if (number == ISA_DEBUG_COUNTER)
    return frame_unwind_got_memory (this_frame, number, stack);
  if (number == ISA_DEBUG_STACK)
    return frame_unwind_got_constant (this_frame, number,
				      stack + ISA_ADDRESS_BITS / 8);
  return frame_unwind_got_register (this_frame, number, number);
}

static const struct frame_unwind_legacy isa_frame_unwind (
  "isa leaf",
  NORMAL_FRAME,
  FRAME_UNWIND_ARCH,
  isa_frame_stop_reason,
  isa_frame_this_id,
  isa_frame_prev_register,
  nullptr,
  default_frame_sniffer
);

/* Calls.  */

/* A part of a value that has a register of its own.  */

struct isa_piece
{
  bool is_number;
  int offset, length;
};

static bool
isa_is_number (struct type *type)
{
  return (type->code () == TYPE_CODE_FLT
	  && (type->length () & ISA_DEBUG_NUMBER_SIZES) != 0);
}

/* Add what TYPE at OFFSET is made of to PIECES; false if they are too many or of
   other kinds.  */

static bool
isa_add_pieces (struct type *type, int offset, std::vector<isa_piece> &pieces)
{
  type = check_typedef (type);
  int length = type->length ();
  switch (type->code ())
    {
    case TYPE_CODE_STRUCT:
      for (int i = 0; i < type->num_fields (); i++)
	{
	  const field &f = type->field (i);
	  if (f.is_static ())
	    continue;
	  if (f.loc_kind () != FIELD_LOC_KIND_BITPOS)
	    return false;
	  if (check_typedef (f.type ())->length () != 0
	      && !isa_add_pieces (f.type (), offset + f.loc_bitpos () / 8,
				  pieces))
	    return false;
	}
      return true;

    case TYPE_CODE_ARRAY:
      {
	struct type *each = check_typedef (type->target_type ());
	if (type->is_vector () || each->length () == 0)
	  return length == 0;
	for (int at = 0; at < length; at += each->length ())
	  if (!isa_add_pieces (each, offset + at, pieces))
	    return false;
	return true;
      }

    case TYPE_CODE_COMPLEX:
      {
	struct type *each = check_typedef (type->target_type ());
	if (!pieces.empty () || !isa_is_number (each))
	  return false;
	pieces.push_back ({ true, offset, length / 2 });
	pieces.push_back ({ true, offset + length / 2, length / 2 });
	return true;
      }

    case TYPE_CODE_INT:
    case TYPE_CODE_CHAR:
    case TYPE_CODE_BOOL:
    case TYPE_CODE_ENUM:
    case TYPE_CODE_RANGE:
      if (pieces.size () == 2 || length > isa_word)
	return false;
      pieces.push_back ({ false, offset, length });
      return true;

    case TYPE_CODE_FLT:
      if (pieces.size () == 2 || !isa_is_number (type))
	return false;
      pieces.push_back ({ true, offset, length });
      return true;

    default:
      return false;
    }
}

/* The pieces of a value of TYPE, if some are floating-point numbers that go in
   registers for them, with WORDS and NUMBERS registers left; or none.  */

static std::vector<isa_piece>
isa_pieces (struct gdbarch *gdbarch, struct type *type, int words, int numbers)
{
  std::vector<isa_piece> pieces;
  int of_numbers = 0;
  if (!gdbarch_tdep<isa_gdbarch_tdep> (gdbarch)->is_hard
      || !isa_add_pieces (type, 0, pieces))
    return {};
  for (const isa_piece &p : pieces)
    of_numbers += p.is_number;
  if (of_numbers == 0 || of_numbers > numbers
      || (int) pieces.size () - of_numbers > words)
    return {};
  return pieces;
}

/* Write LENGTH bytes to the low end of a register.  Above, a smaller number has
   ones, by which a processor knows it; an integer of TYPE its sign, which in a
   register an int always has.  */

static void
isa_write_register (struct regcache *regcache, int number, const gdb_byte *from,
		    int length, bool is_number, struct type *type)
{
  gdb_byte bytes[64];
  int size = register_size (regcache->arch (), number);
  bool is_signed = false;
  gdb_assert (size <= (int) sizeof bytes && length <= size);
  if (!is_number && type != nullptr)
    switch (check_typedef (type)->code ())
      {
      case TYPE_CODE_INT:
      case TYPE_CODE_CHAR:
      case TYPE_CODE_BOOL:
      case TYPE_CODE_ENUM:
      case TYPE_CODE_RANGE:
	is_signed = !check_typedef (type)->is_unsigned () || length == 4;
	break;
      default:
	break;
      }
  bool ones = is_number || (is_signed && length > 0 && from[length - 1] >> 7);
  memset (bytes, ones ? 0xff : 0, size);
  memcpy (bytes, from, length);
  regcache->raw_write (number, gdb::make_array_view (bytes, size));
}

/* The type of a piece that is an integer, if TYPE itself is; else that does not
   matter.  */

static struct type *
isa_scalar (struct type *type)
{
  type = check_typedef (type);
  return (type->code () == TYPE_CODE_STRUCT || type->code () == TYPE_CODE_UNION
	  || type->code () == TYPE_CODE_ARRAY ? nullptr : type);
}

static CORE_ADDR
isa_push_dummy_call (struct gdbarch *gdbarch, struct value *function,
		     struct regcache *regcache, CORE_ADDR back, int nargs,
		     struct value **args, CORE_ADDR sp,
		     function_call_return_method return_method,
		     CORE_ADDR struct_address)
{
  struct type *ftype = check_typedef (function->type ());
  if (ftype->code () == TYPE_CODE_PTR)
    ftype = check_typedef (ftype->target_type ());

  size_t words = 0, numbers = 0;
  std::vector<gdb_byte> stack;
  /* One word after the other, in registers and then on the stack.  */
  auto put = [&] (const gdb_byte *from, int length, struct type *type)
    {
      if (words < isa_arguments.size ())
	isa_write_register (regcache, isa_arguments[words++], from, length,
			    false, type);
      else
	{
	  size_t at = stack.size ();
	  stack.resize (at + isa_word);
	  memcpy (&stack[at], from, length);
	}
    };
  auto put_address = [&] (CORE_ADDR address)
    {
      gdb_byte bytes[8];
      store_unsigned_integer (bytes, isa_word, gdbarch_byte_order (gdbarch),
			      address);
      put (bytes, isa_word, nullptr);
    };

  if (return_method != return_method_normal)
    put_address (struct_address);
  for (int i = 0; i < nargs; i++)
    {
      struct type *type = check_typedef (args[i]->type ());
      const gdb_byte *from = args[i]->contents ().data ();
      int length = type->length ();
      bool is_named = !ftype->has_varargs () || i < ftype->num_fields ();
      if (length == 0)
	continue;
      if (is_named)
	{
	  auto pieces = isa_pieces (gdbarch, type,
				    isa_arguments.size () - words,
				    isa_number_arguments.size () - numbers);
	  for (const isa_piece &p : pieces)
	    if (p.is_number)
	      isa_write_register (regcache, isa_number_arguments[numbers++],
				  from + p.offset, p.length, true, nullptr);
	    else
	      put (from + p.offset, p.length, isa_scalar (type));
	  if (!pieces.empty ())
	    continue;
	}
      if (length > 2 * isa_word)
	{
	  /* In memory, and its address is the argument.  */
	  sp = align_down (sp - length, ISA_DEBUG_STACK_ALIGN);
	  write_memory (sp, from, length);
	  put_address (sp);
	  continue;
	}
      if (type_align (type) > (unsigned) isa_word)
	{
	  /* A pair, where va_arg reads and on the stack.  */
	  if (!is_named && words < isa_arguments.size ())
	    words += words % 2;
	  if (words >= isa_arguments.size ())
	    stack.resize (align_up (stack.size (), 2 * isa_word));
	}
      for (int at = 0; at < length; at += isa_word)
	put (from + at, std::min (length - at, isa_word), isa_scalar (type));
    }

  sp = align_down (sp - stack.size (), ISA_DEBUG_STACK_ALIGN);
  if (!stack.empty ())
    write_memory (sp, stack.data (), stack.size ());
  if (ISA_DEBUG_RETURN >= 0)
    regcache_raw_write_unsigned (regcache, ISA_DEBUG_RETURN, back);
  else
    {
      sp -= ISA_ADDRESS_BITS / 8;
      write_memory_unsigned_integer (sp, ISA_ADDRESS_BITS / 8,
				     gdbarch_byte_order (gdbarch), back);
    }
  regcache_raw_write_unsigned (regcache, ISA_DEBUG_STACK, sp);
  return sp;
}

static enum return_value_convention
isa_return_value (struct gdbarch *gdbarch, struct value *function,
		  struct type *type, struct regcache *regcache,
		  struct value **read, const gdb_byte *write)
{
  type = check_typedef (type);
  int length = type->length ();
  std::vector<isa_piece> pieces
    = isa_pieces (gdbarch, type, 1, isa_number_results.size ());
  size_t words = 0, numbers = 0;
  if (pieces.empty ())
    {
      if (length > (int) isa_results.size () * isa_word)
	{
	  /* Its address comes back.  */
	  if (read != nullptr)
	    {
	      ULONGEST address;
	      regcache_cooked_read_unsigned (regcache, isa_results[0],
					     &address);
	      *read = value_at_non_lval (type, address);
	    }
	  return RETURN_VALUE_ABI_RETURNS_ADDRESS;
	}
      for (int at = 0; at < length; at += isa_word)
	pieces.push_back ({ false, at, std::min (length - at, isa_word) });
    }
  if (read != nullptr)
    *read = value::allocate (type);
  for (const isa_piece &p : pieces)
    {
      int number = (p.is_number ? isa_number_results[numbers++]
		    : isa_results[words++]);
      if (read != nullptr)
	regcache->cooked_read_part
	  (number, 0, (*read)->contents_raw ().slice (p.offset, p.length));
      if (write != nullptr)
	isa_write_register (regcache, number, write + p.offset, p.length,
			    p.is_number, isa_scalar (type));
    }
  return RETURN_VALUE_REGISTER_CONVENTION;
}

/* All together.  */

/* The description if the target has none: all that hls-isa knows.  */

static const target_desc *
isa_own_description ()
{
  static target_desc_up own;
  if (own == nullptr)
    {
      own = allocate_target_description ();
      tdesc_feature *feature = nullptr;
      const char *name = "";
      for (int i = 0; i < isa_registers; i++)
	{
	  const isa_debug_register &r = isa_debug_registers[i];
	  if (strcmp (name, r.feature) != 0)
	    feature = tdesc_create_feature (own.get (), name = r.feature);
	  tdesc_create_reg (feature, r.there, i, 1, nullptr, r.bits, r.type);
	}
    }
  return own.get ();
}

/* Is register I in DESCRIPTION?  In that of the simulator it is where hls-isa
   says; others that gdb knows by the name of the machine have it elsewhere.  */

static bool
isa_find_register (const target_desc *description, tdesc_arch_data *data, int i)
{
  const isa_debug_register &r = isa_debug_registers[i];
  std::vector<const char *> names = { r.there, r.name };
  for (const isa_debug_name &n : isa_debug_names)
    if (n.number == i)
      names.push_back (n.name);
  names.push_back (nullptr);
  std::string known = "org.gnu.gdb.";
  for (const char *c = ISA_ELF_NAME; *c; c++)
    known += c_tolower (*c);
  for (std::string name : { std::string (r.feature), known + ".cpu",
			    known + ".fpu", known + ".csr",
			    known + ".virtual" })
    if (const tdesc_feature *feature
	= tdesc_find_feature (description, name.c_str ()))
      if (tdesc_numbered_register_choices (feature, data, i, names.data ()))
	return true;
  return false;
}

static struct gdbarch *
isa_gdbarch_init (struct gdbarch_info info, struct gdbarch_list *arches)
{
  bool is_hard = false;
  if (info.abfd != nullptr && ISA_ELF_NUMBER_FLAGS > 0
      && bfd_get_flavour (info.abfd) == bfd_target_elf_flavour)
    is_hard = ((elf_elfheader (info.abfd)->e_flags & ISA_ELF_NUMBER_FLAGS)
	       == ISA_ELF_NUMBER_FLAGS);

  for (arches = gdbarch_list_lookup_by_info (arches, &info); arches != nullptr;
       arches = gdbarch_list_lookup_by_info (arches->next, &info))
    if (gdbarch_tdep<isa_gdbarch_tdep> (arches->gdbarch)->is_hard == is_hard)
      return arches->gdbarch;

  const target_desc *description = info.target_desc;
  if (!tdesc_has_registers (description))
    description = isa_own_description ();
  tdesc_arch_data_up data = tdesc_data_alloc ();
  for (int i = 0; i < isa_registers; i++)
    if (!isa_find_register (description, data.get (), i)
	&& (i == ISA_DEBUG_COUNTER || i == ISA_DEBUG_STACK))
      return nullptr;

  gdbarch *gdbarch
    = gdbarch_alloc (&info, gdbarch_tdep_up (new isa_gdbarch_tdep));
  gdbarch_tdep<isa_gdbarch_tdep> (gdbarch)->is_hard = is_hard;

  set_gdbarch_short_bit (gdbarch, 16);
  set_gdbarch_int_bit (gdbarch, 32);
  set_gdbarch_long_bit (gdbarch, std::max (ISA_ADDRESS_BITS, 32));
  set_gdbarch_long_long_bit (gdbarch, 64);
  set_gdbarch_float_bit (gdbarch, 32);
  set_gdbarch_double_bit (gdbarch, 64);
  set_gdbarch_ptr_bit (gdbarch, ISA_ADDRESS_BITS);
  set_gdbarch_char_signed (gdbarch, 0);

  set_gdbarch_num_regs (gdbarch, isa_registers);
  set_gdbarch_sp_regnum (gdbarch, ISA_DEBUG_STACK);
  set_gdbarch_pc_regnum (gdbarch, ISA_DEBUG_COUNTER);
  tdesc_use_registers (gdbarch, description, std::move (data));
  set_gdbarch_register_name (gdbarch, isa_register_name);
  set_gdbarch_register_type (gdbarch, isa_register_type);
  set_gdbarch_register_reggroup_p (gdbarch, isa_register_reggroup_p);
  set_gdbarch_dwarf2_reg_to_regnum (gdbarch, isa_dwarf2_reg_to_regnum);
  for (const isa_debug_name &n : isa_debug_names)
    user_reg_add (gdbarch, n.name, isa_value_of_register, &n.number);

  set_gdbarch_breakpoint_kind_from_pc (gdbarch, isa_breakpoint_kind_from_pc);
  set_gdbarch_sw_breakpoint_from_kind (gdbarch, isa_sw_breakpoint_from_kind);
  set_gdbarch_memory_insert_breakpoint (gdbarch, isa_memory_insert_breakpoint);
  set_gdbarch_memory_remove_breakpoint (gdbarch, isa_memory_remove_breakpoint);

  set_gdbarch_inner_than (gdbarch, core_addr_lessthan);
  set_gdbarch_frame_align (gdbarch, isa_frame_align);
  set_gdbarch_skip_prologue (gdbarch, isa_skip_prologue);
  dwarf2_frame_set_init_reg (gdbarch, isa_dwarf2_init_reg);
  dwarf2_append_unwinders (gdbarch);
  frame_base_append_sniffer (gdbarch, dwarf2_frame_base_sniffer);
  frame_unwind_append_unwinder (gdbarch, &isa_frame_unwind);

  set_gdbarch_push_dummy_call (gdbarch, isa_push_dummy_call);
  set_gdbarch_return_value_as_value (gdbarch, isa_return_value);
  return gdbarch;
}

INIT_GDB_FILE (isa_tdep)
{
  gdbarch_register (bfd_arch_isa, isa_gdbarch_init);
}
