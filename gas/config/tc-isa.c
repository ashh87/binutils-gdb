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

/* A statement is tried as each form of its mnemonic, in the order of the
   description; the first that fits is what it means.  If none does, the
   message is about the one that came furthest.  */

#include "as.h"
#include "safe-ctype.h"
#include "subsegs.h"
#include "dwarf2dbg.h"
#include "dw2gencfi.h"
#include "dwarf2.h"
#include "opcode/isa.h"

const char comment_chars[] = "#";
const char line_comment_chars[] = "#";
const char line_separator_chars[] = ";";
const char EXP_CHARS[] = "eE";
const char FLT_CHARS[] = "rRsSfFdDxXpPhHb";

/* Registers by name; and for each mnemonic its first form.  Forms of the same
   one are linked in their order.  */
static htab_t registers, forms;
static int *next_form;

/*** Options.  ***/

/* What compilers say about RISC-V is accepted: the description decides.  */
const char md_shortopts[] = "m:";
enum { OPTION_IGNORED = OPTION_MD_BASE };

/* Do functions take floating-point numbers in registers only for them?  */
static bool is_hard = false;

/* May the linker make code shorter?  */
static bool may_shrink = ISA_SHRINKS;

const struct option md_longopts[] =
{
  {"fpic", no_argument, NULL, OPTION_IGNORED},
  {"fno-pic", no_argument, NULL, OPTION_IGNORED},
  {NULL, no_argument, NULL, 0}
};
const size_t md_longopts_size = sizeof (md_longopts);

int
md_parse_option (int c, const char *arg)
{
  if (c == OPTION_IGNORED)
    return 1;
  if (c == 'm' && startswith (arg, "float-abi="))
    {
      const char *abi = arg + strlen ("float-abi=");
      is_hard = strcmp (abi, "hard") == 0;
      if (is_hard && ISA_ELF_NUMBER_FLAGS < 0)
	as_fatal (_("the instruction set has no hard ABI"));
      return is_hard || strcmp (abi, "soft") == 0;
    }
  if (c == 'm' && (strcmp (arg, "relax") == 0 || strcmp (arg, "no-relax") == 0))
    {
      may_shrink = ISA_SHRINKS && *arg == 'r';
      return 1;
    }
  return (c == 'm'
	  && (startswith (arg, "arch=") || startswith (arg, "abi=")
	      || startswith (arg, "isa-spec=")));
}

void
md_show_usage (FILE *stream)
{
  fprintf (stream, _("Instruction set: %s\n"), ISA_NAME);
  if (ISA_SHRINKS)
    fprintf (stream, _("\
  -mrelax | -mno-relax    the linker may make calls shorter (default), or not\n"));
  if (ISA_ELF_NUMBER_FLAGS >= 0)
    fprintf (stream, _("\
  -mfloat-abi=soft|hard   floating-point numbers go to functions in registers\n\
			  for integers (default), or for them\n"));
}

/*** Tables.  ***/

static bfd_reloc_code_real_type kind_code (enum isa_data_kind, unsigned);

/* The places of thread-local variables among those of their file, in BYTES each:
   for a debugger.  */

static void
place_cons (int bytes)
{
  do
    {
      expressionS e;
      char *where;

      expression (&e);
      if (e.X_op != O_symbol)
	{
	  as_bad (_("this is not a thread-local variable"));
	  ignore_rest_of_line ();
	  return;
	}
      S_SET_THREAD_LOCAL (e.X_add_symbol);
      where = frag_more (bytes);
      memset (where, 0, bytes);
      fix_new_exp (frag_now, where - frag_now->fr_literal, bytes, &e, false,
		   kind_code (ISA_DATA_PLACE, 8 * bytes));
    }
  while (*input_line_pointer++ == ',');
  input_line_pointer--;
  demand_empty_rest_of_line ();
}

/* gas has .8byte, .4byte and the like.  */
const pseudo_typeS md_pseudo_table[] =
{
  {"float16", float_cons, 'h'},
  {"bfloat16", float_cons, 'b'},
  {"dtprelword", place_cons, 4},
  {"dtpreldword", place_cons, 8},
  {NULL, NULL, 0}
};

static void
dot_form (int i)
{
  char *line, *text;
  char end = find_end_of_line (input_line_pointer, 0)[0];
  char *rest = input_line_pointer;

  input_line_pointer = find_end_of_line (input_line_pointer, 0);
  *input_line_pointer = 0;
  line = concat (isa_tables.forms[i].mnemonic, " ", rest, (char *) NULL);
  *input_line_pointer = end;
  text = line;
  md_assemble (text);
  free (line);
  demand_empty_rest_of_line ();
}

/* May instructions be short?  With what `.option push' remembers.  */
static bool may_shorten = ISA_SHORT_BYTES != 0;
static struct saved
{
  bool may_shorten, may_shrink;
  struct saved *before;
} *saved_options;

/* As for RISC-V.  Other options are about what we never do.  */

static void
s_option (int unused ATTRIBUTE_UNUSED)
{
  char *name;
  char end = get_symbol_name (&name);

  if (strcmp (name, "rvc") == 0)
    may_shorten = true;
  else if (strcmp (name, "norvc") == 0)
    may_shorten = false;
  else if (strcmp (name, "relax") == 0)
    may_shrink = ISA_SHRINKS;
  else if (strcmp (name, "norelax") == 0)
    may_shrink = false;
  else if (strcmp (name, "push") == 0)
    {
      struct saved *now = XNEW (struct saved);
      now->may_shorten = may_shorten;
      now->may_shrink = may_shrink;
      now->before = saved_options;
      saved_options = now;
    }
  else if (strcmp (name, "pop") == 0)
    {
      struct saved *last = saved_options;
      if (last == NULL)
	as_bad (_(".option pop without .option push"));
      else
	{
	  may_shorten = last->may_shorten;
	  may_shrink = last->may_shrink;
	  saved_options = last->before;
	  free (last);
	}
    }
  (void) restore_line_pointer (end);
  ignore_rest_of_line ();
}

void
isa_pop_insert (void)
{
  pseudo_typeS *table = XCNEWVEC (pseudo_typeS, isa_tables.ndirectives + 1);
  pseudo_typeS *dots = XCNEWVEC (pseudo_typeS, isa_tables.nforms + 1);
  unsigned ndots = 0;

  for (unsigned i = 0; i < isa_tables.ndirectives; i++)
    {
      const struct isa_directive *directive = &isa_tables.directives[i];
      pseudo_typeS *entry = &table[i];

      entry->poc_name = directive->name + (directive->name[0] == '.');
      switch (directive->kind)
	{
	case ISA_BYTE2:
	  entry->poc_handler = cons;
	  entry->poc_val = 2;
	  break;
	case ISA_BYTE4:
	  entry->poc_handler = cons;
	  entry->poc_val = 4;
	  break;
	case ISA_BYTE8:
	  entry->poc_handler = cons;
	  entry->poc_val = 8;
	  break;
	case ISA_ALIGN_POW2:
	  entry->poc_handler = s_align_ptwo;
	  break;
	case ISA_IGNORE:
	  entry->poc_handler = s_ignore;
	  if ((ISA_SHORT_BYTES || ISA_SHRINKS)
	      && strcmp (entry->poc_name, "option") == 0)
	    entry->poc_handler = s_option;
	  break;
	}
    }
  /* Forms may begin with a dot: `.insn'.  */
  for (unsigned i = 0; i < isa_tables.nforms; i++)
    if (isa_tables.forms[i].mnemonic[0] == '.'
	&& (ndots == 0
	    || strcmp (dots[ndots - 1].poc_name,
		       isa_tables.forms[i].mnemonic + 1) != 0))
      {
	dots[ndots].poc_name = isa_tables.forms[i].mnemonic + 1;
	dots[ndots].poc_handler = dot_form;
	dots[ndots++].poc_val = i;
      }
  pop_insert (table);
  pop_insert (dots);
  pop_insert (md_pseudo_table);
}

/* Where no operand is of a file of registers, the names of registers are in the
   text of instructions.  These are no symbols.  In lower case.  */
static htab_t reserved;

static void
reserve_words (const char *text)
{
  while (*text)
    {
      const char *end = text;

      while (is_part_of_name (*end))
	end++;
      if (end == text || !is_name_beginner (*text))
	{
	  text = end == text ? text + 1 : end;
	  continue;
	}
      char *word = xmemdup0 (text, end - text);
      for (char *p = word; *p; p++)
	*p = TOLOWER (*p);
      str_hash_insert (reserved, word, word, 0);
      text = end;
    }
}

static bool
is_reserved (const char *word)
{
  char *lower;
  bool found;

  if (reserved == NULL)
    return false;
  lower = xstrdup (word);
  for (char *p = lower; *p; p++)
    *p = TOLOWER (*p);
  found = str_hash_find (reserved, lower) != NULL;
  free (lower);
  return found;
}

void
md_begin (void)
{
  registers = str_htab_create ();
  for (unsigned i = 0; i < isa_tables.nregisters; i++)
    str_hash_insert (registers, isa_tables.registers[i].name,
		     &isa_tables.registers[i], 1);

  forms = str_htab_create ();
  next_form = XNEWVEC (int, isa_tables.nforms);
  for (int i = isa_tables.nforms - 1; i >= 0; i--)
    {
      const char *name = isa_tables.forms[i].mnemonic;
      const struct isa_form *next = str_hash_find (forms, name);

      if (ISA_FORM_HAS_SUFFIX (&isa_tables.forms[i]))
	continue;
      next_form[i] = next == NULL ? -1 : next - isa_tables.forms;
      str_hash_insert (forms, name, &isa_tables.forms[i], 1);
    }

  if (isa_tables.nregisters == 0)
    {
      reserved = str_htab_create ();
      for (unsigned i = 0; i < isa_tables.nnumbers; i++)
	for (unsigned n = 0; n < isa_tables.numbers[i].nnames; n++)
	  if (isa_tables.numbers[i].only_names)
	    reserve_words (isa_tables.numbers[i].names[n].name);
      for (unsigned i = 0; i < isa_tables.nforms; i++)
	for (unsigned p = 0; p < isa_tables.forms[i].npieces; p++)
	  reserve_words (isa_tables.forms[i].pieces[p].text);
    }

  bfd_set_arch_mach (stdoutput, TARGET_ARCH, 0);
}

void
isa_elf_final_processing (void)
{
  elf_elfheader (stdoutput)->e_flags
    = ISA_ELF_FLAGS | (is_hard ? ISA_ELF_NUMBER_FLAGS : 0);
}

/*** Matching.  ***/

/* What an operand turned out to be.  */
struct given
{
  const char *at;		/* Its text.  */
  const struct isa_register *reg;
  bool is_number;
  int64_t number;
  int relocation;		/* `%name (expression)', or -1.  */
  bool is_symbol;		/* After text such as `%name(': no register.  */
  expressionS expression;	/* If it is no number.  */
};

struct failure
{
  const char *at;
  char message[160];
  bool is_short;		/* There is more text than the form has.  */
};

static bool ATTRIBUTE_PRINTF_3
fail (struct failure *failure, const char *at, const char *format, ...)
{
  va_list args;

  failure->at = at;
  failure->is_short = false;
  va_start (args, format);
  vsnprintf (failure->message, sizeof (failure->message), format, args);
  va_end (args);
  return false;
}

static const char *
skip_space (const char *s)
{
  while (ISSPACE (*s))
    s++;
  return s;
}

/* The word at S, which the caller frees, or NULL; and its end.  */

static char *
word_at (const char *s, const char **end)
{
  const char *p = s;

  if (!is_name_beginner (*p))
    return NULL;
  while (is_part_of_name (*p))
    p++;
  *end = p;
  return xmemdup0 (s, p - s);
}

static const struct isa_register *
register_at (const char *s, const char **end)
{
  char *word = word_at (s, end);
  const struct isa_register *found;

  if (word == NULL)
    return NULL;
  found = str_hash_find (registers, word);
  free (word);
  return found;
}

/* A machine with 32-bit addresses reads 0xffffffff as -1 where a signed number
   is wanted, and one of 16 bits 0xffff.  */

static int64_t
wrapped (int64_t value)
{
#if ISA_ADDRESS_BITS < 64
  if (value >= (int64_t) 1 << (ISA_ADDRESS_BITS - 1)
      && value < (int64_t) 1 << ISA_ADDRESS_BITS)
    value -= (int64_t) 1 << ISA_ADDRESS_BITS;
#endif
  return value;
}

static bool
out_of_range (struct failure *failure, const char *at,
	      const struct isa_number *number)
{
  unsigned width = isa_tables.fields[number->field].width;
  int64_t scale = (int64_t) 1 << number->shift;
  int64_t low = number->is_signed ? -((int64_t) 1 << (width - 1)) : 0;
  int64_t high = ((int64_t) 1 << (width - number->is_signed)) - 1;

  if (number->shift)
    return fail (failure, at,
		 _("expected a multiple of %" PRId64 " in %" PRId64
		   "..%" PRId64), scale, low * scale, high * scale);
  return fail (failure, at, _("expected a number in %" PRId64 "..%" PRId64),
	       low, high);
}

static bool
number_fits (const struct isa_number *number, int64_t value, uint64_t *bits)
{
  const struct isa_field *field = &isa_tables.fields[number->field];

  /* As in data, whole bytes may be written as a negative number too.  */
  if (value < 0 && !number->is_signed && number->shift == 0
      && field->nbits == 2 && field->bits[1] % 8 == 0 && field->width % 8 == 0
      && value >= -((int64_t) 1 << (field->width - 1)))
    value &= ~0ull >> (64 - field->width);
  return isa_fits (number->field, number->shift, number->is_signed, value,
		   bits);
}

/* The fixup that puts a symbol into NUMBER, or -1.  After those of the tables
   there are those of data.  */

static int
find_fixup (const struct isa_number *number, int relocation)
{
  if (relocation < 0 && number->data >= 0)
    return isa_tables.nfixups + number->data;
  for (unsigned i = 0; i < isa_tables.nfixups; i++)
    {
      const struct isa_fixup *fixup = &isa_tables.fixups[i];

      if (fixup->field == number->field && fixup->relocation == relocation
	  && (relocation >= 0
	      || (number->is_relative && fixup->shift == number->shift)))
	return i;
    }
  return -1;
}

/* An operand is a distance to an address, as of a jump.  Then the name of a
   register may be that of a symbol: `call t1', if t1 is a function.  Not where
   any symbol is right: `li a0, a1' would load the address of an a1 that nobody
   meant.  */

static bool
takes_address (const struct isa_form *form, unsigned operand)
{
  for (unsigned s = 0; s < form->nsteps; s++)
    {
      const struct isa_step *step = &form->steps[s];
      const struct isa_place *places
	= isa_tables.instructions[step->instruction].places;

      for (unsigned i = 0; i < step->narguments; i++)
	{
	  const struct isa_argument *argument = &step->arguments[i];

	  if (places[i].number < 0 || argument->is_label
	      || argument->parameter != operand)
	    continue;
	  if (argument->kind == ISA_PARAMETER
	      && isa_tables.numbers[places[i].number].is_relative)
	    return true;
	  if (argument->kind == ISA_RELOCATED
	      && (isa_tables.relocations[argument->relocation].is_relative
		  || isa_tables.relocations[argument->relocation].is_got))
	    return true;
	}
    }
  return false;
}

/* An expression at S, into TO.  */

static bool
parse_expression (const char *s, const char **end, struct given *to,
		  struct failure *failure)
{
  char *saved = input_line_pointer;
  expressionS *e = &to->expression;

  input_line_pointer = (char *) s;
  expression (e);
  resolve_register (e);
  *end = input_line_pointer;
  input_line_pointer = saved;

  if (e->X_op == O_symbol || e->X_op == O_subtract || e->X_op == O_add
      || e->X_op == O_uminus)
    resolve_expression (e);
  switch (e->X_op)
    {
    case O_illegal:
    case O_absent:
    case O_register:
      return fail (failure, s, _("expected a number"));
    case O_big:
      return fail (failure, s, _("this number is too large"));
    case O_constant:
      to->is_number = true;
      to->number = e->X_add_number;
      break;
    default:
      break;
    }
  return true;
}

/* What the text of FORM has after the operand INDEX, or 0.  */

static char
text_after (const struct isa_form *form, unsigned index)
{
  for (unsigned p = 0; p + 1 < form->npieces; p++)
    if (form->pieces[p].operand == (int) index
	&& form->pieces[p + 1].operand < 0)
      return form->pieces[p + 1].text[0];
  return 0;
}

static bool
parse_number (const struct isa_form *form, unsigned index, const char *s,
	      const char **end, struct given *to, struct failure *failure)
{
  const struct isa_operand *operand = &form->operands[index];
  const char *after = s;
  char *word = word_at (s, &after);
  bool is_register = false, is_name = false, is_unknown = false;

  for (unsigned i = 0; i < operand->nnames && !is_name; i++)
    {
      const char *name = operand->names[i].name;
      const char *next;

      name += *name == ',';
      if (*name == '\0' || strncasecmp (name, s, strlen (name)) != 0)
	continue;
      next = skip_space (s + strlen (name));
      if (*next == ',' || *next == '(' || *next == ')'
	  || is_end_of_stmt (*next) || *next == text_after (form, index)
	  || (*next == '-' && text_after (form, index) == '+'))
	{
	  is_name = true;
	  to->is_number = true;
	  to->number = operand->names[i].value;
	  *end = s + strlen (name);
	}
    }
  if (word != NULL)
    {
      is_register = (str_hash_find (registers, word) != NULL
		     || is_reserved (word));
      is_unknown = symbol_find (word) == NULL;
      free (word);
    }

  if (is_name)
    ;
  else if (operand->number >= 0
	   && isa_tables.numbers[operand->number].only_names)
    return fail (failure, s, _("this is no name that fits here"));
  /* Before an expression makes a symbol of it: another form may have it.  */
  else if (operand->nnames != 0 && is_unknown && !is_register)
    return fail (failure, s, _("this is no name or number that fits here"));
  else if (is_register && !to->is_symbol && !takes_address (form, index))
    return fail (failure, s, _("expected a number"));
  else if (*s == '%')
    {
      const char *open;

      word = word_at (s + 1, &after);
      for (unsigned i = 0; word != NULL && i < isa_tables.nrelocations; i++)
	if (strcmp (isa_tables.relocations[i].name, word) == 0)
	  to->relocation = i;
      free (word);
      if (to->relocation < 0)
	return fail (failure, s, _("there is no relocation of this name"));
      open = skip_space (after);
      if (*open != '(')
	return fail (failure, open, _("expected '('"));
      if (!parse_expression (open + 1, end, to, failure))
	return false;
      *end = skip_space (*end);
      if (**end != ')')
	return fail (failure, *end, _("expected ')'"));
      ++*end;
      /* Now it is what the relocation makes of the number.  */
      if (to->is_number)
	{
	  to->is_number = false;
	  to->expression.X_op = O_constant;
	}
      return operand->nnames == 0
	     || fail (failure, s,
		      _("this is no name or number that fits here"));
    }
  else if (is_end_of_stmt (*s) || *s == ',' || *s == ')')
    return fail (failure, s, _("expected a number"));
  else if (!parse_expression (s, end, to, failure))
    return false;

  if (!to->is_number)
    return operand->nnames == 0
	   || fail (failure, s, _("this is no name or number that fits here"));

  if (operand->number >= 0)
    {
      const struct isa_number *number = &isa_tables.numbers[operand->number];
      uint64_t bits;

      if (number->is_signed)
	to->number = wrapped (to->number);
      if (!number_fits (number, to->number, &bits))
	return out_of_range (failure, s, number);
    }
  else if (operand->width < 64)
    {
      /* Signed, unsigned, or neither: then both are fine.  */
      int64_t half = (int64_t) 1 << (operand->width - 1);

      if (operand->is_signed)
	to->number = wrapped (to->number);
      if (!((!operand->is_unsigned
	     && to->number >= -half && to->number < half)
	    || (!operand->is_signed
		&& (uint64_t) to->number <= (uint64_t) (half - 1) * 2 + 1)))
	return fail (failure, s, _("this number does not fit %u bits"),
		     operand->width);
    }
  return true;
}

/* What an operand is that is not there, if it need not be: its name for
   that is empty.  */

static const struct isa_name *
ending_of (const struct isa_operand *operand)
{
  for (unsigned i = 0; i < operand->nnames; i++)
    if (operand->names[i].name[0] == '\0')
      return &operand->names[i];
  return NULL;
}

/* The operands as the functions of FORM take them, for the caller to free.  */

static uint64_t *
values_of (const struct isa_form *form, const struct given *given)
{
  uint64_t *values = XCNEWVEC (uint64_t, form->noperands + 1);

  for (unsigned i = 0; i < form->noperands; i++)
    if (form->operands[i].file >= 0)
      values[i] = given[i].reg->index;
    else if (given[i].is_number)
      values[i] = (uint64_t) given[i].number
		  & (~0ull >> (64 - form->operands[i].width));
  return values;
}

/* Is all from S to END in one pair of parentheses?  */

static bool
is_in_parentheses (const char *s, const char *end)
{
  int depth = 0;

  if (*s != '(')
    return false;
  for (; s < end; s++)
    {
      depth += (*s == '(') - (*s == ')');
      if (depth == 0)
	return skip_space (s + 1) >= end;
    }
  return false;
}

/* If the operands at S are those of FORM, what they are.  IS_WEAK: another form
   is meant if one has these parentheses in its text, as in `LD A,(5)'.  */

static bool
match (const struct isa_form *form, const char *s, struct given *given,
       bool *is_weak, struct failure *failure)
{
  *is_weak = false;
  s = skip_space (s);
  for (unsigned i = 0; i < form->noperands; i++)
    {
      memset (&given[i], 0, sizeof (given[i]));
      given[i].relocation = -1;
    }

  for (unsigned p = 0; p < form->npieces; p++)
    {
      const struct isa_piece *piece = &form->pieces[p];
      const struct isa_operand *operand;
      struct given *to;
      const char *end;

      s = skip_space (s);
      if (piece->operand < 0)
	{
	  for (const char *text = piece->text; *text; text++)
	    {
	      if (ISSPACE (*text))
		continue;
	      s = skip_space (s);
	      /* `lr.w a0, 0(a1)', where there is no offset.  */
	      if (*text == '(' && *s == '0' && *skip_space (s + 1) == '(')
		s = skip_space (s + 1);
	      /* `(IX-1)' where the text has a `+' before every number.  */
	      if (*text == '+' && *s == '-' && text[1] == '\0')
		continue;
	      if (TOLOWER (*s) != TOLOWER (*text))
		return fail (failure, s, _("expected '%s'"), text);
	      s++;
	    }
	  if (strchr (piece->text, '%') != NULL && s[-1] == '('
	      && p + 1 < form->npieces && form->pieces[p + 1].operand >= 0)
	    given[form->pieces[p + 1].operand].is_symbol = true;
	  continue;
	}

      operand = &form->operands[piece->operand];
      to = &given[piece->operand];
      to->at = s;
      if (operand->file >= 0)
	{
	  to->reg = register_at (s, &end);
	  if (to->reg == NULL || to->reg->file != operand->file)
	    return fail (failure, s, _("expected a register"));
	  s = end;
	  continue;
	}
      /* One that need not be there, with a comma before it if it is.  */
      if (ending_of (operand) != NULL)
	{
	  if (is_end_of_stmt (*s))
	    {
	      to->is_number = true;
	      to->number = ending_of (operand)->value;
	      continue;
	    }
	  if (*s != ',')
	    return fail (failure, s, _("expected ','"));
	  s = skip_space (s + 1);
	}
      if (*s == '(' && register_at (skip_space (s + 1), &end) != NULL)
	{
	  to->is_number = true;	/* `lw a0, (a1)'.  */
	  continue;
	}
      if (!parse_number (form, piece->operand, s, &end, to, failure))
	return false;
      *is_weak |= is_in_parentheses (s, end);
      s = end;
    }

  s = skip_space (s);
  if (!is_end_of_stmt (*s))
    {
      fail (failure, s, _("nothing more is expected here"));
      failure->is_short = true;
      return false;
    }

  if (form->reads)
    {
      uint64_t *values = values_of (form, given);
      bool ok = true;

      for (unsigned i = 0; i < form->noperands && ok; i++)
	if (form->operands[i].file < 0 && !given[i].is_number
	    && (form->reads >> i & 1))
	  ok = fail (failure, s, _("expected a constant"));
      if (ok && form->fits && !form->fits (values))
	ok = fail (failure, s, _("these operands do not fit together"));
      free (values);
      return ok;
    }
  return true;
}

/*** Making instructions.  ***/

struct pending_fix
{
  int fixup;
  const struct isa_number *number;
  expressionS expression;
};
struct made
{
  uint64_t word;
  struct pending_fix fixes[8];
  unsigned nfixes;
};

static void
add_fix (struct made *made, int fixup, const struct isa_number *number,
	 const expressionS *e)
{
  gas_assert (made->nfixes < ARRAY_SIZE (made->fixes));
  made->fixes[made->nfixes].fixup = fixup;
  made->fixes[made->nfixes].number = number;
  made->fixes[made->nfixes].expression = *e;
  made->nfixes++;
}

/* One operand of an instruction, into its word or as a fixup.  */

static bool
place (const struct isa_place *where, const struct isa_argument *argument,
       const struct isa_form *form, const struct given *given,
       symbolS **labels, struct made *made,
       struct failure *failure)
{
  const struct given *from = &given[argument->parameter];
  const char *at = from->at;
  const struct isa_number *number;
  int relocation = argument->relocation, fixup;
  int64_t value = argument->value;
  uint64_t bits = 0;
  expressionS label;
  const expressionS *e = &from->expression;

  if (where->number < 0)
    {
      bits = argument->kind == ISA_CONSTANT ? argument->value
					    : from->reg->index;
      made->word = isa_insert (where->field, made->word, bits);
      return true;
    }
  number = &isa_tables.numbers[where->number];

  switch (argument->kind)
    {
    case ISA_CONSTANT:
      if (!number_fits (number, value, &bits))
	abort ();
      break;

    case ISA_FIELD:
      if (!from->is_number)
	return fail (failure, at, _("expected a constant"));
      bits = ((uint64_t) from->number >> argument->low
	      & (~0ull >> (64 - isa_tables.fields[number->field].width)));
      break;

    case ISA_COMPUTED:
      {
	uint64_t *values = values_of (form, given);

	bits = argument->compute (values);
	free (values);
	break;
      }

    case ISA_PARAMETER:
      relocation = from->relocation;
      if (from->is_number)
	{
	  value = number->is_signed ? wrapped (from->number) : from->number;
	  if (!number_fits (number, value, &bits))
	    return out_of_range (failure, at, number);
	  break;
	}
      if (relocation >= 0 && e->X_op == O_constant
	  && !isa_tables.relocations[relocation].is_relative
	  && !isa_tables.relocations[relocation].is_got)
	{
	  bits = isa_tables.relocations[relocation].compute (e->X_add_number);
	  break;
	}
      fixup = find_fixup (number, relocation);
      if (fixup < 0)
	return (relocation < 0 ? out_of_range (failure, at, number)
		: fail (failure, at, _("%%%s cannot be used here"),
			isa_tables.relocations[relocation].name));
      add_fix (made, fixup, number, e);
      break;

    case ISA_RELOCATED:
      if (argument->is_label)
	{
	  memset (&label, 0, sizeof (label));
	  label.X_op = O_symbol;
	  label.X_add_symbol = labels[argument->value];
	  e = &label;
	}
      else if (from->relocation >= 0)
	return fail (failure, at, _("expected a symbol or a number"));
      else if (from->is_number
	       && !isa_tables.relocations[relocation].is_relative
	       && !isa_tables.relocations[relocation].is_got)
	{
	  bits = isa_tables.relocations[relocation].compute (from->number);
	  break;
	}
      fixup = find_fixup (number, relocation);
      if (fixup < 0)
	return fail (failure, at, _("expected a constant: object files have no"
				    " relocation for this"));
      add_fix (made, fixup, number, e);
      break;
    }
  made->word = isa_insert (number->field, made->word, bits);
  return true;
}

static bool
build (const struct isa_form *form, const struct given *given,
       symbolS **labels, struct made *made, struct failure *failure)
{
  for (unsigned s = 0; s < form->nsteps; s++)
    {
      const struct isa_step *step = &form->steps[s];
      const struct isa_instruction *insn
	= &isa_tables.instructions[step->instruction];

      made[s].word = (insn->match & insn->mask) | step->extra;
      made[s].nfixes = 0;
      for (unsigned i = 0; i < step->narguments; i++)
	if (!place (&insn->places[i], &step->arguments[i], form, given,
		    labels, &made[s], failure))
	  return false;
    }
  return true;
}

/* A jump whose length depends on the distance is in a frag of its own, with
   these as its subtype: the short form it may have, or -1, the fixup, and which
   of them it is now.  A branch may be a FAR one: the opposite, over a jump.  */
/* The last two are of one size here, and the linker makes them smaller: a call,
   of which JUMP_FIXUP is the number in the table of two words, and an alignment.  */
enum jump_size { SHORT, LONG, FAR, CALL, UPPER, ALIGNMENT, JUMP_SIZES };
#define JUMP_SUBTYPE(FORM, FIXUP, SIZE) \
  ((((FORM) + 1) * isa_tables.nfixups + (FIXUP)) * JUMP_SIZES + (SIZE))
#define JUMP_SIZE(SUBTYPE) ((enum jump_size) ((SUBTYPE) % JUMP_SIZES))
#define JUMP_FIXUP(SUBTYPE) ((SUBTYPE) / JUMP_SIZES % isa_tables.nfixups)
#define JUMP_FORM(SUBTYPE) \
  ((int) ((SUBTYPE) / JUMP_SIZES / isa_tables.nfixups) - 1)

/* What makes branch WORD the opposite one, or 0 if it is no branch.  */

static uint64_t
opposite (uint64_t word)
{
  for (unsigned i = 0; i < isa_tables.nlong_branches; i++)
    {
      const struct isa_variant *branch = &isa_tables.long_branches[i];
      const struct isa_instruction *insn
	= &isa_tables.instructions[branch->instruction];

      if ((word & insn->mask) == insn->match)
	return branch->flip;
    }
  return 0;
}

/* The jump of MADE, whose size depends on the distance; it begins as SIZE.  */

static void
emit_jump (const struct made *made, int form, enum jump_size size)
{
  const expressionS *e = &made->fixes[0].expression;
  bool simple = e->X_op == O_symbol;
  char *where;

  dwarf2_emit_insn (0);
  frag_grow (2 * ISA_INSN_BYTES);
  where = frag_more (0);
  md_number_to_chars (where, made->word, ISA_INSN_BYTES);
  frag_var (rs_machine_dependent, 2 * ISA_INSN_BYTES,
	    size == SHORT ? ISA_SHORT_BYTES : ISA_INSN_BYTES,
	    JUMP_SUBTYPE (form, made->fixes[0].fixup, size),
	    simple ? e->X_add_symbol : make_expr_symbol (e),
	    simple ? e->X_add_number : 0, where);
}

/* If the instruction in MADE is a branch, which may be far, put that there.  */

static bool
emit_branch (const struct made *made)
{
  if (made->nfixes != 1 || isa_tables.nlong_branches == 0
      || made->fixes[0].fixup != (int) isa_tables.branch_fixup
      || opposite (made->word) == 0)
    return false;
  emit_jump (made, -1, LONG);
  return true;
}

/*** What the linker may make shorter.  ***/

/* The number for gas of the relocation that does KIND with BITS bits, or
   BFD_RELOC_UNUSED.  */

static bfd_reloc_code_real_type
kind_code (enum isa_data_kind kind, unsigned bits)
{
  for (unsigned i = 0; i < isa_tables.ndata_relocations; i++)
    if (isa_tables.data_relocations[i].bits == bits
	&& isa_tables.data_relocations[i].kind == kind)
      return BFD_RELOC_UNUSED + 1 + isa_tables.nfixups + i;
  return BFD_RELOC_UNUSED;
}

/* That for a short form: the first is for branches, the second for jumps.  */

static bfd_reloc_code_real_type
short_code (int nth)
{
  for (unsigned i = 0; i < isa_tables.ndata_relocations; i++)
    if (isa_tables.data_relocations[i].kind == ISA_DATA_SHORT && nth-- == 0)
      return BFD_RELOC_UNUSED + 1 + isa_tables.nfixups + i;
  return BFD_RELOC_UNUSED;
}

/* The next SIZE bytes, which are there, are for the linker to make shorter.  */

static void
end_shrinking_frag (unsigned size, unsigned subtype, symbolS *symbol,
		    offsetT offset, char *where)
{
  frag_now->tc_frag_data.shrinks = true;
  seg_info (now_seg)->tc_segment_info_data.shrinks = true;
  frag_var (rs_machine_dependent, size, size, subtype, symbol, offset, where);
}

/* If the two steps in MADE jump to a symbol, let the linker know that one
   instruction may do.  */

static bool
emit_call (const struct made *made)
{
  const expressionS *e = &made[0].fixes[0].expression;
  int two = -1;
  bool is_jump = false;
  char *where;

  if (!may_shrink || made[0].nfixes != 1 || made[1].nfixes != 1
      || e->X_op != O_symbol)
    return false;
  for (unsigned i = 0; i < isa_tables.ntwo_words; i++)
    if ((int) isa_tables.two_words[i].first == made[0].fixes[0].fixup
	&& (int) isa_tables.two_words[i].second == made[1].fixes[0].fixup)
      two = i;
  for (unsigned i = 0; i < isa_tables.ndirect_jumps; i++)
    {
      const struct isa_instruction *insn
	= &isa_tables.instructions[isa_tables.direct_jumps[i].indirect];
      is_jump |= (made[1].word & insn->mask) == insn->match;
    }
  if (two < 0 || !is_jump)
    return false;
  dwarf2_emit_insn (0);
  frag_grow (2 * ISA_INSN_BYTES);
  where = frag_more (0);
  md_number_to_chars (where, made[0].word, ISA_INSN_BYTES);
  md_number_to_chars (where + ISA_INSN_BYTES, made[1].word, ISA_INSN_BYTES);
  end_shrinking_frag (2 * ISA_INSN_BYTES, JUMP_SUBTYPE (-1, two, CALL),
		      e->X_add_symbol, e->X_add_number, where);
  return true;
}

/* Is the relocation of FIXUP for a part of an address that does not have to be in
   the global offset table, nor of a thread-local variable?  */

static bool
is_of_address (int fixup)
{
  int i = fixup < (int) isa_tables.nfixups ? isa_tables.fixups[fixup].relocation : -1;

  return (i >= 0 && !isa_tables.relocations[i].is_got
	  && !isa_tables.relocations[i].is_thread
	  && isa_tables.fixups[fixup].elf_type > 0);
}

/* Is WORD that of instruction I?  */

static bool
is_instruction (uint64_t word, unsigned i)
{
  return ((word & isa_tables.instructions[i].mask)
	  == isa_tables.instructions[i].match);
}

/* If the step in MADE makes the upper part of an address, let the linker know that
   it may not be needed.  */

static bool
emit_upper (const struct made *made)
{
  const expressionS *e = &made->fixes[0].expression;
  char *where;

  if (!may_shrink || made->nfixes != 1 || e->X_op != O_symbol
      || !is_of_address (made->fixes[0].fixup))
    return false;
  for (unsigned i = 0; i < isa_tables.nupper_parts; i++)
    if (is_instruction (made->word, isa_tables.upper_parts[i]))
      {
	dwarf2_emit_insn (0);
	frag_grow (ISA_INSN_BYTES);
	where = frag_more (0);
	md_number_to_chars (where, made->word, ISA_INSN_BYTES);
	end_shrinking_frag (ISA_INSN_BYTES,
			    JUMP_SUBTYPE (-1, made->fixes[0].fixup, UPPER),
			    e->X_add_symbol, e->X_add_number, where);
	return true;
      }
  return false;
}

/* Does the step in MADE add the lower part to a register, for which the linker may
   take another one?  */

static bool
is_lower (const struct made *made)
{
  if (!may_shrink || made->nfixes != 1 || !is_of_address (made->fixes[0].fixup))
    return false;
  for (unsigned i = 0; i < isa_tables.nlower_parts; i++)
    if (is_instruction (made->word, isa_tables.lower_parts[i].instruction))
      return true;
  return false;
}

static void put_nops (char *, unsigned);

/* An alignment to 1 << POWER in code: as many instructions that do nothing as it
   may take, and the linker removes the rest.  Also where nothing before may get
   shorter: `ld -r' may put other code there.  And if something does, `.option
   norelax' does not keep this in its place.  */

bool
isa_do_align (int power, const char *fill ATTRIBUTE_UNUSED)
{
  unsigned size;
  char *where;

  if ((!may_shrink && !seg_info (now_seg)->tc_segment_info_data.shrinks)
      || !subseg_text_p (now_seg) || (1u << power) <= ISA_CODE_UNIT)
    return false;
  /* After data in code.  */
  frag_align (ffs (ISA_CODE_UNIT) - 1, 0, 0);
  size = (1u << power) - ISA_CODE_UNIT;
  frag_grow (size);
  where = frag_more (0);
  put_nops (where, size);
  end_shrinking_frag (size, JUMP_SUBTYPE (-1, 0, ALIGNMENT), section_symbol (absolute_section),
		      size, where);
  return true;
}

/* If INSTRUCTION, which became MADE, can be short, put that there.  FORM as in
   the shorten function.  */

static bool
emit_short (const struct made *made, const struct isa_instruction *instruction,
	    int form)
{
  uint64_t open = 0;
  unsigned word;
  int fixup = -1;
  char *where;

  if (ISA_SHORT_BYTES == 0 || (form < 0 && !may_shorten)
      || instruction->mask == 0 || made->nfixes > 1)
    return false;
  if (made->nfixes == 1)
    {
      fixup = made->fixes[0].fixup;
      if (isa_tables.fixups[fixup].relocation >= 0)
	return false;
      open = isa_insert (isa_tables.fixups[fixup].field, 0, ~(uint64_t) 0);
    }
  form = isa_tables.shorts.shorten (made->word, open, form, &word);
  if (form < 0)
    return false;
  if (fixup < 0)
    {
      dwarf2_emit_insn (0);
      where = frag_more (ISA_SHORT_BYTES);
      md_number_to_chars (where, word, ISA_SHORT_BYTES);
    }
  else
    emit_jump (made, form, SHORT);
  return true;
}

/* A symbol in whole bytes of the instruction at WHERE, as in data.  */

static void
fix_bytes (const char *where, const struct pending_fix *pending)
{
  const struct isa_field *field = &isa_tables.fields[pending->number->field];
  unsigned at = field->bits[1] / 8;
  bool pcrel = pending->number->is_relative;
  expressionS e = pending->expression;
  fixS *fix;

  /* The relocation is for the distance from these bytes, but the instruction
     counts from elsewhere.  */
  if (pcrel)
    e.X_add_number += (int) at - pending->number->bias;
  fix = fix_new_exp (frag_now, where - frag_now->fr_literal + at,
		     field->width / 8, &e, pcrel,
		     (bfd_reloc_code_real_type)
		     (BFD_RELOC_UNUSED + 1 + pending->fixup));
  if (pcrel)
    {
      fix->fx_no_overflow = 1;
      fix->fx_tcbit = 1;
    }
}

static void
emit (const struct isa_form *form, struct made *made, symbolS **labels)
{
  record_alignment (now_seg, ffs (ISA_CODE_UNIT) - 1);
  if (form->nsteps == 2 && emit_call (made))
    return;
  for (unsigned s = 0; s < form->nsteps; s++)
    {
      const struct isa_instruction *insn
	= &isa_tables.instructions[form->steps[s].instruction];
      char *where;

      frag_grow (ISA_INSN_BYTES);
      if (labels[s] != NULL)
	{
	  symbol_set_frag (labels[s], frag_now);
	  S_SET_SEGMENT (labels[s], now_seg);
	  S_SET_VALUE (labels[s], frag_now_fix ());
	}
      if (emit_short (&made[s], insn, form->short_form))
	continue;
      if (form->short_form >= 0)
	as_bad (_("these operands do not fit a short instruction"));
      else if (emit_branch (&made[s]) || emit_upper (&made[s]))
	continue;
      where = frag_more (insn->bytes);
      md_number_to_chars (where, made[s].word, insn->bytes);
      if (insn->legal && !insn->legal (made[s].word))
	as_warn (_("this is an illegal instruction: its operands do not meet"
		   " what the description requires"));
      for (unsigned i = 0; i < made[s].nfixes; i++)
	{
	  int index = made[s].fixes[i].fixup;
	  if (index >= (int) isa_tables.nfixups)
	    {
	      fix_bytes (where, &made[s].fixes[i]);
	      continue;
	    }
	  int relocation = isa_tables.fixups[index].relocation;
	  /* The distance of a paired relocation is not from here.  */
	  bool pcrel = (relocation < 0
			|| (isa_tables.relocations[relocation].is_relative
			    && !isa_tables.relocations[relocation].is_paired));
	  fixS *fix
	    = fix_new_exp (frag_now, where - frag_now->fr_literal,
			   ISA_INSN_BYTES, &made[s].fixes[i].expression, pcrel,
			   (bfd_reloc_code_real_type) (BFD_RELOC_UNUSED + 1
						       + index));
	  fix->fx_no_overflow = 1;
	  /* The linker wants to know this of a symbol from elsewhere too.  */
	  if (relocation >= 0 && isa_tables.relocations[relocation].is_thread
	      && fix->fx_addsy != NULL)
	    S_SET_THREAD_LOCAL (fix->fx_addsy);
	}
      if (is_lower (&made[s]))
	fix_new (frag_now, where - frag_now->fr_literal, 0,
		 section_symbol (absolute_section), 0, false,
		 kind_code (ISA_DATA_SHORTER, 0))->fx_no_overflow = 1;
      dwarf2_emit_insn (insn->bytes);
    }
}

void
md_assemble (char *text)
{
  char *end = text, *name;
  const struct isa_form *form;
  struct failure best;

  while (*end && !ISSPACE (*end))
    end++;
  name = xmemdup0 (text, end - text);
  for (char *p = name; *p; p++)
    *p = TOLOWER (*p);
  form = str_hash_find (forms, name);
  if (form == NULL)
    {
      as_bad (_("there is no instruction of this name: `%s'"), name);
      free (name);
      return;
    }
  free (name);

  best.at = NULL;
  /* First those whose text has every parenthesis that is written.  */
  int first = form - isa_tables.forms;
  bool any_weak = false, takes_weak = false;
  for (int i = first; i >= 0;
       i = next_form[i] >= 0 || takes_weak || !any_weak
	   ? next_form[i] : (takes_weak = true, first))
    {
      struct given *given;
      struct failure failure;
      bool ok;

      form = &isa_tables.forms[i];
      given = XNEWVEC (struct given, form->noperands + 1);
      bool is_weak;
      ok = match (form, end, given, &is_weak, &failure);
      if (ok && is_weak && !takes_weak)
	{
	  any_weak = true;
	  free (given);
	  continue;
	}
      if (ok)
	{
	  symbolS **labels = XCNEWVEC (symbolS *, form->nsteps);
	  struct made *made = XNEWVEC (struct made, form->nsteps);

	  for (unsigned s = 0; s < form->nsteps; s++)
	    for (unsigned a = 0; a < form->steps[s].narguments; a++)
	      {
		const struct isa_argument *argument
		  = &form->steps[s].arguments[a];
		if (argument->is_label && labels[argument->value] == NULL)
		  labels[argument->value]
		    = symbol_make (FAKE_LABEL_NAME);
	      }
	  ok = build (form, given, labels, made, &failure);
	  if (ok)
	    emit (form, made, labels);
	  free (labels);
	  free (made);
	}
      free (given);
      if (ok)
	return;
      /* The later form is the more general one.  */
      if (best.at == NULL || failure.at > best.at
	  || (failure.at == best.at && !failure.is_short))
	best = failure;
    }
  as_bad ("%s: `%s'", best.message, text);
}

/*** Jumps whose size depends on the distance.  ***/

/* The bits of short jump FRAG for DISTANCE; false if they do not fit.  */

static bool
short_distance (const fragS *frag, offsetT distance, unsigned *bits)
{
  const struct isa_fixup *fixup
    = &isa_tables.fixups[JUMP_FIXUP (frag->fr_subtype)];
  uint64_t field;

  return (isa_fits (fixup->field, fixup->shift, fixup->is_signed, distance,
		    &field)
	  && isa_tables.shorts.bits (JUMP_FORM (frag->fr_subtype),
				     isa_insert (fixup->field, 0, field),
				     isa_insert (fixup->field, 0,
						 ~(uint64_t) 0), bits));
}

/* The opposite of the branch in FRAG, over a jump: its size, and its bits in
   WORD.  It is short if the branch itself may be.  */

static int
opposite_branch (const fragS *frag, uint64_t *word)
{
  const struct isa_fixup *fixup
    = &isa_tables.fixups[JUMP_FIXUP (frag->fr_subtype)];
  uint64_t over;
  unsigned made;

  *word = bfd_get_bits (frag->fr_opcode, 8 * ISA_INSN_BYTES, false);
  *word ^= opposite (*word);
  if (JUMP_FORM (frag->fr_subtype) >= 0
      && isa_fits (fixup->field, fixup->shift, fixup->is_signed,
		   ISA_SHORT_BYTES + ISA_INSN_BYTES, &over)
      && isa_tables.shorts.shorten (isa_insert (fixup->field, *word, over), 0,
				    -1, &made) >= 0)
    {
      *word = made;
      return ISA_SHORT_BYTES;
    }
  if (!isa_fits (fixup->field, fixup->shift, fixup->is_signed,
		 2 * ISA_INSN_BYTES, &over))
    abort ();
  *word = isa_insert (fixup->field, *word, over);
  return ISA_INSN_BYTES;
}

static int
jump_size (const fragS *frag)
{
  uint64_t word;

  switch (JUMP_SIZE (frag->fr_subtype))
    {
    case CALL:
    case UPPER:
    case ALIGNMENT:
      return frag->fr_var;
    case SHORT:
      return ISA_SHORT_BYTES;
    case LONG:
      return ISA_INSN_BYTES;
    default:
      return opposite_branch (frag, &word) + ISA_INSN_BYTES;
    }
}

/* Is it a branch, which has the largest form too?  */

static bool
may_be_far (const fragS *frag)
{
  return (isa_tables.nlong_branches != 0
	  && JUMP_FIXUP (frag->fr_subtype) == isa_tables.branch_fixup
	  && opposite (bfd_get_bits (frag->fr_opcode, 8 * ISA_INSN_BYTES,
				     false)) != 0);
}

/* Make the jump in FRAG larger until it reaches DISTANCE.  */

static void
grow_jump (fragS *frag, offsetT distance)
{
  const struct isa_fixup *fixup
    = &isa_tables.fixups[JUMP_FIXUP (frag->fr_subtype)];
  uint64_t field;
  unsigned bits;

  if (JUMP_SIZE (frag->fr_subtype) == SHORT
      && !short_distance (frag, distance, &bits))
    frag->fr_subtype += LONG - SHORT;
  /* One to what is no multiple of its unit is an error in either form.  */
  if (JUMP_SIZE (frag->fr_subtype) == LONG && may_be_far (frag)
      && !isa_fits (fixup->field, fixup->shift, fixup->is_signed, distance,
		    &field)
      && (distance & (((offsetT) 1 << fixup->shift) - 1)) == 0)
    frag->fr_subtype += FAR - LONG;
}

/* Is the distance to its target known here, unless the linker removes
   something?  */

static bool
is_near_by (const fragS *frag, segT seg)
{
  return (S_GET_SEGMENT (frag->fr_symbol) == seg
	  && !S_IS_WEAK (frag->fr_symbol));
}

/* It begins small, unless a relocation is needed.  */

int
md_estimate_size_before_relax (fragS *frag, segT seg)
{
  if (JUMP_SIZE (frag->fr_subtype) >= CALL)
    return frag->fr_var;
  /* Short ones have none.  */
  if (JUMP_SIZE (frag->fr_subtype) == SHORT
      && (!is_near_by (frag, seg) || S_FORCE_RELOC (frag->fr_symbol, true)))
    frag->fr_subtype += LONG - SHORT;
  if (JUMP_SIZE (frag->fr_subtype) == LONG && !is_near_by (frag, seg)
      && may_be_far (frag))
    frag->fr_subtype += FAR - LONG;
  return frag->fr_var = jump_size (frag);
}

/* It never becomes smaller again, so this comes to an end.  */

long
isa_relax_frag (segT seg, fragS *frag, long stretch)
{
  int before = jump_size (frag);
  addressT target, address = frag->fr_address + frag->fr_fix;
  fragS *to;

  if (JUMP_SIZE (frag->fr_subtype) >= FAR || !is_near_by (frag, seg))
    return 0;
  to = symbol_get_frag (frag->fr_symbol);
  target = S_GET_VALUE (frag->fr_symbol) + frag->fr_offset;
  /* As relax_frag does: what is not reached yet in this pass moves as we did,
     but for an alignment before it.  */
  if (stretch != 0 && to->relax_marker != frag->relax_marker)
    {
      if (stretch < 0 || to->region == frag->region)
	target += stretch;
      else if (target < address)
	return 0;
    }
  grow_jump (frag, target - address);
  frag->fr_var = jump_size (frag);
  return frag->fr_var - before;
}

/* FRAG gets a relocation with CODE at WHERE.  */

static void
relocate_frag (fragS *frag, long where, int size, symbolS *symbol, offsetT offset,
	       bfd_reloc_code_real_type code)
{
  fixS *fix = fix_new (frag, where, size, symbol, offset, false, code);

  fix->fx_file = frag->fr_file;
  fix->fx_line = frag->fr_line;
  fix->fx_no_overflow = 1;
}

static void
convert_shrinking_frag (fragS *frag)
{
  long where = frag->fr_opcode - frag->fr_literal;
  int size = frag->fr_var;

  if (JUMP_SIZE (frag->fr_subtype) != ALIGNMENT)
    {
      unsigned n = JUMP_FIXUP (frag->fr_subtype);

      if (JUMP_SIZE (frag->fr_subtype) == CALL)
	n += isa_tables.nfixups + isa_tables.ndata_relocations;
      relocate_frag (frag, where, size, frag->fr_symbol, frag->fr_offset,
		     BFD_RELOC_UNUSED + 1 + n);
      relocate_frag (frag, where, 0, section_symbol (absolute_section), 0,
		     kind_code (ISA_DATA_SHORTER, 0));
    }
  else
    relocate_frag (frag, where, 0, section_symbol (absolute_section), size,
		   kind_code (ISA_DATA_PADDING, 0));
  frag->fr_fix += size;
  frag->fr_var = 0;
}

void
md_convert_frag (bfd *abfd ATTRIBUTE_UNUSED, segT seg ATTRIBUTE_UNUSED,
		 fragS *frag)
{
  char *where = frag->fr_opcode;

  if (JUMP_SIZE (frag->fr_subtype) >= CALL)
    {
      convert_shrinking_frag (frag);
      return;
    }

  uint64_t word = bfd_get_bits (where, 8 * ISA_INSN_BYTES, false);
  int form = JUMP_FORM (frag->fr_subtype);
  int fixup = JUMP_FIXUP (frag->fr_subtype);
  int size = jump_size (frag);
  unsigned made, bits;

  if (JUMP_SIZE (frag->fr_subtype) != SHORT)
    {
      if (JUMP_SIZE (frag->fr_subtype) == FAR)
	{
	  int first = opposite_branch (frag, &word);

	  md_number_to_chars (where, word, first);
	  where += first;
	  md_number_to_chars (where, isa_tables.long_jump, ISA_INSN_BYTES);
	  fixup = isa_tables.jump_fixup;
	}
      fixS *fix = fix_new (frag, where - frag->fr_literal, ISA_INSN_BYTES,
			   frag->fr_symbol, frag->fr_offset, true,
			   (bfd_reloc_code_real_type) (BFD_RELOC_UNUSED + 1
						       + fixup));
      fix->fx_file = frag->fr_file;
      fix->fx_line = frag->fr_line;
      fix->fx_no_overflow = 1;
    }
  else
    {
      if (isa_tables.shorts.shorten
	    (word, isa_insert (isa_tables.fixups[fixup].field, 0,
			       ~(uint64_t) 0), form, &made) < 0
	  || !short_distance (frag,
			      (S_GET_VALUE (frag->fr_symbol) + frag->fr_offset
			       - frag->fr_address - frag->fr_fix), &bits))
	abort ();
      md_number_to_chars (where, made | bits, ISA_SHORT_BYTES);
      if (symbol_get_frag (frag->fr_symbol)->tc_frag_data.shrinks_before
	  != frag->tc_frag_data.shrinks_before)
	relocate_frag (frag, where - frag->fr_literal, ISA_SHORT_BYTES,
		       frag->fr_symbol, frag->fr_offset,
		       short_code (fixup == (int) isa_tables.branch_fixup
				   ? 0 : 1));
    }
  frag->fr_fix += size;
  frag->fr_var = 0;
}

/*** Fixups.  ***/

static const struct isa_fixup *
fixup_of (const fixS *fix)
{
  return (fix->fx_r_type > BFD_RELOC_UNUSED
	  && (unsigned) fix->fx_r_type - BFD_RELOC_UNUSED <= isa_tables.nfixups
	  ? &isa_tables.fixups[fix->fx_r_type - BFD_RELOC_UNUSED - 1] : NULL);
}

/* Is FIX one of those that only the linker can do?  */

static bool
is_for_linker (const fixS *fix)
{
  unsigned number = fix->fx_r_type - BFD_RELOC_UNUSED - 1;

  if (fix->fx_r_type <= BFD_RELOC_UNUSED || number < isa_tables.nfixups)
    return false;
  number -= isa_tables.nfixups;
  return (number >= isa_tables.ndata_relocations
	  || isa_tables.data_relocations[number].kind >= ISA_DATA_SUM);
}

int
isa_force_relocation (fixS *fix)
{
  const struct isa_fixup *fixup = fixup_of (fix);

  return ((fixup != NULL && fixup->relocation >= 0)
	  || is_for_linker (fix)
	  || generic_force_reloc (fix));
}

/* The number of the relocation that does KIND with the data of FIX, or
   BFD_RELOC_UNUSED.  */

static bfd_reloc_code_real_type
data_code (const fixS *fix, enum isa_data_kind kind)
{
  return kind_code (kind, 8u * fix->fx_size);
}

/* Can the linker put a distance between two symbols where FIX is?  */

int
isa_has_difference (fixS *fix)
{
  return (fixup_of (fix) == NULL
	  && (fix->fx_subsy == NULL
	      || S_GET_SEGMENT (fix->fx_subsy) != reg_section)
	  && (fix->fx_addsy == NULL
	      || S_GET_SEGMENT (fix->fx_addsy) != reg_section)
	  && data_code (fix, ISA_DATA_SUM) != BFD_RELOC_UNUSED
	  && data_code (fix, ISA_DATA_DIFFERENCE) != BFD_RELOC_UNUSED);
}

long
md_pcrel_from (fixS *fix)
{
  return fix->fx_frag->fr_address + fix->fx_where;
}

void
md_apply_fix (fixS *fix, valueT *value, segT seg)
{
  const struct isa_fixup *fixup = fixup_of (fix);
  char *where = fix->fx_frag->fr_literal + fix->fx_where;

  if (fix->fx_addsy == NULL && !fix->fx_pcrel
      && (fixup == NULL || fixup->relocation < 0))
    fix->fx_done = 1;
  if (is_for_linker (fix))
    return;
  if (!fix->fx_done)
    {
      /* Without a relocation for the distance from here, that from the start of
	 the section and this place in it.  */
      if (fixup == NULL && fix->fx_pcrel && fix->fx_subsy == NULL
	  && data_code (fix, ISA_DATA_DISTANCE) == BFD_RELOC_UNUSED
	  && isa_has_difference (fix))
	fix->fx_subsy = section_symbol (seg);
      return;
    }
  if (fixup == NULL)
    {
      offsetT half = (offsetT) 1 << (8 * fix->fx_size - 1);

      if (fix->fx_tcbit && fix->fx_size < ISA_ADDRESS_BITS / 8
	  && ((offsetT) *value < -half || (offsetT) *value >= half))
	as_bad_where (fix->fx_file, fix->fx_line,
		      _("this target is too far away"));
      md_number_to_chars (where, *value, fix->fx_size);
      return;
    }

  uint64_t bits;
  if (!isa_fits (fixup->field, fixup->shift, fixup->is_signed,
		 (offsetT) *value, &bits))
    as_bad_where (fix->fx_file, fix->fx_line,
		  *value & (((valueT) 1 << fixup->shift) - 1)
		  ? _("this target is not aligned")
		  : _("this target is too far away"));
  else
    md_number_to_chars (where,
			isa_insert (fixup->field,
				    bfd_get_bits (where, 8 * ISA_INSN_BYTES,
						  false),
				    bits),
			ISA_INSN_BYTES);
}

/* A relocation for symbol TO, plus MORE, with CODE at FIX.  */

static arelent *
new_relocation (fixS *fix, bfd_reloc_code_real_type code, symbolS *to,
		offsetT more)
{
  arelent *rel = notes_alloc (sizeof (arelent));

  rel->howto = bfd_reloc_type_lookup (stdoutput, code);
  if (rel->howto == NULL)
    {
      as_bad_where (fix->fx_file, fix->fx_line,
		    _("an object file has no relocation for this symbol"
		      " here"));
      return NULL;
    }
  rel->sym_ptr_ptr = notes_alloc (sizeof (asymbol *));
  *rel->sym_ptr_ptr = symbol_get_bfdsym (to);
  rel->address = fix->fx_frag->fr_address + fix->fx_where;
  rel->addend = more;
  return rel;
}

arelent **
tc_gen_reloc (asection *section ATTRIBUTE_UNUSED, fixS *fix)
{
  static arelent *rels[MAX_RELOC_EXPANSION + 1];
  bfd_reloc_code_real_type code = fix->fx_r_type;

  rels[0] = rels[1] = NULL;
  if (fix->fx_subsy != NULL)
    {
      rels[0] = new_relocation (fix, data_code (fix, ISA_DATA_SUM),
				fix->fx_addsy, fix->fx_offset);
      rels[1] = new_relocation (fix, data_code (fix, ISA_DATA_DIFFERENCE),
				fix->fx_subsy,
				fix->fx_pcrel ? md_pcrel_from (fix) : 0);
      return rels;
    }
  if (fix->fx_pcrel && fixup_of (fix) == NULL)
    code = data_code (fix, ISA_DATA_DISTANCE);
  rels[0] = new_relocation (fix, code, fix->fx_addsy, fix->fx_offset);
  return rels;
}

/*** Distances that change when the linker makes code shorter.  ***/

/* Do the frags of these symbols, of one section, have something between them that
   may shrink?  */

bool
isa_changes_distance (const symbolS *a, const symbolS *b)
{
  return (ISA_SHRINKS
	  && (symbol_get_frag (a)->tc_frag_data.shrinks_before
	      != symbol_get_frag (b)->tc_frag_data.shrinks_before));
}

bool
isa_changes_fix (const symbolS *symbol, const fixS *fix)
{
  return (ISA_SHRINKS
	  && (symbol_get_frag (symbol)->tc_frag_data.shrinks_before
	      != fix->fx_frag->tc_frag_data.shrinks_before));
}

/* May the symbol of FIX become that of its section, and a number?  Not in code, if
   the linker may make any shorter: by `ld -r' this section may get such code, too.  */

bool
isa_fix_adjustable (const fixS *fix)
{
  segT sec = S_GET_SEGMENT (fix->fx_addsy);

  return (fix->fx_r_type <= BFD_RELOC_UNUSED
	  && !(ISA_SHRINKS && SEG_NORMAL (sec)
	       && (bfd_section_flags (sec) & SEC_CODE) != 0));
}

static void
count_shrinking (bfd *abfd ATTRIBUTE_UNUSED, asection *sec,
		 void *unused ATTRIBUTE_UNUSED)
{
  segment_info_type *info = seg_info (sec);
  unsigned count = 0;

  if (info == NULL || !info->tc_segment_info_data.shrinks)
    return;
  for (frchainS *chain = info->frchainP; chain != NULL; chain = chain->frch_next)
    for (fragS *frag = chain->frch_root; frag != NULL; frag = frag->fr_next)
      {
	frag->tc_frag_data.shrinks_before = count;
	count += frag->tc_frag_data.shrinks;
      }
}

/* Before the line table and those for unwinding are written.  */

void
isa_finish (void)
{
  bfd_map_over_sections (stdoutput, count_shrinking, NULL);
}

/* Numbers whose size gas chooses: in LEB128, and steps of the address in the
   tables for unwinding.  */
static struct number
{
  asection *sec;
  fragS *frag;
  long where;			/* In FRAG, or for a step in OPCODE's.  */
  fragS *opcode;		/* 0: LEB128.  */
  symbolS *plus, *minus;
  offsetT more;
  struct number *next;
} *numbers;

/* If E is a distance in code that will change.  */

static bool
is_changing (const expressionS *e)
{
  return (e->X_op == O_subtract
	  && S_GET_SEGMENT (e->X_add_symbol) == S_GET_SEGMENT (e->X_op_symbol)
	  && SEG_NORMAL (S_GET_SEGMENT (e->X_add_symbol))
	  && isa_changes_distance (e->X_add_symbol, e->X_op_symbol));
}

static bool
is_computed (symbolS *symbol)
{
  return S_GET_SEGMENT (symbol) == expr_section;
}

/* Is there such a distance anywhere in the value of SYMBOL?  */

static bool
has_changing (symbolS *symbol, int depth)
{
  const expressionS *e;

  if (symbol == NULL || depth > 20 || !is_computed (symbol))
    return false;
  e = symbol_get_value_expression (symbol);
  return (is_changing (e) || has_changing (e->X_add_symbol, depth + 1)
	  || has_changing (e->X_op_symbol, depth + 1));
}

/* If E is A + (B - A), as gas says where a function ends, make it B.  */

static void
simplify_sum (expressionS *e)
{
  const expressionS *distance;

  if (e->X_op != O_add || !is_computed (e->X_op_symbol))
    return;
  distance = symbol_get_value_expression (e->X_op_symbol);
  if (distance->X_op == O_subtract
      && !is_computed (e->X_add_symbol) && !is_computed (distance->X_op_symbol)
      && (symbol_get_frag (distance->X_op_symbol)
	  == symbol_get_frag (e->X_add_symbol))
      && (S_GET_VALUE (distance->X_op_symbol) == S_GET_VALUE (e->X_add_symbol)))
    {
      e->X_op = O_symbol;
      e->X_add_symbol = distance->X_add_symbol;
      e->X_add_number += distance->X_add_number;
    }
}

static void
find_changing (bfd *abfd ATTRIBUTE_UNUSED, asection *sec,
	       void *unused ATTRIBUTE_UNUSED)
{
  segment_info_type *info = seg_info (sec);

  if (info == NULL)
    return;
  for (frchainS *chain = info->frchainP; chain != NULL; chain = chain->frch_next)
    {
      for (fixS *fix = chain->fix_root; fix != NULL; fix = fix->fx_next)
	{
	  /* A name for a distance.  */
	  while (fix->fx_addsy != NULL && fix->fx_subsy == NULL && !fix->fx_pcrel
		 && is_computed (fix->fx_addsy))
	    {
	      expressionS *e = symbol_get_value_expression (fix->fx_addsy);

	      simplify_sum (e);
	      if (e->X_op != O_symbol && !is_changing (e))
		break;
	      if (e->X_op == O_subtract)
		fix->fx_subsy = e->X_op_symbol;
	      fix->fx_offset += e->X_add_number;
	      fix->fx_addsy = e->X_add_symbol;
	    }
	  if (has_changing (fix->fx_addsy, 0) || has_changing (fix->fx_subsy, 0))
	    as_bad_where (fix->fx_file, fix->fx_line,
			  _("this is computed from a distance that the linker"
			    " may change: put `.option norelax' before the code"));
	}
      for (fragS *frag = chain->frch_root; frag != NULL; frag = frag->fr_next)
	{
	  const expressionS *e;
	  struct number *number;

	  if (frag->fr_type == rs_org && frag->tc_frag_data.shrinks_before != 0
	      && (frag->fr_symbol == NULL
		  || S_GET_SEGMENT (frag->fr_symbol) == absolute_section))
	    as_bad_where (frag->fr_file, frag->fr_line,
			  _("the linker may change how far this is from the"
			    " start: put `.option norelax' before the code"));
	  if (frag->fr_symbol == NULL
	      || (frag->fr_type != rs_leb128 && frag->fr_type != rs_cfa
		  && frag->fr_type != rs_space && frag->fr_type != rs_org))
	    continue;
	  if (frag->fr_type == rs_org
	      ? (S_GET_SEGMENT (frag->fr_symbol) == sec
		 && (symbol_get_frag (frag->fr_symbol)
		     ->tc_frag_data.shrinks_before
		     != frag->tc_frag_data.shrinks_before))
	      : frag->fr_type == rs_space && has_changing (frag->fr_symbol, 0))
	    as_bad_where (frag->fr_file, frag->fr_line,
			  _("this size depends on a distance that the linker"
			    " may change: put `.option norelax' before the code"));
	  if ((frag->fr_type != rs_leb128 && frag->fr_type != rs_cfa)
	      || !is_computed (frag->fr_symbol))
	    continue;
	  e = symbol_get_value_expression (frag->fr_symbol);
	  if (!is_changing (e))
	    {
	      if (has_changing (frag->fr_symbol, 0))
		as_bad_where (frag->fr_file, frag->fr_line,
			      _("this is computed from a distance that the linker"
				" may change: put `.option norelax' before the"
				" code"));
	      continue;
	    }
	  if (frag->fr_type == rs_leb128 && frag->fr_subtype != 0)
	    as_bad_where (frag->fr_file, frag->fr_line,
			  _("the linker may change this distance, and has no"
			    " relocation for a signed one in LEB128"));
	  number = notes_alloc (sizeof (*number));
	  number->sec = sec;
	  number->frag = frag;
	  number->where = frag->fr_fix;
	  number->opcode = NULL;
	  if (frag->fr_type == rs_cfa)
	    {
	      number->opcode = (fragS *) frag->fr_opcode;
	      number->where = frag->fr_offset;
	    }
	  number->plus = e->X_add_symbol;
	  number->minus = e->X_op_symbol;
	  number->more = e->X_add_number;
	  number->next = numbers;
	  numbers = number;
	}
    }
}

void
isa_before_output (void)
{
  if (!ISA_SHRINKS)
    return;
  bfd_map_over_sections (stdoutput, count_shrinking, NULL);
  bfd_map_over_sections (stdoutput, find_changing, NULL);
}

/* Now their sizes are known, and stay.  */

void
isa_after_relax (void)
{
  segT seg = now_seg;
  subsegT subseg = now_subseg;

  for (struct number *number = numbers; number != NULL; number = number->next)
    {
      fragS *frag = number->frag;
      long where = number->where;
      unsigned bits = 0;

      if (number->opcode != NULL)
	{
	  char *opcode = number->opcode->fr_literal + where;

	  if ((*opcode & 0xc0) == DW_CFA_advance_loc)
	    {
	      frag = number->opcode;
	      bits = 6;
	    }
	  else if (*opcode == DW_CFA_advance_loc1
		   || *opcode == DW_CFA_advance_loc2
		   || *opcode == DW_CFA_advance_loc4)
	    {
	      bits = (*opcode == DW_CFA_advance_loc1 ? 8
		      : *opcode == DW_CFA_advance_loc2 ? 16 : 32);
	      where = frag->fr_fix - bits / 8;
	    }
	  else
	    continue;
	}
      subseg_change (number->sec, 0);
      relocate_frag (frag, where, (bits + 7) / 8, number->plus, number->more,
		     kind_code (ISA_DATA_SET, bits));
      relocate_frag (frag, where, (bits + 7) / 8, number->minus, 0,
		     kind_code (ISA_DATA_DIFFERENCE, bits));
    }
  if (numbers != NULL)
    subseg_change (seg, subseg);
}

/*** The rest.  ***/

const char *
md_atof (int type, char *to, int *size)
{
  return ieee_md_atof (type, to, size, false);
}

/* SIZE bytes of `nop' at WHERE, whole instructions.  */

static void
put_nops (char *where, unsigned size)
{
  if (ISA_SHORT_BYTES && size % ISA_INSN_BYTES != 0)
    {
      unsigned word = 0;

      if (isa_tables.shorts.shorten (ISA_NOP, 0, -1, &word) < 0)
	as_bad (_("there is no short `nop' for this gap"));
      md_number_to_chars (where, word, ISA_SHORT_BYTES);
      where += ISA_SHORT_BYTES;
      size -= ISA_SHORT_BYTES;
    }
  for (; size != 0; where += ISA_INSN_BYTES, size -= ISA_INSN_BYTES)
    md_number_to_chars (where, ISA_NOP, ISA_INSN_BYTES);
}

/* Zeros up to the first whole instruction, where there is nothing to run; then
   what `nop' stands for.  */

void
isa_handle_align (fragS *frag)
{
  addressT count;
  unsigned odd;
  char *where;

  if (frag->fr_type != rs_align_code)
    return;
  count = frag->fr_next->fr_address - frag->fr_address - frag->fr_fix;
  odd = count % ISA_CODE_UNIT;
  where = frag->fr_literal + frag->fr_fix;
  memset (where, 0, odd);
  if (ISA_SHORT_BYTES && (count - odd) % ISA_INSN_BYTES != 0)
    {
      unsigned word = 0;

      if (isa_tables.shorts.shorten (ISA_NOP, 0, -1, &word) < 0)
	as_bad_where (frag->fr_file, frag->fr_line,
		      _("there is no short `nop' for this gap"));
      md_number_to_chars (where + odd, word, ISA_SHORT_BYTES);
      odd += ISA_SHORT_BYTES;
    }
  md_number_to_chars (where + odd, ISA_NOP, ISA_NOP_BYTES);
  if ((!ISA_HAVE_NOP && count > odd) || (count - odd) % ISA_NOP_BYTES != 0)
    as_bad_where (frag->fr_file, frag->fr_line,
		  _("the description has no `nop' for this gap"));
  frag->fr_fix += odd;
  frag->fr_var = ISA_NOP_BYTES;
}

#if ISA_STACK_POINTER >= 0
void
isa_cfi_frame_initial_instructions (void)
{
  cfi_add_CFA_def_cfa_register (ISA_STACK_POINTER);
}

int
isa_regname_to_dw2regnum (char *name)
{
  const struct isa_register *reg = str_hash_find (registers, name);

  return reg == NULL ? -1 : (int) (isa_tables.files[reg->file].dwarf
				   + reg->index);
}
#endif
