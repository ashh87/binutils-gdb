/* ELF for an instruction set from a description.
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

/* The linker knows a relocation only by what the description says: which field
   it fills, and with which function of the address.  So there is nothing here
   about any one instruction set, and an object with a relocation that the
   description does not have cannot be linked.  Static programs only.  */

#include "sysdep.h"
#include "bfd.h"
#include "libbfd.h"
#include "elf-bfd.h"
#include "opcode/isa.h"
#include "isa-tables.h"

#define ISA_RELOCS 256

static struct reloc_howto_struct isa_howtos[ISA_RELOCS];

/* For each: the fixup or the relocation of data that it is, or -1.  */
static short isa_fixup_of[ISA_RELOCS], isa_data_of[ISA_RELOCS];

static void
isa_init_howtos (void)
{
  static bool done;

  if (done)
    return;
  done = true;
  for (unsigned i = 0; i < ISA_RELOCS; i++)
    isa_fixup_of[i] = isa_data_of[i] = -1;

  /* In all of ELF, 0 is no relocation.  */
  isa_howtos[0].name = "R_ISA_NONE";
  isa_howtos[0].special_function = bfd_elf_generic_reloc;

  for (unsigned i = 0; i < isa_tables.nfixups; i++)
    {
      const struct isa_fixup *fixup = &isa_tables.fixups[i];
      const struct isa_field *field = &isa_tables.fields[fixup->field];

      if (fixup->elf_type <= 0 || fixup->elf_type >= ISA_RELOCS)
	continue;
      isa_fixup_of[fixup->elf_type] = i;
      isa_howtos[fixup->elf_type] = (struct reloc_howto_struct)
	HOWTO (fixup->elf_type, 0, ISA_INSN_BYTES, field->width,
	       fixup->relocation < 0
	       || isa_tables.relocations[fixup->relocation].is_relative,
	       0, complain_overflow_dont, bfd_elf_generic_reloc,
	       fixup->name, false, 0, 0, false);
    }
  for (unsigned i = 0; i < isa_tables.ndata_relocations; i++)
    {
      const struct isa_data_relocation *data = &isa_tables.data_relocations[i];
      bfd_vma mask = ~(bfd_vma) 0 >> (64 - data->bits);

      if (data->elf_type <= 0 || data->elf_type >= ISA_RELOCS)
	continue;
      isa_data_of[data->elf_type] = i;
      isa_howtos[data->elf_type] = (struct reloc_howto_struct)
	HOWTO (data->elf_type, 0, (int) data->bits / 8, data->bits,
	       data->is_relative, 0, complain_overflow_bitfield,
	       bfd_elf_generic_reloc, data->name, false, 0, mask,
	       data->is_relative);
    }
}

static reloc_howto_type *
isa_howto (unsigned type)
{
  isa_init_howtos ();
  if (type >= ISA_RELOCS || isa_howtos[type].name == NULL)
    return NULL;
  return &isa_howtos[type];
}

/* gas numbers fixups from BFD_RELOC_UNUSED + 1.  */

static reloc_howto_type *
isa_reloc_type_lookup (bfd *abfd ATTRIBUTE_UNUSED,
		       bfd_reloc_code_real_type code)
{
  unsigned bits = 0;
  bool is_relative = false;

  switch (code)
    {
    case BFD_RELOC_NONE:
      return isa_howto (0);
    case BFD_RELOC_8_PCREL:
      is_relative = true;
      /* Fall through.  */
    case BFD_RELOC_8:
      bits = 8;
      break;
    case BFD_RELOC_16_PCREL:
      is_relative = true;
      /* Fall through.  */
    case BFD_RELOC_16:
      bits = 16;
      break;
    case BFD_RELOC_32_PCREL:
      is_relative = true;
      /* Fall through.  */
    case BFD_RELOC_CTOR:
    case BFD_RELOC_32:
      bits = 32;
      break;
    case BFD_RELOC_64_PCREL:
      is_relative = true;
      /* Fall through.  */
    case BFD_RELOC_64:
      bits = 64;
      break;
    default:
      if (code > BFD_RELOC_UNUSED
	  && code - BFD_RELOC_UNUSED - 1 < isa_tables.nfixups)
	{
	  int type
	    = isa_tables.fixups[code - BFD_RELOC_UNUSED - 1].elf_type;
	  return type < 0 ? NULL : isa_howto (type);
	}
      return NULL;
    }
  for (unsigned i = 0; i < isa_tables.ndata_relocations; i++)
    if (isa_tables.data_relocations[i].bits == bits
	&& isa_tables.data_relocations[i].is_relative == is_relative)
      return isa_howto (isa_tables.data_relocations[i].elf_type);
  return NULL;
}

static reloc_howto_type *
isa_reloc_name_lookup (bfd *abfd ATTRIBUTE_UNUSED, const char *name)
{
  isa_init_howtos ();
  for (unsigned i = 0; i < ISA_RELOCS; i++)
    if (isa_howtos[i].name != NULL && strcasecmp (isa_howtos[i].name, name) == 0)
      return &isa_howtos[i];
  return NULL;
}

static bool
isa_info_to_howto (bfd *abfd, arelent *cache, Elf_Internal_Rela *dst)
{
  unsigned type = ELF32_R_TYPE (dst->r_info);

  cache->howto = isa_howto (type);
  if (cache->howto == NULL)
    {
      _bfd_error_handler
	/* xgettext:c-format */
	(_("%pB: %s has no relocation of number %u in its description"),
	 abfd, ISA_NAME, type);
      bfd_set_error (bfd_error_bad_value);
      return false;
    }
  return true;
}

/* What `%name()' is that relocation TYPE belongs to, or NULL.  */

static const struct isa_relocation *
isa_relocation_of (unsigned type)
{
  int fixup;

  if (isa_howto (type) == NULL)
    return NULL;
  fixup = isa_fixup_of[type];
  if (fixup < 0 || isa_tables.fixups[fixup].relocation < 0)
    return NULL;
  return &isa_tables.relocations[isa_tables.fixups[fixup].relocation];
}

/* The global offset table: addresses that code loads instead of making them.
   A symbol's entry is counted here, placed below, and written when a
   relocation first needs it; the lowest bit of its offset says that it is.  */

static bool
isa_check_relocs (bfd *abfd, struct bfd_link_info *info,
		  asection *sec ATTRIBUTE_UNUSED,
		  const Elf_Internal_Rela *relocs)
{
  Elf_Internal_Shdr *symtab_hdr = &elf_symtab_hdr (abfd);
  struct elf_link_hash_table *htab = elf_hash_table (info);

  if (bfd_link_relocatable (info))
    return true;

  for (const Elf_Internal_Rela *rel = relocs;
       rel < relocs + sec->reloc_count; rel++)
    {
      unsigned long symndx = ELF32_R_SYM (rel->r_info);
      const struct isa_relocation *relocation
	= isa_relocation_of (ELF32_R_TYPE (rel->r_info));

      if (relocation == NULL || !relocation->is_got)
	continue;
      if (htab->dynobj == NULL)
	htab->dynobj = abfd;
      if (htab->sgot == NULL
	  && !_bfd_elf_create_got_section (htab->dynobj, info))
	return false;
      if (symndx >= symtab_hdr->sh_info)
	{
	  struct elf_link_hash_entry *h
	    = elf_sym_hashes (abfd)[symndx - symtab_hdr->sh_info];

	  while (h->root.type == bfd_link_hash_indirect
		 || h->root.type == bfd_link_hash_warning)
	    h = (struct elf_link_hash_entry *) h->root.u.i.link;
	  h->got.refcount += 1;
	  continue;
	}
      if (elf_local_got_refcounts (abfd) == NULL)
	{
	  elf_local_got_refcounts (abfd)
	    = bfd_zalloc (abfd, symtab_hdr->sh_info * sizeof (bfd_signed_vma));
	  if (elf_local_got_refcounts (abfd) == NULL)
	    return false;
	}
      elf_local_got_refcounts (abfd)[symndx] += 1;
    }
  return true;
}

static bool
isa_place_got_entry (struct elf_link_hash_entry *h, void *data)
{
  struct bfd_link_info *info = data;
  asection *got = elf_hash_table (info)->sgot;

  if (h->got.refcount > 0)
    {
      h->got.offset = got->size;
      got->size += 4;
    }
  else
    h->got.offset = (bfd_vma) -1;
  return true;
}

static bool
isa_late_size_sections (struct bfd_link_info *info)
{
  struct elf_link_hash_table *htab = elf_hash_table (info);
  asection *got = htab->sgot;

  if (got == NULL)
    return true;
  for (bfd *ibfd = info->input_bfds; ibfd != NULL; ibfd = ibfd->link.next)
    {
      bfd_signed_vma *local;

      if (bfd_get_flavour (ibfd) != bfd_target_elf_flavour
	  || (local = elf_local_got_refcounts (ibfd)) == NULL)
	continue;
      for (unsigned i = 0; i < elf_symtab_hdr (ibfd).sh_info; i++)
	if (local[i] > 0)
	  {
	    local[i] = got->size;
	    got->size += 4;
	  }
	else
	  local[i] = -1;
    }
  elf_link_hash_traverse (htab, isa_place_got_entry, info);

  got->contents = bfd_zalloc (htab->dynobj, got->size);
  got->alloced = 1;
  /* The others that came with it are for dynamic linking.  */
  if (htab->srelgot != NULL)
    htab->srelgot->flags |= SEC_EXCLUDE;
  if (htab->sgotplt != NULL && htab->sgotplt != got
      && (htab->hgot == NULL || !htab->hgot->ref_regular))
    {
      htab->sgotplt->size = 0;
      htab->sgotplt->flags |= SEC_EXCLUDE;
    }
  return got->size == 0 || got->contents != NULL;
}

/* The table is complete by then, but this must exist.  */

static bool
isa_finish_dynamic_sections (struct bfd_link_info *info ATTRIBUTE_UNUSED,
			     bfd_byte *buf ATTRIBUTE_UNUSED)
{
  return true;
}

/* The address of the entry of a symbol whose address is VALUE.  */

static bfd_vma
isa_got_entry (struct bfd_link_info *info, bfd *input_bfd,
	       struct elf_link_hash_entry *h, unsigned long symndx,
	       bfd_vma value)
{
  asection *got = elf_hash_table (info)->sgot;
  bfd_vma *offset = h != NULL ? &h->got.offset
			      : &elf_local_got_offsets (input_bfd)[symndx];

  if ((*offset & 1) == 0)
    {
      bfd_put_32 (info->output_bfd, value, got->contents + *offset);
      *offset |= 1;
    }
  return got->output_section->vma + got->output_offset + (*offset & ~1);
}

/* The relocation of the instruction at OFFSET that has the other part of an
   address relative to it.  Relocations are in the order of their places,
   mostly.  */

static Elf_Internal_Rela *
isa_find_pair (Elf_Internal_Rela *relocs, unsigned count, bfd_vma offset)
{
  unsigned low = 0, high = count;

  while (low < high)
    {
      unsigned middle = low + (high - low) / 2;
      if (relocs[middle].r_offset < offset)
	low = middle + 1;
      else
	high = middle;
    }
  for (unsigned n = 0; n < count; n++)
    {
      Elf_Internal_Rela *rel = &relocs[(low + n) % count];
      const struct isa_relocation *relocation;

      if (rel->r_offset != offset)
	continue;
      relocation = isa_relocation_of (ELF32_R_TYPE (rel->r_info));
      if (relocation != NULL && !relocation->is_paired
	  && (relocation->is_relative || relocation->is_got))
	return rel;
    }
  return NULL;
}

static bfd_vma
isa_get (bfd *abfd, unsigned bytes, bfd_byte *where)
{
  return bytes == 1 ? bfd_get_8 (abfd, where)
	 : bytes == 2 ? bfd_get_16 (abfd, where)
	 : bytes == 4 ? bfd_get_32 (abfd, where) : bfd_get_64 (abfd, where);
}

static void
isa_put (bfd *abfd, unsigned bytes, bfd_vma value, bfd_byte *where)
{
  if (bytes == 1)
    bfd_put_8 (abfd, value, where);
  else if (bytes == 2)
    bfd_put_16 (abfd, value, where);
  else if (bytes == 4)
    bfd_put_32 (abfd, value, where);
  else
    bfd_put_64 (abfd, value, where);
}

/* If the instruction at WHERE jumps to TARGET through a register, and that is
   near HERE, let it jump there itself: the pipeline knows sooner where that is.
   What gave the register its value stays, as others may use it.  */

static bool
isa_jump_directly (bfd *abfd, bfd_byte *where, bfd_vma here, bfd_vma target)
{
  uint64_t word = isa_get (abfd, ISA_INSN_BYTES, where), bits;

  for (unsigned i = 0; i < isa_tables.ndirect_jumps; i++)
    {
      const struct isa_direct_jump *jump = &isa_tables.direct_jumps[i];
      const struct isa_instruction *from
	= &isa_tables.instructions[jump->indirect];
      const struct isa_instruction *to = &isa_tables.instructions[jump->direct];
      const struct isa_fixup *fixup = &isa_tables.fixups[jump->fixup];

      if ((word & from->mask) != from->match
	  || !isa_fits (fixup->field, fixup->shift, fixup->is_signed,
			isa_decode (32, 0, true,
				    (target - here) & 0xffffffff), &bits))
	continue;
      word = isa_insert (jump->to, to->match, isa_extract (jump->from, word));
      word = isa_insert (fixup->field, word, bits);
      if (to->legal && !to->legal (word))
	continue;
      isa_put (abfd, ISA_INSN_BYTES, word, where);
      return true;
    }
  return false;
}

static int
isa_relocate_section (struct bfd_link_info *info, bfd *input_bfd,
		      asection *input_section, bfd_byte *contents,
		      Elf_Internal_Rela *relocs, Elf_Internal_Sym *local_syms,
		      asection **local_sections)
{
  Elf_Internal_Shdr *symtab_hdr = &elf_symtab_hdr (input_bfd);
  struct elf_link_hash_entry **sym_hashes = elf_sym_hashes (input_bfd);
  unsigned count = input_section->reloc_count;
  Elf_Internal_Rela *relend = relocs + count;
  bfd_vma start = (input_section->output_section->vma
		   + input_section->output_offset);
  /* What each is about: its symbol or an entry of the table, with the addend.
     A second relocation may want to know.  */
  bfd_vma *targets = NULL;
  bool ok = true;

  if (!bfd_link_relocatable (info))
    {
      targets = bfd_zmalloc (count * sizeof (*targets));
      if (targets == NULL && count != 0)
	return false;
    }

  for (Elf_Internal_Rela *rel = relocs; rel < relend; rel++)
    {
      unsigned type = ELF32_R_TYPE (rel->r_info);
      unsigned long symndx = ELF32_R_SYM (rel->r_info);
      reloc_howto_type *howto = isa_howto (type);
      const struct isa_relocation *relocation = isa_relocation_of (type);
      struct elf_link_hash_entry *h = NULL;
      asection *sec = NULL;
      bfd_vma value;

      if (howto == NULL)
	{
	  arelent unused;

	  isa_info_to_howto (input_bfd, &unused, rel);
	  ok = false;
	  continue;
	}
      if (symndx < symtab_hdr->sh_info)
	{
	  sec = local_sections[symndx];
	  value = _bfd_elf_rela_local_sym (info->output_bfd,
					   local_syms + symndx, &sec, rel);
	}
      else
	{
	  bool unresolved_reloc, warned, ignored;

	  RELOC_FOR_GLOBAL_SYMBOL (info, input_bfd, input_section, rel,
				   symndx, symtab_hdr, sym_hashes,
				   h, sec, value,
				   unresolved_reloc, warned, ignored);
	}
      if (sec != NULL && discarded_section (sec))
	RELOC_AGAINST_DISCARDED_SECTION (info, input_bfd, input_section,
					 rel, 1, relend, 0, howto, 0, contents);
      if (bfd_link_relocatable (info))
	continue;

      if (relocation != NULL && relocation->is_got)
	value = isa_got_entry (info, input_bfd, h, symndx, value);
      targets[rel - relocs] = value + rel->r_addend;
    }

  if (bfd_link_relocatable (info))
    return ok;

  for (Elf_Internal_Rela *rel = relocs; rel < relend; rel++)
    {
      unsigned type = ELF32_R_TYPE (rel->r_info);
      reloc_howto_type *howto = isa_howto (type);
      const struct isa_relocation *relocation = isa_relocation_of (type);
      bfd_vma value = targets[rel - relocs];
      bfd_vma here = start + rel->r_offset;
      bfd_byte *where = contents + rel->r_offset;
      const char *wrong = NULL;
      bool overflow = false;

      if (type == 0 || howto == NULL)
	continue;
      /* Not its size, which is less if entries of .eh_frame go.  */
      if (!bfd_reloc_offset_in_range (howto, input_bfd, input_section,
				      rel->r_offset))
	wrong = _("this relocation is outside of its section");
      else if (isa_data_of[type] >= 0)
	{
	  unsigned bits = howto->bitsize;

	  if (howto->pc_relative)
	    value -= here;
	  /* Addresses have 32 bits, and are the same modulo that.  */
	  if (bits < 32)
	    {
	      int64_t is = isa_decode (32, 0, true, value & 0xffffffff);
	      overflow = is < -(1ll << (bits - 1)) || is >= 1ll << bits;
	    }
	  else if (bits > 32)
	    value = (howto->pc_relative
		     ? (bfd_vma) isa_decode (32, 0, true, value & 0xffffffff)
		     : value & 0xffffffff);
	  isa_put (input_bfd, howto->size, value, where);
	}
      else
	{
	  const struct isa_fixup *fixup
	    = &isa_tables.fixups[isa_fixup_of[type]];
	  uint64_t bits = 0;

	  if (relocation == NULL)
	    overflow = !isa_fits (fixup->field, fixup->shift, fixup->is_signed,
				  isa_decode (32, 0, true,
					      (value - here) & 0xffffffff),
				  &bits);
	  else
	    {
	      if (relocation->is_thread)
		{
		  /* The thread pointer is at the start of the variables.  A
		     program without them may name one that is weak.  */
		  asection *tls = elf_hash_table (info)->tls_sec;
		  if (tls != NULL)
		    value -= tls->vma;
		}
	      else if (relocation->is_paired)
		{
		  /* The symbol is where the other part of the address is, and
		     that is relative to there.  */
		  Elf_Internal_Rela *pair
		    = isa_find_pair (relocs, count,
				     value - rel->r_addend - start);
		  if (pair == NULL)
		    wrong = _("nothing at the symbol gives the other part of"
			      " this address");
		  else if (info->disable_target_specific_optimizations <= 1
			   && !isa_relocation_of (ELF32_R_TYPE
						  (pair->r_info))->is_got
			   && isa_jump_directly (input_bfd, where, here,
						 targets[pair - relocs]))
		    continue;
		  else
		    value = targets[pair - relocs] - (value - rel->r_addend);
		}
	      else if (relocation->is_relative || relocation->is_got)
		value -= here;
	      bits = relocation->compute (value);
	    }
	  if (wrong == NULL && !overflow)
	    isa_put (input_bfd, howto->size,
		     isa_insert (fixup->field,
				 isa_get (input_bfd, howto->size, where), bits),
		     where);
	}

      if (wrong != NULL)
	{
	  info->callbacks->reloc_dangerous (info, wrong, input_bfd,
					    input_section, rel->r_offset);
	  ok = false;
	}
      if (overflow)
	{
	  unsigned long symndx = ELF32_R_SYM (rel->r_info);
	  struct elf_link_hash_entry *h = NULL;
	  const char *name = NULL;

	  if (symndx >= symtab_hdr->sh_info)
	    h = sym_hashes[symndx - symtab_hdr->sh_info];
	  else
	    name = bfd_elf_sym_name (input_bfd, symtab_hdr,
				     local_syms + symndx,
				     local_sections[symndx]);
	  info->callbacks->reloc_overflow (info, h ? &h->root : NULL, name,
					   howto->name, rel->r_addend,
					   input_bfd, input_section,
					   rel->r_offset);
	}
    }
  free (targets);
  return ok;
}

/* Flags are for people: which set an object is for is known by whoever links
   it.  The output has those of the description.  Only where functions take
   floating-point numbers is looked at, in objects that have some.  */

static bool
isa_merge_private_bfd_data (bfd *ibfd, struct bfd_link_info *info)
{
  bfd *obfd = info->output_bfd;
  flagword hard = ISA_ELF_NUMBER_FLAGS < 0 ? 0 : ISA_ELF_NUMBER_FLAGS;
  bool has_code = false;

  for (asection *sec = ibfd->sections; sec != NULL; sec = sec->next)
    has_code |= (sec->flags & SEC_CODE) != 0 && sec->size != 0;
  if (bfd_get_flavour (ibfd) != bfd_target_elf_flavour
      || elf_elfheader (ibfd)->e_machine != ISA_ELF_MACHINE || !has_code)
    return true;
  hard &= elf_elfheader (ibfd)->e_flags;
  if (!elf_flags_init (obfd))
    {
      elf_elfheader (obfd)->e_flags = ISA_ELF_FLAGS | hard;
      elf_flags_init (obfd) = true;
    }
  else if (elf_elfheader (obfd)->e_flags != (ISA_ELF_FLAGS | hard))
    {
      _bfd_error_handler
	(_("%pB: functions take floating-point numbers in registers for %s, "
	   "not as in the objects before it"),
	 ibfd, hard ? "these" : "integers");
      bfd_set_error (bfd_error_bad_value);
      return false;
    }
  return true;
}

#define ELF_ARCH		bfd_arch_isa
#define ELF_MACHINE_CODE	ISA_ELF_MACHINE
#define ELF_MAXPAGESIZE		0x1000

#define TARGET_LITTLE_SYM	isa_elf32_vec
#define TARGET_LITTLE_NAME	"elf32-isa"

#define elf_info_to_howto_rel			NULL
#define elf_info_to_howto			isa_info_to_howto
#define elf_backend_relocate_section		isa_relocate_section
#define elf_backend_check_relocs		isa_check_relocs
#define elf_backend_late_size_sections		isa_late_size_sections
#define elf_backend_finish_dynamic_sections	isa_finish_dynamic_sections

#define elf_backend_can_gc_sections		1
#define elf_backend_default_execstack		0
#define elf_backend_can_refcount		1
#define elf_backend_rela_normal			1
#define elf_backend_want_got_plt		0
#define elf_backend_got_header_size		0

#define bfd_elf32_bfd_reloc_type_lookup		isa_reloc_type_lookup
#define bfd_elf32_bfd_reloc_name_lookup		isa_reloc_name_lookup
#define bfd_elf32_bfd_merge_private_bfd_data	isa_merge_private_bfd_data

#include "elf32-target.h"
