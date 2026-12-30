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

/* elf64-isa.c is this file too, with another size.  */
#ifndef ISA_ELF_BITS
#define ISA_ELF_BITS 32
#endif
#if ISA_ELF_BITS == 64
#define ELF_R_SYM ELF64_R_SYM
#define ELF_R_TYPE ELF64_R_TYPE
#define ELF_R_INFO(sym, type) ELF64_R_INFO ((bfd_vma) (sym), type)
#define Elf_External_Rela Elf64_External_Rela
#else
#define ELF_R_SYM ELF32_R_SYM
#define ELF_R_TYPE ELF32_R_TYPE
#define ELF_R_INFO ELF32_R_INFO
#define Elf_External_Rela Elf32_External_Rela
#endif
/* Bytes of an address.  */
#define ISA_WORD (ISA_ADDRESS_BITS / 8)

/* VALUE as an address, or the distance between two: these wrap around.  */

static inline int64_t
isa_address (uint64_t value)
{
  return isa_decode (ISA_ADDRESS_BITS, 0, true,
		     value & (~0ull >> (64 - ISA_ADDRESS_BITS)));
}

#define ISA_RELOCS 256

static struct reloc_howto_struct isa_howtos[ISA_RELOCS];

/* For each: the fixup or the relocation of data that it is, or -1.  One for two
   instructions is the fixup of the first; and here is that of the second.  */
static short isa_fixup_of[ISA_RELOCS], isa_data_of[ISA_RELOCS];
static short isa_second_of[ISA_RELOCS];

static void
isa_init_howtos (void)
{
  static bool done;

  if (done)
    return;
  done = true;
  for (unsigned i = 0; i < ISA_RELOCS; i++)
    isa_fixup_of[i] = isa_data_of[i] = isa_second_of[i] = -1;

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
      bfd_vma mask = data->bits ? ~(bfd_vma) 0 >> (64 - data->bits) : 0;

      if (data->elf_type <= 0 || data->elf_type >= ISA_RELOCS)
	continue;
      isa_data_of[data->elf_type] = i;
      isa_howtos[data->elf_type] = (struct reloc_howto_struct)
	HOWTO (data->elf_type, 0,
	       (data->kind == ISA_DATA_SHORT ? ISA_SHORT_BYTES
		: (int) (data->bits + 7) / 8), data->bits,
	       data->kind == ISA_DATA_DISTANCE, 0, complain_overflow_bitfield,
	       bfd_elf_generic_reloc, data->name, false, 0, mask,
	       data->kind == ISA_DATA_DISTANCE);
    }
  for (unsigned i = 0; i < isa_tables.ntwo_words; i++)
    {
      const struct isa_two_words *two = &isa_tables.two_words[i];

      isa_fixup_of[two->elf_type] = two->first;
      isa_second_of[two->elf_type] = two->second;
      isa_howtos[two->elf_type] = (struct reloc_howto_struct)
	HOWTO (two->elf_type, 0, 2 * ISA_INSN_BYTES, 2 * 8 * ISA_INSN_BYTES,
	       true, 0, complain_overflow_dont, bfd_elf_generic_reloc,
	       two->name, false, 0, 0, false);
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

/* gas numbers fixups from BFD_RELOC_UNUSED + 1, and what can happen to data after
   them.  */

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
      code -= isa_tables.nfixups;
      if (code > BFD_RELOC_UNUSED
	  && code - BFD_RELOC_UNUSED - 1 < isa_tables.ndata_relocations)
	return isa_howto (isa_tables.data_relocations[code - BFD_RELOC_UNUSED
						      - 1].elf_type);
      code -= isa_tables.ndata_relocations;
      if (code > BFD_RELOC_UNUSED
	  && code - BFD_RELOC_UNUSED - 1 < isa_tables.ntwo_words)
	return isa_howto (isa_tables.two_words[code - BFD_RELOC_UNUSED
					       - 1].elf_type);
      return NULL;
    }
  for (unsigned i = 0; i < isa_tables.ndata_relocations; i++)
    if (isa_tables.data_relocations[i].bits == bits
	&& (isa_tables.data_relocations[i].kind
	    == (is_relative ? ISA_DATA_DISTANCE : ISA_DATA_ADDRESS)))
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
  unsigned type = ELF_R_TYPE (dst->r_info);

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

/* The program that loads others, unless the compiler names one.  */
#define ISA_INTERPRETER "/lib/ld.so.1"

/* The number of what a loader does to a word of data, or 0: put a symbol's address
   there, that of a place in this file, or the distance of a variable from the
   thread pointer.  */

static unsigned
isa_dynamic_type (enum isa_data_kind what)
{
  for (unsigned i = 0; i < isa_tables.ndata_relocations; i++)
    {
      const struct isa_data_relocation *data = &isa_tables.data_relocations[i];
      if (data->bits == ISA_ADDRESS_BITS && data->kind == what)
	return data->elf_type;
    }
  return 0;
}

/* A symbol, and besides its entry in the global offset table that of two words for
   __tls_get_addr.  */

struct isa_symbol
{
  struct elf_link_hash_entry root;
  union gotplt_union pair;
};

/* What the relocation that lets a linker make code shorter has as its addend once
   that is decided for a part of an address: this one is not needed, or it is added
   to the global pointer.  */
enum { ISA_GOES = 1, ISA_IS_NEAR = 2 };

/* Is it decided for which addresses the global pointer is used?  */
static bool isa_has_near;

/* --no-relax: do not change instructions.  */
static bool isa_no_relax;

/* Has the space before something aligned got its size?  ld may do all of this again,
   when it finds that it needs other program headers; code must keep its size then.  */
static bool isa_is_aligned;

#define isa_pair(h) (((struct isa_symbol *) (h))->pair)

static struct bfd_hash_entry *
isa_new_symbol (struct bfd_hash_entry *entry, struct bfd_hash_table *table,
		const char *string)
{
  if (entry == NULL)
    entry = bfd_hash_allocate (table, sizeof (struct isa_symbol));
  if (entry != NULL)
    entry = _bfd_elf_link_hash_newfunc (entry, table, string);
  if (entry != NULL)
    isa_pair (entry).refcount = 0;
  return entry;
}

static struct bfd_link_hash_table *
isa_link_hash_table_create (bfd *abfd)
{
  struct elf_link_hash_table *htab = bfd_zmalloc (sizeof (*htab));

  if (htab == NULL)
    return NULL;
  if (!_bfd_elf_link_hash_table_init (htab, abfd, isa_new_symbol,
				      sizeof (struct isa_symbol)))
    {
      free (htab);
      return NULL;
    }
  return &htab->root;
}

/* IND is another name of DIR.  */

static void
isa_copy_indirect_symbol (struct bfd_link_info *info,
			  struct elf_link_hash_entry *dir,
			  struct elf_link_hash_entry *ind)
{
  if (ind->root.type == bfd_link_hash_indirect)
    {
      isa_pair (dir).refcount += isa_pair (ind).refcount;
      isa_pair (ind).refcount = 0;
    }
  _bfd_elf_link_hash_copy_indirect (info, dir, ind);
}

/* Is TYPE an address in data?  */

static bool
isa_is_address (unsigned type)
{
  return type != 0 && type == isa_dynamic_type (ISA_DATA_ADDRESS);
}

/* Is TYPE a part of the distance between two symbols, or nothing with an address
   of its own?  */

static bool
isa_is_part (unsigned type)
{
  enum isa_data_kind kind;

  if (isa_data_of[type] < 0)
    return false;
  kind = isa_tables.data_relocations[isa_data_of[type]].kind;
  return kind >= ISA_DATA_SUM;
}

/* Is TYPE for instructions of which some may go?  */

static bool
isa_is_padding (unsigned type)
{
  return (isa_howto (type) != NULL && isa_data_of[type] >= 0
	  && (isa_tables.data_relocations[isa_data_of[type]].kind
	      == ISA_DATA_PADDING));
}

/* Does TYPE say that a linker may make the instructions there shorter?  */

static bool
isa_is_shorter (unsigned type)
{
  return (isa_howto (type) != NULL && isa_data_of[type] >= 0
	  && (isa_tables.data_relocations[isa_data_of[type]].kind
	      == ISA_DATA_SHORTER));
}

/* Is the address of H only known when the program is loaded?  */

static bool
isa_is_elsewhere (struct bfd_link_info *info, struct elf_link_hash_entry *h)
{
  return (h != NULL && h->dynindx != -1
	  && elf_hash_table (info)->dynamic_sections_created
	  && !SYMBOL_REFERENCES_LOCAL (info, h));
}

/* Is it nothing, and stays so?  */

static bool
isa_is_missing (struct bfd_link_info *info, struct elf_link_hash_entry *h)
{
  return (h != NULL && h->root.type == bfd_link_hash_undefweak
	  && !isa_is_elsewhere (info, h));
}

/* Is the address of H, or of a local symbol if that is null, another wherever the
   file is loaded?  */

static bool
isa_moves (struct bfd_link_info *info, struct elf_link_hash_entry *h)
{
  return (bfd_link_pic (info) && !isa_is_missing (info, h)
	  && (h == NULL || !bfd_is_abs_symbol (&h->root)));
}

/* Has the entry of H, or of a local symbol, to wait for the loader?  Not the
   distance of a variable that a program has itself: its place is known.  */

static bool
isa_entry_waits (struct bfd_link_info *info, struct elf_link_hash_entry *h,
		 bool is_thread)
{
  if (isa_is_elsewhere (info, h))
    return true;
  return (is_thread ? bfd_link_dll (info) && !isa_is_missing (info, h)
	  : isa_moves (info, h));
}

/* The global offset table: addresses that code loads instead of making them, and
   distances of thread-local variables.  A symbol's entry is counted here, placed
   below, and written when a relocation first needs it; the lowest bit of its
   offset says that it is.

   Code for any address has all that is in other files there, functions too.  So
   nothing else has to be made for them: no stubs that jump, and no copies of
   variables.  */

static bool
isa_check_relocs (bfd *abfd, struct bfd_link_info *info, asection *sec,
		  const Elf_Internal_Rela *relocs)
{
  Elf_Internal_Shdr *symtab_hdr = &elf_symtab_hdr (abfd);
  struct elf_link_hash_table *htab = elf_hash_table (info);
  asection *sreloc = NULL;

  if (bfd_link_relocatable (info))
    return true;

  for (const Elf_Internal_Rela *rel = relocs;
       rel < relocs + sec->reloc_count; rel++)
    {
      unsigned long symndx = ELF_R_SYM (rel->r_info);
      unsigned type = ELF_R_TYPE (rel->r_info);
      const struct isa_relocation *relocation = isa_relocation_of (type);
      struct elf_link_hash_entry *h = NULL;
      bool is_got = relocation != NULL && relocation->is_got;

      if (symndx >= symtab_hdr->sh_info)
	{
	  h = elf_sym_hashes (abfd)[symndx - symtab_hdr->sh_info];
	  while (h->root.type == bfd_link_hash_indirect
		 || h->root.type == bfd_link_hash_warning)
	    h = (struct elf_link_hash_entry *) h->root.u.i.link;
	}
      /* Such objects have symbols for each distance, which nobody asked for.  */
      if ((isa_is_padding (type) || isa_is_shorter (type))
	  && info->discard == discard_sec_merge)
	info->discard = discard_l;
      /* It is done where linkers make code shorter; --no-relax or not.  */
      if (isa_is_padding (type) || isa_is_shorter (type))
	info->relax_pass = 2;
      if ((isa_is_padding (type) || isa_is_shorter (type))
	  && (info->disable_target_specific_optimizations < 0
	      || info->disable_target_specific_optimizations > 1))
	{
	  isa_no_relax = info->disable_target_specific_optimizations > 1;
	  info->disable_target_specific_optimizations = 1;
	}
      if (htab->dynobj == NULL && (is_got || isa_is_address (type)))
	htab->dynobj = abfd;

      if (isa_is_address (type) && (sec->flags & SEC_ALLOC) != 0
	  && (bfd_link_pic (info)
	      || (h != NULL && htab->dynamic_sections_created)))
	{
	  struct elf_dyn_relocs *p, **head;

	  /* The loader has to put it there, maybe.  */
	  if (sreloc == NULL)
	    {
	      sreloc = _bfd_elf_make_dynamic_reloc_section
		(sec, htab->dynobj, 2, abfd, true);
	      if (sreloc == NULL)
		return false;
	    }
	  if (h != NULL)
	    head = &h->dyn_relocs;
	  else
	    {
	      Elf_Internal_Sym *isym
		= bfd_sym_from_r_symndx (&htab->sym_cache, abfd, symndx);
	      asection *from;
	      if (isym == NULL)
		return false;
	      from = bfd_section_from_elf_index (abfd, isym->st_shndx);
	      if (from == NULL)
		from = sec;
	      head = ((struct elf_dyn_relocs **)
		      &elf_section_data (from)->local_dynrel);
	    }
	  p = *head;
	  if (p == NULL || p->sec != sec)
	    {
	      p = bfd_alloc (htab->dynobj, sizeof (*p));
	      if (p == NULL)
		return false;
	      p->next = *head;
	      p->sec = sec;
	      p->count = 0;
	      p->pc_count = 0;
	      *head = p;
	    }
	  p->count++;
	}

      if (!is_got)
	continue;
      if (htab->sgot == NULL
	  && !_bfd_elf_create_got_section (htab->dynobj, info))
	return false;
      if (relocation->is_thread && !relocation->is_file && bfd_link_dll (info))
	info->flags |= DF_STATIC_TLS;
      if (h != NULL)
	{
	  (relocation->is_file ? &isa_pair (h) : &h->got)->refcount += 1;
	  continue;
	}
      /* First their entries, then those of two words.  */
      if (elf_local_got_refcounts (abfd) == NULL)
	{
	  elf_local_got_refcounts (abfd)
	    = bfd_zalloc (abfd, (2 * symtab_hdr->sh_info
				 * sizeof (bfd_signed_vma)));
	  if (elf_local_got_refcounts (abfd) == NULL)
	    return false;
	}
      elf_local_got_refcounts (abfd)[symndx + (relocation->is_file
					       ? symtab_hdr->sh_info : 0)] += 1;
    }
  return true;
}

/* Nothing: what uses a function or a variable of another file, uses the table.  */

static bool
isa_adjust_dynamic_symbol (struct bfd_link_info *info ATTRIBUTE_UNUSED,
			   struct elf_link_hash_entry *h ATTRIBUTE_UNUSED)
{
  return true;
}

static bool
isa_place_symbol (struct elf_link_hash_entry *h, void *data)
{
  struct bfd_link_info *info = data;
  struct elf_link_hash_table *htab = elf_hash_table (info);

  if (h->root.type == bfd_link_hash_indirect)
    return true;
  if (htab->dynamic_sections_created && h->dynindx == -1 && !h->forced_local
      && h->root.type == bfd_link_hash_undefweak
      && ELF_ST_VISIBILITY (h->other) == STV_DEFAULT
      && (h->got.refcount > 0 || isa_pair (h).refcount > 0
	  || h->dyn_relocs != NULL)
      && !bfd_elf_link_record_dynamic_symbol (info, h))
    return false;

  if (h->got.refcount > 0)
    {
      h->got.offset = htab->sgot->size;
      htab->sgot->size += ISA_WORD;
      if (isa_entry_waits (info, h, h->type == STT_TLS))
	htab->srelgot->size += sizeof (Elf_External_Rela);
    }
  else
    h->got.offset = (bfd_vma) -1;
  if (isa_pair (h).refcount > 0)
    {
      isa_pair (h).offset = htab->sgot->size;
      htab->sgot->size += 2 * ISA_WORD;
      if (isa_is_elsewhere (info, h))
	htab->srelgot->size += 2 * sizeof (Elf_External_Rela);
      else if (bfd_link_dll (info))
	htab->srelgot->size += sizeof (Elf_External_Rela);
    }
  else
    isa_pair (h).offset = (bfd_vma) -1;

  if (isa_is_elsewhere (info, h) || isa_moves (info, h))
    for (struct elf_dyn_relocs *p = h->dyn_relocs; p != NULL; p = p->next)
      {
	if (discarded_section (p->sec))
	  continue;
	elf_section_data (p->sec)->sreloc->size
	  += p->count * sizeof (Elf_External_Rela);
	if ((p->sec->output_section->flags & SEC_READONLY) != 0)
	  info->flags |= DF_TEXTREL;
      }
  return true;
}

static bool
isa_late_size_sections (struct bfd_link_info *info)
{
  struct elf_link_hash_table *htab = elf_hash_table (info);
  bool has_relocs = false;

  if (htab->dynobj == NULL)
    return true;
  if (htab->dynamic_sections_created && bfd_link_executable (info)
      && !info->nointerp)
    {
      htab->interp->size = sizeof ISA_INTERPRETER;
      htab->interp->contents = (bfd_byte *) ISA_INTERPRETER;
      htab->interp->alloced = 1;
    }

  for (bfd *ibfd = info->input_bfds; ibfd != NULL; ibfd = ibfd->link.next)
    {
      bfd_signed_vma *local;

      if (bfd_get_flavour (ibfd) != bfd_target_elf_flavour)
	continue;
      if (bfd_link_pic (info))
	for (asection *sec = ibfd->sections; sec != NULL; sec = sec->next)
	  for (struct elf_dyn_relocs *p
		 = elf_section_data (sec)->local_dynrel;
	       p != NULL; p = p->next)
	    if (!discarded_section (p->sec) && p->count != 0)
	      {
		elf_section_data (p->sec)->sreloc->size
		  += p->count * sizeof (Elf_External_Rela);
		if ((p->sec->output_section->flags & SEC_READONLY) != 0)
		  info->flags |= DF_TEXTREL;
	      }
      if ((local = elf_local_got_refcounts (ibfd)) == NULL)
	continue;
      for (unsigned i = 0; i < elf_symtab_hdr (ibfd).sh_info; i++)
	if (local[i] > 0)
	  {
	    local[i] = htab->sgot->size;
	    htab->sgot->size += ISA_WORD;
	    Elf_Internal_Sym *sym
	      = bfd_sym_from_r_symndx (&htab->sym_cache, ibfd, i);
	    if (sym == NULL)
	      return false;
	    if (isa_entry_waits (info, NULL,
				 ELF_ST_TYPE (sym->st_info) == STT_TLS))
	      htab->srelgot->size += sizeof (Elf_External_Rela);
	  }
	else
	  local[i] = -1;
      local += elf_symtab_hdr (ibfd).sh_info;
      for (unsigned i = 0; i < elf_symtab_hdr (ibfd).sh_info; i++)
	if (local[i] > 0)
	  {
	    local[i] = htab->sgot->size;
	    htab->sgot->size += 2 * ISA_WORD;
	    if (bfd_link_dll (info))
	      htab->srelgot->size += sizeof (Elf_External_Rela);
	  }
	else
	  local[i] = -1;
    }
  elf_link_hash_traverse (htab, isa_place_symbol, info);

  if (htab->sgotplt != NULL && htab->sgotplt != htab->sgot
      && (htab->hgot == NULL || !htab->hgot->ref_regular))
    htab->sgotplt->size = 0;

  for (asection *sec = htab->dynobj->sections; sec != NULL; sec = sec->next)
    {
      if ((sec->flags & SEC_LINKER_CREATED) == 0)
	continue;
      if (startswith (sec->name, ".rela"))
	{
	  has_relocs |= sec->size != 0;
	  /* Counts what is written.  */
	  sec->reloc_count = 0;
	}
      else if (sec != htab->sgot && sec != htab->sgotplt && sec != htab->splt
	       && sec != htab->sdynbss && sec != htab->sdynrelro)
	continue;
      if (sec->size == 0)
	{
	  sec->flags |= SEC_EXCLUDE;
	  continue;
	}
      if ((sec->flags & SEC_HAS_CONTENTS) == 0)
	continue;
      sec->contents = bfd_zalloc (htab->dynobj, sec->size);
      if (sec->contents == NULL)
	return false;
      sec->alloced = 1;
    }
  return _bfd_elf_add_dynamic_tags (info, has_relocs);
}

static bool
isa_finish_dynamic_symbol (struct bfd_link_info *info,
			   struct elf_link_hash_entry *h, Elf_Internal_Sym *sym)
{
  if (h == elf_hash_table (info)->hdynamic || h == elf_hash_table (info)->hgot)
    sym->st_shndx = SHN_ABS;
  return true;
}

/* All is complete by then, but this must exist.  */

static bool
isa_finish_dynamic_sections (struct bfd_link_info *info ATTRIBUTE_UNUSED,
			     bfd_byte *buf ATTRIBUTE_UNUSED)
{
  return true;
}

/* Those for the loader that need no symbol come first: it may do them at once.  */

static enum elf_reloc_type_class
isa_reloc_type_class (const struct bfd_link_info *info ATTRIBUTE_UNUSED,
		      const asection *sec ATTRIBUTE_UNUSED,
		      const Elf_Internal_Rela *rel)
{
  return (ELF_R_TYPE (rel->r_info) == isa_dynamic_type (ISA_DATA_LOADED)
	  ? reloc_class_relative : reloc_class_normal);
}

/* Let the loader put VALUE, or with the symbol H that and MORE, at WHERE.  */

static bool
isa_load_later (struct bfd_link_info *info, asection *sreloc, bfd_vma where,
		enum isa_data_kind what, struct elf_link_hash_entry *h,
		bfd_vma value)
{
  Elf_Internal_Rela rel;
  unsigned type = isa_dynamic_type (what);

  if (type == 0)
    {
      _bfd_error_handler (_("the description of %s has no number for what"
			    " loads a program"), ISA_NAME);
      bfd_set_error (bfd_error_bad_value);
      return false;
    }
  rel.r_offset = where;
  rel.r_info = ELF_R_INFO (h != NULL ? h->dynindx : 0, type);
  rel.r_addend = value;
  BFD_ASSERT ((sreloc->reloc_count + 1) * sizeof (Elf_External_Rela)
	      <= sreloc->size);
  _bfd_elf_append_rela (info->output_bfd, sreloc, &rel);
  return true;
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

/* How far VALUE is from the thread pointer, which is at the start of the
   thread-local variables.  A program without them may name one that is weak.  */

static bfd_vma
isa_thread_offset (struct bfd_link_info *info, bfd_vma value)
{
  asection *tls = elf_hash_table (info)->tls_sec;
  return tls != NULL ? value - tls->vma : value;
}

/* The address of the entry of a symbol whose address is VALUE; IS_THREAD: of how
   far it is from the thread pointer.  */

static bfd_vma
isa_got_entry (struct bfd_link_info *info, bfd *input_bfd,
	       struct elf_link_hash_entry *h, unsigned long symndx,
	       bfd_vma value, bool is_thread, bool *ok)
{
  asection *got = elf_hash_table (info)->sgot;
  asection *sreloc = elf_hash_table (info)->srelgot;
  bfd_vma *offset = h != NULL ? &h->got.offset
			      : &elf_local_got_offsets (input_bfd)[symndx];
  bfd_vma entry = got->output_section->vma + got->output_offset + (*offset & ~1);

  if ((*offset & 1) == 0)
    {
      *offset |= 1;
      if (is_thread)
	value = isa_thread_offset (info, value);
      if (isa_is_elsewhere (info, h))
	*ok &= isa_load_later (info, sreloc, entry,
			       is_thread ? ISA_DATA_THREAD : ISA_DATA_ADDRESS, h, 0);
      else if (isa_entry_waits (info, h, is_thread))
	*ok &= isa_load_later (info, sreloc, entry,
			       is_thread ? ISA_DATA_THREAD : ISA_DATA_LOADED, NULL, value);
      else
	isa_put (info->output_bfd, ISA_WORD, value,
		 got->contents + (*offset & ~1));
    }
  return entry;
}

/* The address of the two words for a thread-local variable at VALUE: a number for
   the file it is in, which for the program is 1, and its place there.  */

static bfd_vma
isa_got_pair (struct bfd_link_info *info, bfd *input_bfd,
	      struct elf_link_hash_entry *h, unsigned long symndx,
	      bfd_vma value, bool *ok)
{
  asection *got = elf_hash_table (info)->sgot;
  asection *sreloc = elf_hash_table (info)->srelgot;
  bfd_vma *offset
    = (h != NULL ? &isa_pair (h).offset
       : &elf_local_got_offsets (input_bfd)[symndx
					    + elf_symtab_hdr (input_bfd).sh_info]);
  bfd_vma entry = got->output_section->vma + got->output_offset + (*offset & ~1);
  bfd_byte *where = got->contents + (*offset & ~1);

  if ((*offset & 1) != 0)
    return entry;
  *offset |= 1;
  if (isa_is_elsewhere (info, h))
    {
      *ok &= isa_load_later (info, sreloc, entry, ISA_DATA_FILE, h, 0);
      *ok &= isa_load_later (info, sreloc, entry + ISA_WORD, ISA_DATA_PLACE, h, 0);
      return entry;
    }
  if (bfd_link_dll (info))
    *ok &= isa_load_later (info, sreloc, entry, ISA_DATA_FILE, NULL, 0);
  else
    isa_put (info->output_bfd, ISA_WORD, 1, where);
  isa_put (info->output_bfd, ISA_WORD,
	   isa_thread_offset (info, value) - ISA_ELF_BIAS, where + ISA_WORD);
  return entry;
}

/* Fill COUNT bytes of code at WHERE with instructions that do nothing.  */

static bool
isa_fill (bfd *abfd, bfd_byte *where, bfd_vma count)
{
  if (!ISA_HAVE_NOP)
    return count == 0;
  for (; count >= ISA_NOP_BYTES;
       where += ISA_NOP_BYTES, count -= ISA_NOP_BYTES)
    isa_put (abfd, ISA_NOP_BYTES, ISA_NOP, where);
  for (; ISA_SHORT_BYTES && count >= ISA_CODE_UNIT;
       where += ISA_SHORT_BYTES, count -= ISA_SHORT_BYTES)
    {
      unsigned word = 0;

      if (isa_tables.shorts.shorten (ISA_NOP, 0, -1, &word) < 0)
	return false;
      isa_put (abfd, ISA_SHORT_BYTES, word, where);
    }
  return count == 0;
}

/* COUNT bytes at AT that go, and all that go up to there.  */
struct isa_gap
{
  bfd_vma at, count, before;
};

/* How far what is at PLACE moves when the N GAPS go, which are in order.  */

static bfd_vma
isa_moved (const struct isa_gap *gaps, size_t n, bfd_vma place)
{
  size_t low = 0, high = n;

  while (low < high)
    {
      size_t middle = low + (high - low) / 2;
      if (gaps[middle].at < place)
	low = middle + 1;
      else
	high = middle;
    }
  return low == 0 ? 0 : gaps[low - 1].before;
}

/* Take the N GAPS out of SEC, all at once: a kernel has a section with more than
   ten thousand.  */

static void
isa_delete (bfd *abfd, asection *sec, bfd_byte *contents,
	    Elf_Internal_Rela *relocs, Elf_Internal_Sym *local_syms,
	    struct isa_gap *gaps, size_t n)
{
  Elf_Internal_Shdr *symtab_hdr = &elf_symtab_hdr (abfd);
  unsigned index = _bfd_elf_section_from_bfd_section (abfd, sec);
  struct elf_link_hash_entry **sym_hashes = elf_sym_hashes (abfd);
  size_t globals = (symtab_hdr->sh_size / get_elf_backend_data (abfd)->s->sizeof_sym
		    - symtab_hdr->sh_info);
  bfd_vma old_size = sec->size;
  bfd_byte *to;

  /* Where a symbol is now, and how large.  One after the section is no label, but
     was said to be so far from one.  */
#define ISA_MOVE(VALUE, SIZE)						\
  if ((VALUE) <= old_size)						\
    {									\
      bfd_vma from = (VALUE), end = from + (SIZE);			\
      (VALUE) = from - isa_moved (gaps, n, from);			\
      (SIZE) = end - isa_moved (gaps, n, end) - (VALUE);		\
    }

  if (n == 0)
    return;
  to = contents + gaps[0].at;
  for (size_t i = 0; i < n; i++)
    {
      bfd_vma from = gaps[i].at + gaps[i].count;
      bfd_vma end = i + 1 < n ? gaps[i + 1].at : sec->size;

      memmove (to, contents + from, end - from);
      to += end - from;
      gaps[i].before = gaps[i].count + (i == 0 ? 0 : gaps[i - 1].before);
    }
  sec->size -= gaps[n - 1].before;
  for (Elf_Internal_Rela *rel = relocs; rel < relocs + sec->reloc_count; rel++)
    rel->r_offset -= isa_moved (gaps, n, rel->r_offset);
  for (unsigned i = 0; i < symtab_hdr->sh_info; i++)
    if (local_syms[i].st_shndx == index)
      {
	ISA_MOVE (local_syms[i].st_value, local_syms[i].st_size)
      }
  for (size_t i = 0; i < globals; i++)
    {
      struct elf_link_hash_entry *h = sym_hashes[i];
      bool again = false;

      if (h == NULL
	  || (h->root.type != bfd_link_hash_defined
	      && h->root.type != bfd_link_hash_defweak)
	  || h->root.u.def.section != sec)
	continue;
      /* One symbol may be there twice: with a version, or by --wrap.  */
      if (h->versioned != unversioned)
	for (size_t k = 0; k < i && !again; k++)
	  again = sym_hashes[k] == h;
      if (!again)
	{
	  ISA_MOVE (h->root.u.def.value, h->size)
	}
    }
#undef ISA_MOVE
}

/* Where the symbol of REL is, in *PLACE, and in which section; NULL if that is not
   known, or not here.  */

static asection *
isa_target (bfd *abfd, struct bfd_link_info *info, const Elf_Internal_Rela *rel,
	    Elf_Internal_Sym *local_syms, bfd_vma *place)
{
  Elf_Internal_Shdr *symtab_hdr = &elf_symtab_hdr (abfd);
  unsigned long symndx = ELF_R_SYM (rel->r_info);
  asection *sec;
  bfd_vma value;

  if (symndx < symtab_hdr->sh_info)
    {
      const Elf_Internal_Sym *sym = &local_syms[symndx];

      sec = bfd_section_from_elf_index (abfd, sym->st_shndx);
      value = sym->st_value;
      if (sec != NULL && sec->sec_info_type == SEC_INFO_TYPE_MERGE)
	return NULL;
    }
  else
    {
      struct elf_link_hash_entry *h
	= elf_sym_hashes (abfd)[symndx - symtab_hdr->sh_info];

      while (h->root.type == bfd_link_hash_indirect
	     || h->root.type == bfd_link_hash_warning)
	h = (struct elf_link_hash_entry *) h->root.u.i.link;
      if ((h->root.type != bfd_link_hash_defined
	   && h->root.type != bfd_link_hash_defweak)
	  || h->type == STT_GNU_IFUNC || isa_is_elsewhere (info, h))
	return NULL;
      sec = h->root.u.def.section;
      value = h->root.u.def.value;
    }
  if (sec == NULL || sec->output_section == NULL || bfd_is_und_section (sec))
    return NULL;
  *place = (sec->output_section->vma + sec->output_offset + value
	    + rel->r_addend);
  return sec;
}

/* The relocation for the distance in a short jump, not in a branch: the second.  */

static int
isa_short_jump_type (void)
{
  int type = -1;

  for (unsigned i = 0, n = 0; i < isa_tables.ndata_relocations && n < 2; i++)
    if (isa_tables.data_relocations[i].kind == ISA_DATA_SHORT)
      {
	type = isa_tables.data_relocations[i].elf_type;
	n++;
      }
  return type;
}

/* REL in SEC is for a call in two words, or for the one that is left of them.  If
   something smaller reaches what it calls, put that there; return how many bytes
   there are too many now.  */

static unsigned
isa_shrink_call (bfd *abfd, asection *sec, struct bfd_link_info *info,
		 Elf_Internal_Rela *rel, bfd_byte *contents,
		 Elf_Internal_Sym *local_syms)
{
  unsigned type = ELF_R_TYPE (rel->r_info);
  bool is_two = isa_second_of[type] >= 0;
  bfd_byte *where = contents + rel->r_offset;
  bfd_vma target, margin = 0;
  asection *to;
  int64_t distance;
  uint64_t bits;
  unsigned word;

  if (rel->r_offset + (is_two ? 2 : 1) * ISA_INSN_BYTES > sec->size)
    return 0;
  to = isa_target (abfd, info, rel, local_syms, &target);
  if (to == NULL)
    return 0;
  distance = isa_address (target - (sec->output_section->vma
				    + sec->output_offset + rel->r_offset));

  /* Alignments between here and there may still grow, when code before one gets
     shorter: by less than the largest of them.  */
  if (to->output_section == sec->output_section)
    margin = (bfd_vma) 1 << sec->output_section->alignment_power;
  else
    for (asection *o = info->output_bfd->sections; o != NULL; o = o->next)
      if ((o->flags & SEC_ALLOC) != 0
	  && margin < (bfd_vma) 1 << o->alignment_power)
	margin = (bfd_vma) 1 << o->alignment_power;
  distance += distance < 0 ? -margin : margin;
  /* A place that stays where it is gets further away when code before this gets
     shorter: at most, by all of it.  */
  if (distance > 0
      && (bfd_is_abs_section (to)
	  || (target - to->output_section->vma - to->output_offset > to->size)))
    distance += sec->output_offset + rel->r_offset;

  for (unsigned i = 0; i < isa_tables.ndirect_jumps; i++)
    {
      const struct isa_direct_jump *jump = &isa_tables.direct_jumps[i];
      const struct isa_instruction *from
	= &isa_tables.instructions[jump->indirect];
      const struct isa_instruction *to_insn
	= &isa_tables.instructions[jump->direct];
      const struct isa_fixup *fixup = &isa_tables.fixups[jump->fixup];
      uint64_t old = isa_get (abfd, ISA_INSN_BYTES,
			      where + (is_two ? ISA_INSN_BYTES : 0));

      if (fixup->elf_type <= 0)
	continue;
      if (!is_two)
	{
	  if ((int) type != fixup->elf_type)
	    continue;
	}
      else if ((old & from->mask) != from->match)
	continue;
      else
	{
	  old = isa_insert (jump->to, to_insn->match,
			    isa_extract (jump->from, old));
	  if (to_insn->legal && !to_insn->legal (old))
	    continue;
	}
      /* The distance is filled in at the end.  */
      if (!isa_fits (fixup->field, fixup->shift, fixup->is_signed,
		     distance & -((int64_t) 1 << fixup->shift), &bits))
	continue;
      if (ISA_SHORT_BYTES && isa_short_jump_type () > 0
	  && (elf_elfheader (abfd)->e_flags & ISA_ELF_FLAGS) == ISA_ELF_FLAGS
	  && isa_tables.shorts.shorten (isa_insert (fixup->field, old, bits), 0,
					-1, &word) >= 0)
	{
	  isa_put (abfd, ISA_SHORT_BYTES, word, where);
	  rel->r_info = ELF_R_INFO (ELF_R_SYM (rel->r_info),
				    isa_short_jump_type ());
	  return (is_two ? 2 : 1) * ISA_INSN_BYTES - ISA_SHORT_BYTES;
	}
      if (!is_two)
	return 0;
      isa_put (abfd, ISA_INSN_BYTES, old, where);
      rel->r_info = ELF_R_INFO (ELF_R_SYM (rel->r_info), fixup->elf_type);
      return ISA_INSN_BYTES;
    }
  return 0;
}

/* Sort the relocations up to END, which are nearly so, by where they are.  Those for
   one place stay in order, as a call and that it may get shorter.  */

static void
isa_sort_relocs (Elf_Internal_Rela *relocs, Elf_Internal_Rela *end)
{
  for (Elf_Internal_Rela *next = relocs + 1; next < end; next++)
    {
      Elf_Internal_Rela one = *next, *to = next;

      for (; to > relocs && to[-1].r_offset > one.r_offset; to--)
	*to = to[-1];
      *to = one;
    }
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
      relocation = isa_relocation_of (ELF_R_TYPE (rel->r_info));
      if (relocation != NULL && !relocation->is_paired
	  && (relocation->is_relative || relocation->is_got))
	return rel;
    }
  return NULL;
}

/*** Addresses near the global pointer.

   Such a one needs no upper part: the instruction with the lower part takes the
   global pointer for the register that has the other.  Only the relocations say which
   instructions belong together, so this is decided for a symbol, once for all of an
   object: when an assembler marks each that uses it, and all reach.  ***/

/* What code does with a symbol.  */

struct isa_use
{
  bfd_signed_vma low, high;	/* The least and the largest addend.  */
  bool is_used, is_near, is_far;
};

static bool
isa_global_pointer (struct bfd_link_info *info, bfd_vma *value, asection **sec)
{
  struct elf_link_hash_entry *h
    = elf_link_hash_lookup (elf_hash_table (info), "__global_pointer$", false,
			    false, true);

  if (ISA_GLOBAL_POINTER < 0 || h == NULL
      || (h->root.type != bfd_link_hash_defined
	  && h->root.type != bfd_link_hash_defweak)
      || h->root.u.def.section->output_section == NULL)
    return false;
  *sec = h->root.u.def.section->output_section;
  *value = (h->root.u.def.value + (*sec)->vma
	    + h->root.u.def.section->output_offset);
  return true;
}

/* The relocations and the contents of SEC, which stay as they are changed here.  */

static Elf_Internal_Rela *
isa_keep_section (bfd *abfd, asection *sec, bfd_byte **contents)
{
  Elf_Internal_Rela *relocs
    = _bfd_elf_link_read_relocs (abfd, sec, NULL, NULL, true);

  if (relocs == NULL)
    return NULL;
  elf_section_data (sec)->relocs = relocs;
  if (contents != NULL)
    {
      *contents = elf_section_data (sec)->this_hdr.contents;
      if (*contents == NULL && !bfd_malloc_and_get_section (abfd, sec, contents))
	return NULL;
      elf_section_data (sec)->this_hdr.contents = *contents;
    }
  return relocs;
}

/* Which part of an address is REL for: 0 for none, 1 for the upper and 2 for the
   lower.  Then *SYMBOL is the relocation with the symbol, which for the second of a
   pair is at the label that it names, or NULL if that is not there; *BASE is the field
   of the register that the lower part is added to; and *IS_MARKED: may this be
   changed?  */

static int
isa_part_of_address (bfd *abfd, asection *sec, Elf_Internal_Rela *rel,
		     Elf_Internal_Sym *local_syms, Elf_Internal_Rela **symbol,
		     unsigned *base, bool *is_marked)
{
  Elf_Internal_Rela *relend = elf_section_data (sec)->relocs + sec->reloc_count;
  unsigned type = ELF_R_TYPE (rel->r_info);
  const struct isa_relocation *relocation = isa_relocation_of (type);
  uint64_t word;

  if (relocation == NULL || isa_second_of[type] >= 0 || relocation->is_got
      || relocation->is_thread
      || rel->r_offset + ISA_INSN_BYTES > sec->size)
    return 0;
  *symbol = rel;
  if (relocation->is_paired)
    {
      unsigned long symndx = ELF_R_SYM (rel->r_info);
      Elf_Internal_Rela *relocs;
      asection *there;

      *symbol = NULL;
      if (symndx < elf_symtab_hdr (abfd).sh_info
	  && (there = bfd_section_from_elf_index
	      (abfd, local_syms[symndx].st_shndx)) != NULL
	  && (there->flags & SEC_RELOC) != 0
	  && (relocs = isa_keep_section (abfd, there, NULL)) != NULL)
	*symbol = isa_find_pair (relocs, there->reloc_count,
				 local_syms[symndx].st_value);
      if (*symbol == NULL)
	return 0;
      type = ELF_R_TYPE ((*symbol)->r_info);
      if (isa_relocation_of (type)->is_got || isa_relocation_of (type)->is_thread
	  || isa_second_of[type] >= 0)
	return 0;
    }
  *is_marked = (rel + 1 < relend && isa_is_shorter (ELF_R_TYPE (rel[1].r_info))
		&& rel[1].r_offset == rel->r_offset);
  word = isa_get (abfd, ISA_INSN_BYTES,
		  elf_section_data (sec)->this_hdr.contents + rel->r_offset);
  for (unsigned i = 0; i < isa_tables.nlower_parts; i++)
    {
      const struct isa_instruction *insn
	= &isa_tables.instructions[isa_tables.lower_parts[i].instruction];

      *base = isa_tables.lower_parts[i].base;
      if ((word & insn->mask) == insn->match)
	return 2;
    }
  for (unsigned i = 0; i < isa_tables.nupper_parts; i++)
    {
      const struct isa_instruction *insn
	= &isa_tables.instructions[isa_tables.upper_parts[i]];

      if ((word & insn->mask) == insn->match)
	return 1;
    }
  *is_marked = false;
  return 1;
}

/* Do all places from LOW to HIGH, of the symbol of REL, reach the global pointer,
   whatever else changes?  */

static bool
isa_is_near (bfd *abfd, struct bfd_link_info *info, const struct isa_use *use,
	     Elf_Internal_Rela *rel, Elf_Internal_Sym *local_syms)
{
  bfd_vma pointer = 0, value, first, last;
  bfd_signed_vma reach, margin = 0;
  asection *near = NULL, *sec;
  Elf_Internal_Rela symbol = *rel;

  symbol.r_addend = 0;
  sec = isa_target (abfd, info, &symbol, local_syms, &value);
  if (sec == NULL || bfd_is_abs_section (sec) || (sec->flags & SEC_MERGE) != 0
      || !isa_global_pointer (info, &pointer, &near)
      || (value == pointer && sec->output_section == near
	  && use->low == 0 && use->high == 0)
      || (info->relro && value >= info->relro_start && value < info->relro_end))
    return false;
  /* Code may get shorter, and what is aligned may move against what is not.  */
  sec = sec->output_section;
  first = sec->vma < pointer ? sec->vma : pointer;
  last = value > pointer ? value : pointer;
  if ((sec->flags & SEC_CODE) != 0)
    return false;
  if (sec != near)
    for (asection *o = info->output_bfd->sections; o != NULL; o = o->next)
      if ((o->flags & SEC_ALLOC) != 0 && o->vma <= last
	  && o->vma + o->size > first)
	{
	  if ((o->flags & SEC_CODE) != 0)
	    return false;
	  if (o->vma > first && margin >> o->alignment_power == 0)
	    margin = ((bfd_signed_vma) 1 << o->alignment_power) - 1;
	}
  reach = (bfd_signed_vma) 1
	  << (isa_tables.fields[isa_tables.fixups[isa_fixup_of
	      [ELF_R_TYPE (rel->r_info)]].field].width - 1);
  value = isa_address (value - pointer);
  return ((bfd_signed_vma) value + use->low - margin >= -reach
	  && (bfd_signed_vma) value + use->high + margin < reach);
}

/* Decide for the symbols of ABFD, and change what uses those that are near.  Upper
   parts go later, with what else there is too many of in a section.  */

static bool
isa_use_global_pointer (bfd *abfd, struct bfd_link_info *info)
{
  Elf_Internal_Shdr *symtab_hdr = &elf_symtab_hdr (abfd);
  Elf_Internal_Sym *local_syms = (Elf_Internal_Sym *) symtab_hdr->contents;
  size_t n = symtab_hdr->sh_size / get_elf_backend_data (abfd)->s->sizeof_sym;
  struct isa_use *uses;

  if (n == 0)
    return true;
  if (local_syms == NULL && symtab_hdr->sh_info != 0)
    {
      local_syms = bfd_elf_get_elf_syms (abfd, symtab_hdr, symtab_hdr->sh_info, 0,
					 NULL, NULL, NULL);
      if (local_syms == NULL)
	return false;
      symtab_hdr->contents = (bfd_byte *) local_syms;
    }
  uses = bfd_zmalloc (n * sizeof (*uses));
  if (uses == NULL)
    return false;
  /* First look at them all, with 0; then decide, at a lower part, whose field says
     how far it reaches; and then change them.  */
  for (int step = 0; step < 3; step++)
    for (asection *sec = abfd->sections; sec != NULL; sec = sec->next)
      {
	bfd_byte *contents;
	Elf_Internal_Rela *relocs;

	if ((sec->flags & SEC_RELOC) == 0 || (sec->flags & SEC_CODE) == 0
	    || sec->reloc_count == 0 || sec->output_section == NULL
	    || discarded_section (sec))
	  continue;
	relocs = isa_keep_section (abfd, sec, &contents);
	if (relocs == NULL)
	  {
	    free (uses);
	    return false;
	  }
	for (unsigned i = 0; i < sec->reloc_count; i++)
	  {
	    Elf_Internal_Rela *rel = &relocs[i], *symbol;
	    struct isa_use *use;
	    unsigned base;
	    bool is_marked;
	    int part = isa_part_of_address (abfd, sec, rel, local_syms, &symbol,
					    &base, &is_marked);

	    if (part == 0)
	      continue;
	    use = &uses[ELF_R_SYM (symbol->r_info)];
	    if (step == 0)
	      {
		bfd_signed_vma addend = symbol->r_addend;

		if (!use->is_used || addend < use->low)
		  use->low = addend;
		if (!use->is_used || addend > use->high)
		  use->high = addend;
		use->is_used = true;
		use->is_far |= !is_marked || (symbol != rel && rel->r_addend != 0);
	      }
	    else if (step == 1)
	      {
		if (part == 2 && !use->is_far)
		  {
		    Elf_Internal_Rela one = *symbol;

		    one.r_info = ELF_R_INFO (ELF_R_SYM (symbol->r_info),
					     ELF_R_TYPE (rel->r_info));
		    use->is_near = isa_is_near (abfd, info, use, &one, local_syms);
		    use->is_far = !use->is_near;
		  }
	      }
	    else if (!use->is_near || use->is_far)
	      ;
	    else if (part == 1)
	      rel[1].r_addend = ISA_GOES;
	    else
	      {
		uint64_t word = isa_get (abfd, ISA_INSN_BYTES,
					 contents + rel->r_offset);

		isa_put (abfd, ISA_INSN_BYTES,
			 isa_insert (base, word, ISA_GLOBAL_POINTER),
			 contents + rel->r_offset);
		rel[1].r_addend = ISA_IS_NEAR;
	      }
	  }
      }
  /* Now nothing asks for the pairs any more.  */
  for (asection *sec = abfd->sections; sec != NULL; sec = sec->next)
    if ((sec->flags & SEC_RELOC) != 0 && (sec->flags & SEC_CODE) != 0
	&& sec->reloc_count != 0 && sec->output_section != NULL
	&& !discarded_section (sec))
      {
	Elf_Internal_Rela *relocs = elf_section_data (sec)->relocs;

	for (unsigned i = 0; i + 1 < sec->reloc_count; i++)
	  if (relocs[i + 1].r_addend == ISA_IS_NEAR
	      && isa_is_shorter (ELF_R_TYPE (relocs[i + 1].r_info))
	      && isa_relocation_of (ELF_R_TYPE (relocs[i].r_info))->is_paired)
	    {
	      Elf_Internal_Rela *symbol;
	      unsigned base;
	      bool is_marked;

	      isa_part_of_address (abfd, sec, &relocs[i], local_syms, &symbol,
				   &base, &is_marked);
	      relocs[i].r_info = ELF_R_INFO (ELF_R_SYM (symbol->r_info),
					     ELF_R_TYPE (relocs[i].r_info));
	      relocs[i].r_addend = symbol->r_addend;
	    }
      }
  free (uses);
  return true;
}

/* Make code in SEC shorter, where an assembler says that this is all right: calls,
   as long as that changes anything, and at last what fills the space before
   something aligned, which is as long as it may have to be.  The section itself is
   aligned as much, so this does not depend on where it goes.  */

static bool
isa_relax_section (bfd *abfd, asection *sec, struct bfd_link_info *info,
		   bool *again)
{
  Elf_Internal_Shdr *symtab_hdr = &elf_symtab_hdr (abfd);
  Elf_Internal_Rela *relocs, *relend;
  Elf_Internal_Sym *local_syms;
  bfd_byte *contents;
  struct isa_gap *gaps;
  size_t ngaps = 0;
  bfd_vma gone = 0;
  bool is_last = info->relax_pass != 0, any = false, in_order = true, ok = true;

  *again = false;
  if (bfd_link_relocatable (info) || (sec->flags & SEC_RELOC) == 0
      || (sec->flags & SEC_CODE) == 0 || sec->reloc_count == 0
      || (!is_last && (isa_no_relax || isa_is_aligned)))
    return true;
  isa_is_aligned |= is_last;
  if (!isa_has_near)
    {
      bfd_vma pointer;
      asection *near;

      isa_has_near = true;
      isa_init_howtos ();
      if (!is_last && !bfd_link_pic (info) && !info->emitrelocations
	  && isa_global_pointer (info, &pointer, &near))
	for (bfd *b = info->input_bfds; b != NULL; b = b->link.next)
	  if (bfd_get_flavour (b) == bfd_target_elf_flavour
	      && elf_object_id (b) == elf_hash_table_id (elf_hash_table (info))
	      && (b->flags & (DYNAMIC | BFD_LINKER_CREATED)) == 0
	      && !isa_use_global_pointer (b, info))
	    return false;
    }
  relocs = _bfd_elf_link_read_relocs (abfd, sec, NULL, NULL, true);
  if (relocs == NULL)
    return false;
  /* They and the rest stay as they are here from now on.  */
  elf_section_data (sec)->relocs = relocs;
  relend = relocs + sec->reloc_count;
  isa_init_howtos ();

  for (Elf_Internal_Rela *rel = relocs; rel < relend; rel++)
    {
      unsigned type = ELF_R_TYPE (rel->r_info);

      any |= is_last ? isa_is_padding (type) : isa_is_shorter (type);
      in_order &= rel == relocs || rel[-1].r_offset <= rel->r_offset;
    }
  if (!any)
    return true;
  if (!in_order)
    isa_sort_relocs (relocs, relend);

  contents = elf_section_data (sec)->this_hdr.contents;
  if (contents == NULL && !bfd_malloc_and_get_section (abfd, sec, &contents))
    return false;
  elf_section_data (sec)->this_hdr.contents = contents;
  local_syms = (Elf_Internal_Sym *) symtab_hdr->contents;
  if (local_syms == NULL && symtab_hdr->sh_info != 0)
    {
      local_syms = bfd_elf_get_elf_syms (abfd, symtab_hdr, symtab_hdr->sh_info, 0,
					 NULL, NULL, NULL);
      if (local_syms == NULL)
	return false;
      symtab_hdr->contents = (bfd_byte *) local_syms;
    }
  gaps = bfd_malloc (sec->reloc_count * sizeof (*gaps));
  if (gaps == NULL)
    return false;

  for (Elf_Internal_Rela *rel = relocs; rel < relend; rel++)
    if (!is_last)
      {
	/* The two words, and that they may shrink, are two relocations.  */
	unsigned count;

	if (rel + 1 == relend || !isa_is_shorter (ELF_R_TYPE (rel[1].r_info))
	    || rel[1].r_offset != rel->r_offset
	    || isa_howto (ELF_R_TYPE (rel->r_info)) == NULL)
	  continue;
	if (rel[1].r_addend == ISA_GOES)
	  {
	    gaps[ngaps].count = ISA_INSN_BYTES;
	    gaps[ngaps++].at = rel->r_offset;
	    rel[0].r_info = rel[1].r_info = ELF_R_INFO (0, 0);
	    rel[0].r_addend = rel[1].r_addend = 0;
	    *again = true;
	    continue;
	  }
	count = isa_shrink_call (abfd, sec, info, rel, contents, local_syms);
	if (count != 0)
	  {
	    gaps[ngaps].count = count;
	    gaps[ngaps++].at
	      = (rel->r_offset
		 + (isa_data_of[ELF_R_TYPE (rel->r_info)] >= 0
		    ? ISA_SHORT_BYTES : ISA_INSN_BYTES));
	    *again = true;
	  }
      }
    else if (isa_is_padding (ELF_R_TYPE (rel->r_info)))
      {
	bfd_vma alignment = 1, needed, there = rel->r_addend;

	while (alignment <= there)
	  alignment *= 2;
	needed = -(rel->r_offset - gone) & (alignment - 1);
	if (rel->r_offset + there > sec->size || needed > there
	    || alignment > (bfd_vma) 1 << sec->alignment_power
	    || !isa_fill (abfd, contents + rel->r_offset, needed))
	  {
	    _bfd_error_handler
	      /* xgettext:c-format */
	      (_("%pB(%pA+%#" PRIx64 "): %" PRIu64 " bytes cannot align what is"
		 " after them"),
	       abfd, sec, (uint64_t) rel->r_offset, (uint64_t) there);
	    bfd_set_error (bfd_error_bad_value);
	    ok = false;
	  }
	else if (needed != there)
	  {
	    gaps[ngaps].at = rel->r_offset + needed;
	    gaps[ngaps++].count = there - needed;
	    gone += there - needed;
	  }
	rel->r_info = ELF_R_INFO (0, 0);
	rel->r_addend = 0;
      }
  isa_delete (abfd, sec, contents, relocs, local_syms, gaps, ngaps);
  free (gaps);
  return ok;
}

/* Put VALUE there, or add it to what is there or subtract it: in BITS bits, or if
   that is 0 in LEB128, whose length stays.  SET is what was put there before, which
   may be too long.  */

static bool
isa_put_part (bfd *abfd, enum isa_data_kind kind, unsigned bits, bfd_vma value,
	      bfd_byte *where, bfd_byte *end, bfd_vma *set)
{
  unsigned bytes = (bits + 7) / 8;
  bfd_vma old, mask;

  if (bits == 0)
    {
      if (kind == ISA_DATA_SET)
	{
	  *set = value;
	  return true;
	}
      for (value = *set - value; where < end; where++, value >>= 7)
	{
	  bool more = (*where & 0x80) != 0;

	  *where = (value & 0x7f) | (more ? 0x80 : 0);
	  if (!more)
	    return value < 0x80;
	}
      return false;
    }
  old = isa_get (abfd, bytes, where);
  mask = ~(bfd_vma) 0 >> (64 - bits);
  value = (kind == ISA_DATA_SET ? value
	   : kind == ISA_DATA_SUM ? old + value : old - value);
  isa_put (abfd, bytes, (old & ~mask) | (value & mask), where);
  return true;
}

/* Let the short form at WHERE jump to a place as far away as DISTANCE.  */

static bool
isa_jump_short (bfd *abfd, bfd_byte *where, bfd_vma distance)
{
  unsigned half;
  uint64_t word, bits;

  if (ISA_SHORT_BYTES == 0
      || !isa_tables.shorts.expand (isa_get (abfd, ISA_SHORT_BYTES, where),
				    &word))
    return false;
  for (unsigned i = 0; i < isa_tables.ninstructions; i++)
    {
      const struct isa_instruction *inst = &isa_tables.instructions[i];

      if ((word & inst->mask) != inst->match)
	continue;
      for (unsigned k = 0; k < inst->nplaces; k++)
	{
	  const struct isa_number *number;

	  if (inst->places[k].number < 0)
	    continue;
	  number = &isa_tables.numbers[inst->places[k].number];
	  if (!number->is_relative)
	    continue;
	  if (!isa_fits (number->field, number->shift, number->is_signed,
			 isa_address (distance), &bits))
	    return false;
	  word = isa_insert (number->field, word, bits);
	  if (isa_tables.shorts.shorten (word, 0, -1, &half) < 0)
	    return false;
	  isa_put (abfd, ISA_SHORT_BYTES, half, where);
	  return true;
	}
    }
  return false;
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
			isa_address (target - here), &bits))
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

/* Whether two instructions make VALUE, if RELOCATION is for one of them.  With
   longer addresses the upper part, that is the one with the highest bit, has to
   be near.  */

static bool
isa_reaches (const struct isa_relocation *relocation, unsigned field,
	     bfd_vma value)
{
  if (relocation->width < ISA_ADDRESS_BITS && !relocation->is_paired)
    {
      uint64_t top = 1ull << (relocation->width - 1);
      unsigned width = isa_tables.fields[field].width;
      uint64_t part = 1ull << (relocation->width - width);
      uint64_t rest
	= value - isa_decode (width, relocation->width - width, true,
			      relocation->compute (value));

      if (relocation->compute (top) != relocation->compute (0))
	return rest + part < 2 * part;
    }
  return true;
}

/* Whether relocation TYPE at HERE, for the distance to VALUE, reaches it only as
   an address: a number for which a linker script has a name, or that of a
   function that is not there, from code that is far from 0.  */

static bool
isa_is_absolute (struct bfd_link_info *info, unsigned type, bfd_vma value,
		 bfd_vma here)
{
  const struct isa_relocation *relocation = isa_relocation_of (type);
  unsigned field;

  if (isa_tables.nuppers == 0 || bfd_link_pic (info) || relocation == NULL
      || !relocation->is_relative || relocation->is_got)
    return false;
  field = isa_tables.fixups[isa_fixup_of[type]].field;
  return (!isa_reaches (relocation, field, value - here)
	  && isa_reaches (relocation, field, value));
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
  bfd_vma set = 0;
  bool may_relax = (!isa_no_relax
		    && info->disable_target_specific_optimizations <= 1);
  bool ok = true;

  if (!bfd_link_relocatable (info))
    {
      targets = bfd_zmalloc (count * sizeof (*targets));
      if (targets == NULL && count != 0)
	return false;
    }

  for (Elf_Internal_Rela *rel = relocs; rel < relend; rel++)
    {
      unsigned type = ELF_R_TYPE (rel->r_info);
      unsigned long symndx = ELF_R_SYM (rel->r_info);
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

      if (relocation != NULL && relocation->is_file)
	value = isa_got_pair (info, input_bfd, h, symndx, value, &ok);
      else if (relocation != NULL && relocation->is_got)
	value = isa_got_entry (info, input_bfd, h, symndx, value,
			       relocation->is_thread, &ok);
      else if ((input_section->flags & SEC_ALLOC) != 0)
	{
	  /* Only the table and data can wait for the loader, and what is the same
	     wherever the file is.  So is the distance between two symbols, whose
	     addresses are added and subtracted.  */
	  bool is_absolute
	    = (isa_data_of[type] >= 0
	       ? !howto->pc_relative && !isa_is_part (type)
	       : (relocation != NULL && !relocation->is_relative
		  && !relocation->is_thread));
	  const char *wrong = NULL;

	  if (type == 0 || isa_is_address (type))
	    ;
	  else if (relocation != NULL && relocation->is_thread)
	    wrong = (bfd_link_dll (info) || isa_is_elsewhere (info, h)
		     ? _("a thread-local variable") : NULL);
	  else if (isa_is_elsewhere (info, h))
	    wrong = _("what may be in another file");
	  else if (is_absolute && isa_moves (info, h))
	    wrong = _("an address that is not known yet");
	  if (wrong != NULL)
	    {
	      _bfd_error_handler
		/* xgettext:c-format */
		(_("%pB(%pA+%#" PRIx64 "): this uses %s, `%s': compile it with"
		   " -fPIC"),
		 input_bfd, input_section, (uint64_t) rel->r_offset, wrong,
		 h != NULL ? h->root.root.string
		 : bfd_elf_sym_name (input_bfd, symtab_hdr,
				     local_syms + symndx, sec));
	      bfd_set_error (bfd_error_bad_value);
	      ok = false;
	    }
	}
      targets[rel - relocs] = value + rel->r_addend;
    }

  if (bfd_link_relocatable (info))
    return ok;

  for (Elf_Internal_Rela *rel = relocs; rel < relend; rel++)
    {
      unsigned type = ELF_R_TYPE (rel->r_info);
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
	  enum isa_data_kind kind
	    = isa_tables.data_relocations[isa_data_of[type]].kind;
	  unsigned bits = howto->bitsize;

	  if (kind == ISA_DATA_HINT || kind == ISA_DATA_SHORTER)
	    continue;
	  if (kind == ISA_DATA_PADDING)
	    wrong = _("this alignment is not finished");
	  else if (kind == ISA_DATA_PLACE)
	    value = isa_thread_offset (info, value) - ISA_ELF_BIAS;
	  else if (kind == ISA_DATA_SHORT)
	    overflow = !isa_jump_short (input_bfd, where, value - here);
	  else if (isa_is_part (type))
	    overflow = !isa_put_part (input_bfd, kind, bits, value, where,
				      contents + input_section->size, &set);
	  if (isa_is_part (type))
	    goto report;
	  if (isa_is_address (type) && (input_section->flags & SEC_ALLOC) != 0)
	    {
	      unsigned long symndx = ELF_R_SYM (rel->r_info);
	      struct elf_link_hash_entry *h
		= (symndx < symtab_hdr->sh_info ? NULL
		   : sym_hashes[symndx - symtab_hdr->sh_info]);
	      asection *sreloc = elf_section_data (input_section)->sreloc;
	      bool is_elsewhere;

	      while (h != NULL && (h->root.type == bfd_link_hash_indirect
				   || h->root.type == bfd_link_hash_warning))
		h = (struct elf_link_hash_entry *) h->root.u.i.link;
	      is_elsewhere = isa_is_elsewhere (info, h);
	      if (is_elsewhere || isa_moves (info, h))
		{
		  bfd_vma offset
		    = _bfd_elf_section_offset (info->output_bfd, info,
					       input_section, rel->r_offset);
		  /* Else it is in an entry of .eh_frame that goes.  */
		  if (offset != (bfd_vma) -1 && offset != (bfd_vma) -2)
		    ok &= isa_load_later (info, sreloc, start + offset,
					  is_elsewhere ? ISA_DATA_ADDRESS : ISA_DATA_LOADED,
					  is_elsewhere ? h : NULL,
					  is_elsewhere ? rel->r_addend : value);
		  if (is_elsewhere)
		    value = 0;
		}
	    }
	  if (howto->pc_relative)
	    value -= here;
	  if (bits < ISA_ADDRESS_BITS)
	    {
	      int64_t is = isa_address (value);
	      overflow = (is < -(1ll << (bits - 1))
			  || is >= 1ll << (bits - howto->pc_relative));
	    }
	  else if (bits > ISA_ADDRESS_BITS)
	    value = (howto->pc_relative
		     ? (bfd_vma) isa_address (value)
		     : value & (~0ull >> (64 - ISA_ADDRESS_BITS)));
	  isa_put (input_bfd, howto->size, value, where);
	}
      else
	{
	  const struct isa_fixup *fixup
	    = &isa_tables.fixups[isa_fixup_of[type]];
	  uint64_t bits = 0;
	  bfd_vma target = value;

	  if (relocation == NULL)
	    overflow = !isa_fits (fixup->field, fixup->shift, fixup->is_signed,
				  isa_address (value - here), &bits);
	  else if (rel + 1 < relend && rel[1].r_addend == ISA_IS_NEAR
		   && isa_is_shorter (ELF_R_TYPE (rel[1].r_info)))
	    {
	      bfd_vma pointer = 0;
	      asection *near;

	      isa_global_pointer (info, &pointer, &near);
	      overflow = !isa_fits (fixup->field, 0, true,
				    isa_address (value - pointer), &bits);
	    }
	  else
	    {
	      if (relocation->is_thread && !relocation->is_got)
		value = isa_thread_offset (info, value);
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
		  else if (may_relax
			   && !isa_relocation_of (ELF_R_TYPE
						  (pair->r_info))->is_got
			   && isa_jump_directly (input_bfd, where, here,
						 targets[pair - relocs]))
		    continue;
		  else if (isa_is_absolute (info, ELF_R_TYPE (pair->r_info),
					    targets[pair - relocs],
					    value - rel->r_addend))
		    value = targets[pair - relocs];
		  else
		    value = targets[pair - relocs] - (value - rel->r_addend);
		}
	      else if (isa_is_absolute (info, type, value, here))
		{
		  uint64_t word = isa_get (input_bfd, ISA_INSN_BYTES, where);

		  overflow = true;
		  for (unsigned i = 0; i < isa_tables.nuppers; i++)
		    {
		      const struct isa_variant *upper = &isa_tables.uppers[i];
		      const struct isa_instruction *from
			= &isa_tables.instructions[upper->instruction];

		      if ((word & from->mask) != from->match)
			continue;
		      isa_put (input_bfd, ISA_INSN_BYTES, word ^ upper->flip, where);
		      overflow = false;
		      break;
		    }
		}
	      else if (relocation->is_relative || relocation->is_got)
		value -= here;
	      bits = relocation->compute (value);
	      overflow |= !isa_reaches (relocation, fixup->field, value);
	    }
	  if (wrong == NULL && !overflow)
	    isa_put (input_bfd, ISA_INSN_BYTES,
		     isa_insert (fixup->field,
				 isa_get (input_bfd, ISA_INSN_BYTES, where),
				 bits),
		     where);
	  /* The rest of the address is in the next instruction.  */
	  if (wrong == NULL && !overflow && isa_second_of[type] >= 0)
	    {
	      where += ISA_INSN_BYTES;
	      fixup = &isa_tables.fixups[isa_second_of[type]];
	      relocation = &isa_tables.relocations[fixup->relocation];
	      if (!may_relax
		  || !isa_jump_directly (input_bfd, where, here + ISA_INSN_BYTES,
					 target))
		isa_put (input_bfd, ISA_INSN_BYTES,
			 isa_insert (fixup->field,
				     isa_get (input_bfd, ISA_INSN_BYTES, where),
				     relocation->compute (value)),
			 where);
	    }
	}

    report:
      if (wrong != NULL)
	{
	  info->callbacks->reloc_dangerous (info, wrong, input_bfd,
					    input_section, rel->r_offset);
	  ok = false;
	}
      if (overflow)
	{
	  unsigned long symndx = ELF_R_SYM (rel->r_info);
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

#if ISA_ELF_BITS == 64
#define TARGET_LITTLE_SYM	isa_elf64_vec
#define TARGET_LITTLE_NAME	"elf64-isa"
#else
#define TARGET_LITTLE_SYM	isa_elf32_vec
#define TARGET_LITTLE_NAME	"elf32-isa"
#endif

#define elf_info_to_howto_rel			NULL
#define elf_info_to_howto			isa_info_to_howto
#define elf_backend_relocate_section		isa_relocate_section
#define elf_backend_check_relocs		isa_check_relocs
#define elf_backend_late_size_sections		isa_late_size_sections
#define elf_backend_create_dynamic_sections	_bfd_elf_create_dynamic_sections
#define elf_backend_adjust_dynamic_symbol	isa_adjust_dynamic_symbol
#define elf_backend_finish_dynamic_symbol	isa_finish_dynamic_symbol
#define elf_backend_finish_dynamic_sections	isa_finish_dynamic_sections
#define elf_backend_reloc_type_class		isa_reloc_type_class

#define elf_backend_can_gc_sections		1
#define elf_backend_default_execstack		0
#define elf_backend_can_refcount		1
#define elf_backend_rela_normal			1
#define elf_backend_want_got_plt		0
#define elf_backend_got_header_size		0
#define elf_backend_plt_readonly		1
#define elf_backend_want_dynbss			0

#define elf_backend_copy_indirect_symbol	isa_copy_indirect_symbol

#define bfd_elf32_bfd_link_hash_table_create	isa_link_hash_table_create
#define bfd_elf32_bfd_reloc_type_lookup		isa_reloc_type_lookup
#define bfd_elf32_bfd_reloc_name_lookup		isa_reloc_name_lookup
#define bfd_elf32_bfd_relax_section		isa_relax_section
#define bfd_elf32_bfd_merge_private_bfd_data	isa_merge_private_bfd_data

#define bfd_elf64_bfd_link_hash_table_create	isa_link_hash_table_create
#define bfd_elf64_bfd_reloc_type_lookup		isa_reloc_type_lookup
#define bfd_elf64_bfd_reloc_name_lookup		isa_reloc_name_lookup
#define bfd_elf64_bfd_relax_section		isa_relax_section
#define bfd_elf64_bfd_merge_private_bfd_data	isa_merge_private_bfd_data

#if ISA_ELF_BITS == 64
#include "elf64-target.h"
#else
#include "elf32-target.h"
#endif
