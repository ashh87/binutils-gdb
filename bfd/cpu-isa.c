/* BFD support for an instruction set from a description.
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
#include "bfd.h"
#include "libbfd.h"
#include "opcode/isa.h"

/* From hls-isa; configure with CFLAGS=-I<its directory>.  */
#define ISA_TABLES_DATA
#include "isa-tables.h"

const bfd_arch_info_type bfd_isa_arch =
{
  32,				/* Bits in a word.  */
  32,				/* Bits in an address.  */
  8,				/* Bits in a byte.  */
  bfd_arch_isa,
  0,				/* Machine number.  */
  "isa",			/* Arch name.  */
  "isa",			/* Printable name.  */
  2,				/* Section alignment power.  */
  true,				/* The default, and the only one.  */
  bfd_default_compatible,
  bfd_default_scan,
  bfd_arch_default_fill,
  NULL,
  0				/* Maximum offset of a reloc from the start of
				   an insn.  */
};
