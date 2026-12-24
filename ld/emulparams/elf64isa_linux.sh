# Programs under Linux: the system tells them where their headers are.
source_sh ${srcdir}/emulparams/elf64isa.sh
unset EMBEDDED
GENERATE_SHLIB_SCRIPT=yes
GENERATE_PIE_SCRIPT=yes
# What a C library puts into the register that points to small data. No code of ours
# uses it.
OTHER_SDATA_SECTIONS="
  PROVIDE (__global_pointer\$ = .);"
