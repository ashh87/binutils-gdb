# Programs under Linux: the system tells them where their headers are.
source_sh ${srcdir}/emulparams/elf32isa.sh
unset EMBEDDED
GENERATE_SHLIB_SCRIPT=yes
GENERATE_PIE_SCRIPT=yes
