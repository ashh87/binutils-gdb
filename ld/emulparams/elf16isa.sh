source_sh ${srcdir}/emulparams/elf32isa.sh
# The files are the same, but an address has 16 bits: memory begins at 0, and has no
# room to keep pages apart.
TEXT_START_ADDR=0
MAXPAGESIZE=1
COMMONPAGESIZE=1
