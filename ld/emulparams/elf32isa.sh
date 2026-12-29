SCRIPT_NAME=elf
TEMPLATE_NAME=elf
OUTPUT_FORMAT="elf32-isa"
TEXT_START_ADDR=0x10000
MAXPAGESIZE="CONSTANT (MAXPAGESIZE)"
COMMONPAGESIZE="CONSTANT (COMMONPAGESIZE)"
ARCH=isa
MACHINE=
GENERATE_SHLIB_SCRIPT=
GENERATE_PIE_SCRIPT=
EMBEDDED=yes
NOP=0
# In the middle of what an instruction reaches from there, if that is 4 KiB.  Only for
# programs that ask for it, to put it into the register.
SDATA_START_SYMBOLS='PROVIDE (__global_pointer$ = . + 0x800);'
