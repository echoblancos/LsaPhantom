CC64    ?= x86_64-w64-mingw32-gcc
STRIP64 ?= x86_64-w64-mingw32-strip --strip-unneeded

EXT_INCLUDE ?= ../Extension-Kit/_include
CFLAGS       = -I $(EXT_INCLUDE) -w -Wno-int-conversion -Wno-incompatible-pointer-types -Os -s -DBOF -c

OUT = _bin

.PHONY: all bof clean

all: bof

bof: clean
	@mkdir -p $(OUT)
	@($(CC64) $(CFLAGS) phantom_tickets/phantom_tickets.c -o $(OUT)/phantom_tickets.x64.o \
		&& $(STRIP64) $(OUT)/phantom_tickets.x64.o) \
		&& echo '[+] phantom_tickets x64' \
		|| echo '[!] phantom_tickets x64'

clean:
	@rm -rf $(OUT)
