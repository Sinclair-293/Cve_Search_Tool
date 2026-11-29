CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra -Wformat=2 -Wshadow -std=c99
# hardening: FORTIFY, stack canaries, PIE, full RELRO
CPPFLAGS += -D_FORTIFY_SOURCE=2
CFLAGS  += -fstack-protector-strong -fPIE
LDFLAGS += -pie -Wl,-z,relro,-z,now
LDLIBS  := $(shell pkg-config --libs libcurl libcjson 2>/dev/null || echo -lcurl -lcjson)
CPPFLAGS += $(shell pkg-config --cflags libcurl libcjson 2>/dev/null)
PREFIX  ?= /usr/local

# GNU readline (history, arrow keys, tab completion in the shell) if installed;
# build with READLINE=0 to disable.
HASH := \#
READLINE ?= $(shell printf '$(HASH)include <stdio.h>\n$(HASH)include <readline/readline.h>\nint main(void){return 0;}\n' \
              | $(CC) -x c - -lreadline -o /dev/null 2>/dev/null && echo 1 || echo 0)
ifeq ($(READLINE),1)
CPPFLAGS += -DHAVE_READLINE
LDLIBS   += -lreadline
endif

SRC := src/main.c src/commands.c src/shell.c src/analysis.c src/nvd.c src/epss.c \
       src/http.c src/text.c src/config.c
OBJ := $(SRC:.c=.o)
HDR := $(wildcard src/*.h)
BIN := cve

all: $(BIN)

$(BIN): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $(OBJ) $(LDFLAGS) $(LDLIBS)

src/%.o: src/%.c $(HDR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

install: $(BIN)
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 755 $(BIN) $(DESTDIR)$(PREFIX)/bin/$(BIN)

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/$(BIN)

test: $(BIN)
	sh tests/run_tests.sh

clean:
	rm -f src/*.o $(BIN)

.PHONY: all install uninstall test clean
