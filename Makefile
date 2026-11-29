CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra -Wformat=2 -Wshadow -std=c99
# hardening: FORTIFY, stack canaries, PIE, full RELRO
CPPFLAGS += -D_FORTIFY_SOURCE=2
CFLAGS  += -fstack-protector-strong -fPIE
LDFLAGS += -pie -Wl,-z,relro,-z,now
LDLIBS  := $(shell pkg-config --libs libcurl libcjson 2>/dev/null || echo -lcurl -lcjson)
CPPFLAGS += $(shell pkg-config --cflags libcurl libcjson 2>/dev/null)
PREFIX  ?= /usr/local

SRC := src/main.c src/config.c src/nvd.c src/analysis.c
OBJ := $(SRC:.c=.o)
BIN := cve

all: $(BIN)

$(BIN): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $(OBJ) $(LDFLAGS) $(LDLIBS)

src/%.o: src/%.c src/config.h src/nvd.h src/analysis.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

install: $(BIN)
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 755 $(BIN) $(DESTDIR)$(PREFIX)/bin/$(BIN)

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/$(BIN)

test: $(BIN)
	sh tests/run_tests.sh

clean:
	rm -f $(OBJ) $(BIN)

.PHONY: all install uninstall test clean
