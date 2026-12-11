CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra
BUILD   := build
ELF     := $(BUILD)/expander

.PHONY: all run test clean

all: $(ELF)

$(ELF): elf/expander.c | $(BUILD)
	$(CC) $(CFLAGS) -o $@ $<

$(BUILD):
	mkdir -p $(BUILD)

run: $(ELF)
	cd app && EXPANDER_BIN=$(CURDIR)/$(ELF) python3 -I webapp.py

test: $(ELF)
	python3 -I tests/smoke_test.py

clean:
	rm -rf $(BUILD) data
