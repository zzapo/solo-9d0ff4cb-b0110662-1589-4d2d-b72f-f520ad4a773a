ifeq ($(origin CC),default)
CC := gcc
endif
CFLAGS  ?= -O2 -Wall -Wextra
BUILD   := build
ELF     := $(BUILD)/expander
PYTHON  ?= python3

.PHONY: all run test test-concurrency clean

all: $(ELF)

$(ELF): elf/expander.c | $(BUILD)
	$(CC) $(CFLAGS) -o $@ $<

$(BUILD):
	mkdir -p $(BUILD)

run: $(ELF)
	cd app && EXPANDER_BIN=$(CURDIR)/$(ELF) $(PYTHON) -I webapp.py

test: $(ELF)
	$(PYTHON) -I tests/smoke_test.py

test-concurrency: $(ELF)
	$(PYTHON) -I tests/concurrency_test.py

clean:
	rm -rf $(BUILD) data
