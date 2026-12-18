.PHONY: all msgd overlay test clean

all: msgd overlay

msgd:
	@$(MAKE) -C msgd

overlay:
	@$(MAKE) -C overlay

test:
	@$(MAKE) -C msgd test

clean:
	@$(MAKE) -C msgd clean
	@$(MAKE) -C overlay clean
