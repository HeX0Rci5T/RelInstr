obj	= bblock.o rel.o util.o
BDIR	= ./build
CFLAGS	= -w -g
PWD	= $(shell pwd)

all: library

install: library
	sudo cp -r $(PWD) /usr/local/include/
	sudo cp $(PWD)/$(BDIR)/libelfcore.a /usr/local/lib/
	sudo ldconfig

.PHONY: library
library: $(obj)
	cd $(BDIR); ar rvs libelfcore.a $^

%.o: src/%.cc
	gcc -c $< -o $(BDIR)/$@ $(CFLAGS)
