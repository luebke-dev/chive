# chive - vanity address generator for Tor onion v3 services
#
#   make                build ./chive
#   make check          run the whole test chain
#   make bench          measure this machine
#   make install        install to $(PREFIX)/bin  (default /usr/local)
#
# The default build targets x86-64-v2 and reaches AVX-512 IFMA through function
# attributes plus a runtime check. The result therefore starts on any x86-64
# CPU and reports what it needs when the instructions are missing. Building
# with NATIVE=1 pins the binary to this machine and gains nothing measurable.

VERSION ?= $(shell cat VERSION 2>/dev/null || echo unknown)
PREFIX  ?= /usr/local
CXX     ?= g++

BASE_ARCH ?= x86-64-v2
ifeq ($(NATIVE),1)
  ARCHFLAGS = -march=native
else
  ARCHFLAGS = -march=$(BASE_ARCH)
endif

CXXFLAGS ?= -O3 -std=c++17
FLAGS = $(CXXFLAGS) $(ARCHFLAGS) -Isrc -DCHIVE_VERSION='"$(VERSION)"' -pthread
HDRS  = src/fe.h src/ge.h src/fe8.h src/ge8.h src/consts.h src/host.h src/keccak_tables.h

all: chive

chive: src/chive.cpp $(HDRS)
	$(CXX) $(FLAGS) -o $@ src/chive.cpp

# Regenerate the headers that are derived from the specifications.
generate:
	python3 tools/gen_consts.py
	python3 tools/gen_keccak.py

test_scalar: test/test_scalar.cpp src/fe.h src/ge.h src/consts.h
	$(CXX) $(FLAGS) -o $@ test/test_scalar.cpp

test_vector: test/test_vector.cpp $(HDRS)
	$(CXX) $(FLAGS) -o $@ test/test_vector.cpp

test_host: test/test_host.cpp src/host.h src/keccak_tables.h
	$(CXX) $(FLAGS) -o $@ test/test_host.cpp

check: test_scalar test_vector test_host
	@echo "--- scalar path against Python and the reference ed25519 ---"
	@./test_scalar > .test_scalar.out && tail -2 .test_scalar.out
	@python3 test/verify_scalar.py < .test_scalar.out
	@rm -f .test_scalar.out
	@echo "--- AVX-512 path against the scalar path ---"
	@./test_vector
	@echo "--- SHA3, base32, address construction ---"
	@./test_host | head -5

bench: chive
	./chive --bench 5 zzzzzzzzzzzz

install: chive
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 755 chive $(DESTDIR)$(PREFIX)/bin/chive

clean:
	rm -f chive test_scalar test_vector test_host .test_scalar.out

.PHONY: all check bench install clean generate
