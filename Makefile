UNAME := $(shell uname -r)
LIBBPF_HEADERS := /usr/include/bpf
CLANG ?= clang
LLVM_STRIP ?= llvm-strip
BPFTOOL ?= bpftool
ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

CFLAGS := -O2 -g -Wall -Werror $(CFLAGS)
GO ?= go
GOBUILD := $(GO) build
GOGENERATE := $(GO) generate

.PHONY: all clean generate vmlinux bpf go

all: go

vmlinux:
	@echo "Generating vmlinux.h..."
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

bpf: tcp_monitor.bpf.o

tcp_monitor.bpf.o: tcp_monitor.bpf.c vmlinux.h
	@echo "Compiling eBPF program..."
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) \
		-I $(LIBBPF_HEADERS) \
		-c $< -o $@
	$(LLVM_STRIP) -g $@

go: bpf
	@echo "Building Go binary..."
	$(GOBUILD) -o tcp_monitor main.go

clean:
	@echo "Cleaning up..."
	rm -f tcp_monitor
	rm -f tcp_monitor.bpf.o
	rm -f vmlinux.h

install: go
	@echo "Installing..."
	cp tcp_monitor /usr/local/bin/
