# tripwire_lkm — kernel module Makefile
#
# 常用命令:
#   make            编译模块(自动检查内核头文件是否就绪)
#   make clean      清理编译产物
#   make load       编译并加载模块(版本不匹配时自动重编译)
#   make unload     卸载模块
#   make reload     卸载 + 重新编译 + 加载
#   make check      显示 .ko 的 vermagic 与当前内核版本对比
#   make dmesg      查看模块最近的内核日志
#   make test       编译并运行策略单元测试(不需要内核,任何主机都能跑)

obj-m += tripwire_lkm.o
# Multi-file module: the module is named tripwire_lkm, so no source file may
# be called tripwire_lkm.c (kbuild forbids a module sharing a name with one
# of its sources). Hence tw_main.c, not tripwire_lkm.c.
tripwire_lkm-y := tw_main.o tw_canary.o tw_attrib.o

KVER  := $(shell uname -r)
KDIR  := /lib/modules/$(KVER)/build
PWD   := $(shell pwd)
KO    := tripwire_lkm.ko

all: check-headers
	$(MAKE) -C $(KDIR) M=$(PWD) modules

check-headers:
	@if [ ! -d "$(KDIR)" ]; then \
		echo "ERROR: 找不到当前内核 ($(KVER)) 的头文件目录: $(KDIR)"; \
		echo "请先运行: sudo apt install -y linux-headers-$(KVER) build-essential"; \
		exit 1; \
	fi

clean:
	@if [ -d "$(KDIR)" ]; then $(MAKE) -C $(KDIR) M=$(PWD) clean; fi
	@rm -f $(KO)
	@rm -f tests/test_policy tests/test_filter
	@rm -f tools/tw_fill_sim

# 策略层单元测试。tw_policy.h 是唯一存放判定的地方,它在内核态和用户态
# 都能编译,所以这些测试在任何有 C 编译器的主机上都能跑 —— 包括这台
# 没有 Linux 内核的开发机。见 docs/superpowers/specs/ §4 规则 3。
TWTEST := tests/test_policy
TWFILTER := tests/test_filter

test: $(TWTEST) $(TWFILTER)
	@./$(TWTEST)
	@./$(TWFILTER)

$(TWTEST): tests/test_policy.c tests/tap.h tw_policy.h tw_fill.h
	$(CC) -std=c99 -Wall -Wextra -I. -o $@ tests/test_policy.c

$(TWFILTER): tests/test_filter.c tests/tap.h tw_filter.h tw_policy.h
	$(CC) -std=c99 -Wall -Wextra -I. -o $@ tests/test_filter.c

# Offline filler simulator: builds a synthetic image from tw_fill.h and
# reports the same zero/entropy/compression statistics the host measures.
FILLSIM := tools/tw_fill_sim

fill-sim: $(FILLSIM)
	@./$(FILLSIM)

$(FILLSIM): tools/tw_fill_sim.c tw_fill.h tw_policy.h
	$(CC) -std=c99 -O2 -Wall -Wextra -I. -o $@ tools/tw_fill_sim.c -lz -lm

check: all
	@echo "--- 当前运行内核 ---"
	@uname -r
	@echo "--- 模块编译目标 ---"
	@modinfo $(KO) | grep -E '^(vermagic|version):' || true
	@MODVER=$$(modinfo -F vermagic $(KO) | awk '{print $$1}'); \
	if [ "$$MODVER" = "$(KVER)" ]; then \
		echo "OK: vermagic 与当前内核匹配,可以加载"; \
	else \
		echo "MISMATCH: 模块编译于 $$MODVER,当前内核 $(KVER),需要重编译"; \
		exit 1; \
	fi

load: check
	@if lsmod | grep -q '^tripwire_lkm'; then \
		echo "模块已加载,如需重载请用: make reload"; \
	else \
		sudo insmod $(KO) && echo "loaded: $(KO)"; \
	fi

unload:
	@if lsmod | grep -q '^tripwire_lkm'; then \
		sudo rmmod tripwire_lkm && echo "unloaded"; \
	else \
		echo "模块未加载"; \
	fi

reload: unload clean all
	sudo insmod $(KO) && echo "reloaded: $(KO)"

dmesg:
	@sudo dmesg | grep -i tripwire | tail -20

.PHONY: all check-headers clean check load unload reload dmesg test
