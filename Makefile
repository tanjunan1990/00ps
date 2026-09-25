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

obj-m += tripwire_lkm.o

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

.PHONY: all check-headers clean check load unload reload dmesg
