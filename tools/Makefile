# Ground-truth fixture module. Built separately from the sensor: it must not
# depend on anything the sensor defines, which is what makes it usable as
# independent evidence.
#
# `make` — build tw_fixture.ko. Requires Linux kernel headers; run on the host.

obj-m := tw_fixture.o

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

.PHONY: all clean

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
