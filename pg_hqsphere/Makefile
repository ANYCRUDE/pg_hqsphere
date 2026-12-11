EXTENSION = pg_hqsphere
MODULE_big = pg_hqsphere
OBJS = pg_hqsphere.o
DATA = pg_hqsphere--0.1.0.sql
PGFILEDESC = "pg_hqsphere - 0% FN Hamming/pHash MIH Index, 7+ GB/s Binary Fingerprint & Stego X-Ray"

HQ_ROOT := $(abspath ..)
HQ_LIB := $(HQ_ROOT)/target/release/libhq_sphere.a

PG_CPPFLAGS += -I$(HQ_ROOT)/include -O2
SHLIB_LINK += $(HQ_LIB)

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
  SHLIB_LINK += -Wl,-dead_strip -framework CoreFoundation -framework Security
else
  SHLIB_LINK += -Wl,--gc-sections -lpthread -ldl -lm
endif

PG_CONFIG ?= pg_config
PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)

$(HQ_LIB):
	cd $(HQ_ROOT) && cargo build --release -p hq-ffi

$(MODULE_big)$(DLSUFFIX): $(HQ_LIB)
