EXTENSION = pg_hqsphere
MODULE_big = pg_hqsphere
OBJS = pg_hqsphere.o
DATA = pg_hqsphere--0.1.0.sql pg_hqsphere--0.2.0.sql pg_hqsphere--0.1.0--0.2.0.sql \
       pg_hqsphere--0.2.0--0.2.1.sql
PGFILEDESC = "pg_hqsphere - Hamming search, structural fingerprints and stream analysis"

HQ_ROOT := $(abspath ..)
HQ_TARGET := $(if $(CARGO_TARGET_DIR),$(abspath $(CARGO_TARGET_DIR)),$(HQ_ROOT)/target)
HQ_LIB := $(HQ_TARGET)/release/libhq_sphere.a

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

# Cargo tracks transitive sources, manifests, lockfile and compiler flags.
# An unchanged archive keeps its timestamp, avoiding an unnecessary relink.
.PHONY: check-rust
$(HQ_LIB): check-rust
	cd "$(HQ_ROOT)" && cargo build --locked --release -p hq-ffi --target-dir "$(HQ_TARGET)"

$(OBJS) pg_hqsphere.bc: $(HQ_ROOT)/include/hq_sphere.h

$(MODULE_big)$(DLSUFFIX): $(HQ_LIB)
