#---------------------------------------------------------------------------------
.SUFFIXES:
#---------------------------------------------------------------------------------

# `make test` and `make clean` do not require devkitPro.
ifneq ($(filter-out test clean,$(if $(MAKECMDGOALS),$(MAKECMDGOALS),all)),)
ifeq ($(strip $(DEVKITPRO)),)
$(error "Please set DEVKITPRO in your environment. export DEVKITPRO=<path to>/devkitpro")
endif

TOPDIR ?= $(CURDIR)
include $(DEVKITPRO)/libnx/switch_rules
endif

TARGET		:=	openpak-msgd
CONFIG_JSON	:=	main.json
BUILD		:=	build
SOURCES		:=	source
INCLUDES	:=	../include source

ARCH	:=	-march=armv8-a+crc+crypto -mtune=cortex-a57 -mtp=soft -fPIE

CFLAGS	:=	-g -Wall -Wextra -O2 -std=gnu11 -ffunction-sections -fdata-sections \
			$(ARCH) $(DEFINES)
CFLAGS	+=	$(INCLUDE) -D__SWITCH__

CXXFLAGS	:= $(CFLAGS) -fno-rtti -fno-exceptions
ASFLAGS		:= -g $(ARCH)
LDFLAGS		=  -specs=$(DEVKITPRO)/libnx/switch.specs -g $(ARCH) -Wl,--gc-sections -Wl,-Map,$(notdir $*.map)

LIBS	:= -lnx
LIBDIRS	:= $(PORTLIBS) $(LIBNX)

ifneq ($(BUILD),$(notdir $(CURDIR)))

export OUTPUT	:=	$(CURDIR)/$(TARGET)
export TOPDIR	:=	$(CURDIR)

export VPATH	:=	$(foreach dir,$(SOURCES),$(CURDIR)/$(dir))
export DEPSDIR	:=	$(CURDIR)/$(BUILD)

CFILES		:=	$(foreach dir,$(SOURCES),$(notdir $(wildcard $(dir)/*.c)))
CPPFILES	:=	$(foreach dir,$(SOURCES),$(notdir $(wildcard $(dir)/*.cpp)))
SFILES		:=	$(foreach dir,$(SOURCES),$(notdir $(wildcard $(dir)/*.s)))

ifeq ($(strip $(CPPFILES)),)
	export LD	:=	$(CC)
else
	export LD	:=	$(CXX)
endif

export OFILES_SRC	:=	$(CPPFILES:.cpp=.o) $(CFILES:.c=.o) $(SFILES:.s=.o)
export OFILES		:=	$(OFILES_SRC)

export INCLUDE	:=	$(foreach dir,$(INCLUDES),-I$(CURDIR)/$(dir)) \
					$(foreach dir,$(LIBDIRS),-I$(dir)/include) \
					-I$(CURDIR)/$(BUILD)

export LIBPATHS	:=	$(foreach dir,$(LIBDIRS),-L$(dir)/lib)
export APP_JSON	:=	$(TOPDIR)/$(CONFIG_JSON)

.PHONY: $(BUILD) clean all test

all: $(BUILD)

$(BUILD):
	@[ -d $@ ] || mkdir -p $@
	@$(MAKE) --no-print-directory -C $(BUILD) -f $(CURDIR)/Makefile

clean:
	@echo clean msgd ...
	@rm -fr $(BUILD) $(TARGET).nsp $(TARGET).nso $(TARGET).npdm $(TARGET).elf $(TARGET).map test/out

else
.PHONY: all

DEPENDS	:=	$(OFILES:.o=.d)

all: $(OUTPUT).nsp

$(OUTPUT).nsp: $(OUTPUT).nso $(OUTPUT).npdm

$(OUTPUT).nso: $(OUTPUT).elf

$(OUTPUT).elf: $(OFILES)

-include $(DEPENDS)

endif

#---------------------------------------------------------------------------------
# Host-side ASan/UBSan test (no devkitPro). Binaries go under $(TESTDIR), never /tmp.
#---------------------------------------------------------------------------------
TESTDIR ?= $(CURDIR)/test/out
HOST_CC ?= cc

.PHONY: test
test:
	@mkdir -p $(TESTDIR)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined \
		-I../include -Isource \
		-o $(TESTDIR)/test_core test/test_core.c source/core.c
	$(TESTDIR)/test_core
	sed '/^#include <switch.h>/d' source/http.h > $(TESTDIR)/poll_http.h
	awk '/^static bool ensure_acc_init\(/{copy=1} /^static Result acc_open_baas_manager\(/{copy=0} copy{print}' source/main.c > $(TESTDIR)/account.inc
	awk '/^static int playing_user\(/{copy=1} copy{print} copy && /^}/{exit}' source/main.c > $(TESTDIR)/playing.inc
	awk '/^static bool idle_user\(/{copy=1} /^static bool still_playing\(/{copy=0} copy{print}' source/main.c > $(TESTDIR)/idle.inc
	awk '/^static bool refresh_profiles\(/{copy=1} copy{print} copy && /^}/{exit}' source/main.c > $(TESTDIR)/profiles.inc
	awk '/^static bool poll_current\(/{copy=1} /^static OpmsgHttpResult poll_events\(/{poll=1} copy{print} poll && /^}/{exit}' source/main.c > $(TESTDIR)/poll.inc
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined \
		-I../include -Isource -I$(TESTDIR) -o $(TESTDIR)/test_poll test/test_poll.c source/core.c
	$(TESTDIR)/test_poll
	awk '/^done:/{copy=1; next} copy && /return result;/{exit} copy{print}' source/http.c > $(TESTDIR)/cleanup.inc
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined \
		-I$(TESTDIR) -o $(TESTDIR)/test_cleanup test/test_cleanup.c
	$(TESTDIR)/test_cleanup
