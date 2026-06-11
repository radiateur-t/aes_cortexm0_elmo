TARGET = elmo_aes

PREFIX   ?= arm-none-eabi
CC       := $(PREFIX)-gcc
LD       := $(PREFIX)-gcc
OBJCOPY  := $(PREFIX)-objcopy
OBJDUMP  := $(PREFIX)-objdump

FP_FLAGS  ?= -msoft-float
ARCH_FLAGS = -mthumb -mcpu=cortex-m0 $(FP_FLAGS)

LDSCRIPT = main.ld

CFLAGS  += -Os -g
CFLAGS  += -Wextra -Wshadow -Wimplicit-function-declaration
CFLAGS  += -Wredundant-decls -Wmissing-prototypes -Wstrict-prototypes
CFLAGS  += -fno-common -ffunction-sections -fdata-sections

CPPFLAGS += -MD -Wall -Wundef -Isrc

LDFLAGS  += --static -nostartfiles
LDFLAGS  += -T$(LDSCRIPT)
LDFLAGS  += -Wl,-Map=$(TARGET).map
LDFLAGS  += -Wl,--gc-sections

LDLIBS   += -Wl,--start-group -lc -lgcc -lnosys -Wl,--end-group

SRCC = src/main.c src/aes.c
SRCS = src/aes_enc.S src/aes_tables.S elmoasmfunctions.s
OBJC = $(patsubst src/%.c, %.o, $(SRCC))
OBJS = $(patsubst src/%.S, %.o, $(patsubst %.s, %.o, $(SRCS)))

all: $(TARGET).elf $(TARGET).bin

$(TARGET).elf: $(OBJC) $(OBJS) $(LDSCRIPT)
	$(LD) $(LDFLAGS) vector.o $(ARCH_FLAGS) $(OBJC) $(OBJS) $(LDLIBS) -o $@

$(TARGET).bin: $(TARGET).elf
	$(OBJCOPY) -Obinary $< $@

%.o: src/%.c
	$(CC) $(CFLAGS) $(CPPFLAGS) $(ARCH_FLAGS) -c $< -o $@

%.o: src/%.S
	$(CC) $(CFLAGS) $(CPPFLAGS) $(ARCH_FLAGS) -c $< -o $@

%.o: %.s
	$(CC) $(CFLAGS) $(CPPFLAGS) $(ARCH_FLAGS) -c $< -o $@

clean:
	rm -f $(OBJC) $(OBJS) $(TARGET).elf $(TARGET).bin $(TARGET).map *.d src/*.d

.PHONY: all clean
