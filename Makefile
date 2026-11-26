CC ?= gcc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Iinclude
LDFLAGS ?= -lraven -lX11 -lpthread -lm -ldl

SRCS = src/json.c src/crypto.c src/config.c src/db.c src/guard.c \
       src/llm.c src/traffic.c src/agent.c src/engine.c src/report.c \
       src/server.c src/gui.c src/main.c
OBJS = $(SRCS:.c=.o)
CORE_OBJS = src/json.o src/crypto.o src/config.o src/db.o src/guard.o \
            src/llm.o src/traffic.o src/agent.o src/engine.o src/report.o \
            src/server.o src/gui.o

TARGET = artex

.PHONY: all clean test

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

src/%.o: src/%.c
	$(CC) $(CFLAGS) -c -o $@ $<

build/test_artex: tests/test_artex.c $(CORE_OBJS)
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

test: build/test_artex
	./build/test_artex

clean:
	rm -f $(OBJS) $(TARGET)
	rm -rf build
