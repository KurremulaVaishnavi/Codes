CC ?= gcc
CFLAGS ?= -Wall -Wextra -O2 -Isrc

SRC = src/main.c src/rules.c src/evaluator.c src/matcher.c src/dir_walk.c
TARGET = malware_scanner

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(SRC) -o $(TARGET)

clean:
	rm -f $(TARGET) $(TARGET).exe *.o

.PHONY: all clean
