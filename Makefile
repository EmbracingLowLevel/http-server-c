CC      := gcc
CFLAGS  := -O2 -Wall -Wextra -Werror -std=c11

.PHONY: all test clean

all: httpserv

httpserv: httpserv.c
	$(CC) $(CFLAGS) httpserv.c -o httpserv

test: httpserv
	python3 test_and_bench.py

clean:
	rm -f httpserv
