.PHONY: ac wtp
all: ac wtp

init:
	mkdir -p build

ac: init
	gcc common/*.c ac/*.c capwap/*.c -o build/ac -I capwap -lpcap

wtp: init
	gcc common/*.c wtp/*.c capwap/*.c -o build/wtp -I capwap -lpcap
