.PHONY: ac wtp
all: ac wtp

init:
	mkdir -p build

ac: init
	gcc common/*.c ac/daemon/*.c capwap/*.c -o build/acd -I capwap -lpcap

wtp: init
	gcc common/*.c wtp/*.c capwap/*.c -o build/wtp -I capwap -lpcap
