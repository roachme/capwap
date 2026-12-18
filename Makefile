.PHONY: ac wtp
all: ac wtp

ac:
	gcc common/*.c ac/*.c capwap/*.c -o build/ac -I capwap -lpcap

wtp:
	gcc common/*.c wtp/*.c capwap/*.c -o build/wtp -I capwap -lpcap
