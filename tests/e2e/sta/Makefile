# Builds the CAPWAP data-path station simulator (sta) and the AC-side echo
# peer (echod) into build/. Both attach via tap_open (TUNSETIFF).
all: sta echod

sta: sta.c
	gcc ../common/tap.c sta.c -o ../build/sta -I ../common

echod: echod.c
	gcc ../common/tap.c echod.c -o ../build/echod -I ../common

.PHONY: clean
clean:
	rm -f ../build/sta ../build/echod