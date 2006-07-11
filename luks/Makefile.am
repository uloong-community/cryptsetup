moduledir = $(libdir)/cryptsetup

noinst_LTLIBRARIES = libluks.la

libluks_la_CFLAGS = -I sha

libluks_la_SOURCES = \
	af.c \
	pbkdf.c \
	keymanage.c \
	keyencryption.c \
	hexprint.c \
	random.c \
	sha/sha1.c \
	sha/hmac_sha1.h \
	sha/hmac.h \
	sha/hmac_sha1.c \
	sha/sha1.h \
	XORblock.h \
	pbkdf.h \
	random.h \
	af.h \
	luks.h

INCLUDES = -D_GNU_SOURCE			\
	-D_LARGEFILE64_SOURCE                   \
	-D_FILE_OFFSET_BITS=64                  \
        -I$(top_srcdir)/lib

EXTRA_DIST = sha/hmac.c testing/fileDiffer.py

ORIG_IMG = /tmp/luks-test-orig
IMG = /tmp/luks-test


LUKS_HEADER = S0-5 S6-7 S8-39 S40-71 S72-103 S104-107 S108-111 R112-131 R132-163 S164-167 S168-207 A0-591

KEY_SLOT0 = S208-211 S212-215 R216-247 S248-251 S251-255
KEY_MATERIAL0 = R4096-68096
KEY_MATERIAL0_EXT = R4096-68096

KEY_SLOT1 = S256-259 S260-263 R264-295 S296-299 S300-303 
KEY_MATERIAL1 = R69632-133632
KEY_MATERIAL1_EXT = S69632-133632

LOOPDEV = /dev/loop/5

test:
	(cd ..; make)
	@if [ `id -u` != 0 ]; then 	\
		echo Not root; \
	fi
	@if [ ! -e /tmp/key1 ]; then	\
		dd if=/dev/urandom of=/tmp/key1 count=1 bs=32; \
	fi
	@dd if=/dev/zero of=$(IMG) count=20000
	@-/sbin/losetup -d $(LOOPDEV)
	@/sbin/losetup $(LOOPDEV) $(IMG)

# Format Test
# All headers items and first key material section must change
	@cp $(IMG) $(ORIG_IMG)
	echo "kuh" | ../src/cryptsetup -v -i 1000 -c aes-cbc-essiv:sha256 luksFormat $(LOOPDEV)
	@sync
	testing/fileDiffer.py $(IMG) $(ORIG_IMG) $(LUKS_HEADER) $(KEY_SLOT0) $(KEY_MATERIAL0)

# Open Test
# Image must not change
	@cp $(IMG) $(ORIG_IMG)
	echo "kuh" | ../src/cryptsetup -v luksOpen $(LOOPDEV) dummy
	@sync
	testing/fileDiffer.py $(IMG) $(ORIG_IMG) 
	@-ls -l /dev/mapper/dummy > /dev/null && echo "success (1 of 5)"
	@../src/cryptsetup remove dummy

# Add Key Test
# Key Slot 1 and key material section 1 must change, the rest must not.
	@cp $(IMG) $(ORIG_IMG)
	@echo -e "kuh\nlala\n" | ../src/cryptsetup -v luksAddKey $(LOOPDEV)
	@sync
	testing/fileDiffer.py $(IMG) $(ORIG_IMG) $(KEY_SLOT1) $(KEY_MATERIAL1)
	@echo "lala" | ../src/cryptsetup -v luksOpen $(LOOPDEV) dummy
	@-ls -l /dev/mapper/dummy > /dev/null && echo "success (2 of 5)"
	@../src/cryptsetup -v remove dummy

# Delete Key Test
# Key Slot 1 and key material section 1 must change, the rest must not
	@cp $(IMG) $(ORIG_IMG)
	@../src/cryptsetup -v luksDelKey $(LOOPDEV) 1
	@sync
	testing/fileDiffer.py $(IMG) $(ORIG_IMG) $(KEY_SLOT1) $(KEY_MATERIAL1_EXT)
	@echo "lala" | ../src/cryptsetup -v luksOpen $(LOOPDEV) dummy 2>/dev/null || echo "success (3 of 4)"

# Add Key Test for Key Files
# Key Slot 1 and key material section 1 must change, the rest must not
	@cp $(IMG) $(ORIG_IMG)
	@echo -e "kuh\n" | ../src/cryptsetup -v luksAddKey $(LOOPDEV) /tmp/key1
	@sync
	testing/fileDiffer.py $(IMG) $(ORIG_IMG) $(KEY_SLOT1) $(KEY_MATERIAL1)
	@../src/cryptsetup -d /tmp/key1 -v luksOpen $(LOOPDEV) dummy
	@-ls -l /dev/mapper/dummy > /dev/null && echo "success (4 of 5)"
	@../src/cryptsetup -v remove dummy

# Format test for ESSIV, and some other parameters. 
	@dd if=/dev/zero of=$(IMG) count=20000
	@cp $(IMG) $(ORIG_IMG)
	@../src/cryptsetup -q -v -i 1000 -c aes-cbc-essiv:sha256 luksFormat $(LOOPDEV) /tmp/key1
	@sync
	testing/fileDiffer.py $(IMG) $(ORIG_IMG) $(LUKS_HEADER) $(KEY_SLOT0) $(KEY_MATERIAL0)
	@../src/cryptsetup -d /tmp/key1 -v luksOpen $(LOOPDEV) dummy
	@-ls -l /dev/mapper/dummy > /dev/null && echo "success (5 of 5)"
	@../src/cryptsetup -v remove dummy
