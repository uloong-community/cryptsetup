bin_PROGRAMS=cryptsetup

INCLUDES = \
	-I$(top_srcdir)				\
	-DDATADIR=\""$(datadir)"\"		\
	-DLOCALEDIR=\""$(datadir)/locale"\"	\
	-DLIBDIR=\""$(libdir)"\"		\
	-DPREFIX=\""$(prefix)"\"		\
	-DSYSCONFDIR=\""$(sysconfdir)"\"	\
	-DVERSION=\""$(VERSION)"\"		\
	-D_GNU_SOURCE				\
	-D_LARGEFILE64_SOURCE			\
	-D_FILE_OFFSET_BITS=64
	@LIBGCRYPT_CFLAGS@

LDFLAGS = \
	@LIBGCRYPT_LIBS@

cryptsetup_SOURCES =				\
	cryptsetup.c				\
	cryptsetup.h				\
	setup.c					\
	setup.h					\
	blockdev.h				\
	utils.c					\
	backends.c				\
	libdevmapper.c				\
	gcrypt.c
