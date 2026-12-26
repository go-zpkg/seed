#!/usr/bin/bash
# The native gcc recipe, sourced (never run) by seed1/native.sh, which builds the
# third gcc pass of seed1, and by seed1/seed2.sh, which rebuilds the whole seed.
# ONE recipe, so that the compiler of seed1 and the compiler of seed2 are built by
# the same commands, in the same directories, from the same sources: the libgcc,
# libstdc++ and libsupc++ objects that the gcc driver programs link statically are
# then the same objects, and seed2 can equal seed3 bit for bit (DESIGN.md, M4).
#
# Why a native pass. Pass 2 of stage2.sh is a cross build (build != host), so the
# target libraries (libgcc, libstdc++, libsupc++) are compiled by the stage-1
# cross compiler, which has no default PIE or SSP and takes its headers from its
# own prefix. In a native build the target libraries are compiled by the compiler
# just built in the tree (GCC install docs, "Building": the runtime libraries are
# built with the stage being bootstrapped; "Configuration": with no --build and
# --host different from --target, the build is native). This is the compiler of
# LFS chapter 8 (final gcc, native, --disable-bootstrap, --enable-default-pie
# and --enable-default-ssp), and the rule of live-bootstrap (parts.rst): every
# stage is rebuilt with the previous one, with the same recipe.
#
# The caller defines, before calling toolchain_gcc: SRC and BLD (the source and
# build roots; they are the SAME paths in seed1 and in the rebuild, /seed1/src and
# /seed1/build, because they are written into the debug info and the libtool
# files), TGT, GCCV, JOBS, DEST (the DESTDIR, empty for an install into /), and
# the functions unpack and fresh.

toolchain_gcc() {
	unpack gcc-$GCCV.tar.xz
	unpack gmp-6.2.1.tar.xz
	unpack mpfr-4.1.0.tar.xz
	unpack mpc-1.2.1.tar.gz
	local g=$SRC/gcc-$GCCV
	ln -sfn "$SRC/gmp-6.2.1" "$g/gmp"
	ln -sfn "$SRC/mpfr-4.1.0" "$g/mpfr"
	ln -sfn "$SRC/mpc-1.2.1" "$g/mpc"
	# 64-bit libraries go in lib, not lib64 (LFS 6.18; for aarch64 the same edit
	# as stage2.sh). seed2.sh sets no SEED_ARCH: it gets the x86_64 command.
	case ${SEED_ARCH:-x86_64} in
	x86_64) sed -e '/m64=/s/lib64/lib/' -i.orig "$g/gcc/config/i386/t-linux64" ;;
	aarch64)
		sed -e '/mabi.lp64=/s/lib64/lib/' -i.orig "$g/gcc/config/aarch64/t-aarch64-linux"
		# A pattern that no longer matches would leave lib64 behind in silence.
		grep -q -F 'mabi.lp64=../lib$(' "$g/gcc/config/aarch64/t-aarch64-linux"
		;;
	*)
		echo "unknown SEED_ARCH $SEED_ARCH" >&2
		exit 1
		;;
	esac
	fresh gcc
	# The configuration of gcc pass 3, native; see DESIGN.md (M4) for
	# --disable-bootstrap.
	"$g/configure" --build="$TGT" --host="$TGT" --target="$TGT" --prefix=/usr \
		--enable-default-pie --enable-default-ssp --disable-bootstrap \
		--disable-nls --disable-multilib --disable-libatomic --disable-libgomp \
		--disable-libquadmath --disable-libsanitizer --disable-libssp \
		--disable-libvtv --enable-languages=c,c++
	make -j"$JOBS"
	make DESTDIR="$DEST" install
	ln -sf gcc "$DEST/usr/bin/cc"
}
