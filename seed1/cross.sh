#!/usr/bin/bash
# seed1 `cross` job, steps 1-4 (DESIGN.md, M3 plan): kernel UAPI headers, a
# cross binutils, gcc pass 1, and glibc 2.41, for $SEED_ARCH-linux-gnu. The x86_64
# job (the default) builds them with the seed0 pass3 compilers; the aarch64 job
# (DESIGN.md, M5) with the seed2 image's. It runs as root inside bwrap with that
# image as `/`, no network, and reads only:
#
#   /in/mirror   the seed0-sources distfile mirror (gcc, binutils, gmp, mpfr, mpc)
#   /in/s1src    the verified seed1-sources artifact (glibc, linux)
#
# Everything it leaves is under /seed1/tools (cross compilers) and /seed1/sysroot
# (headers and glibc); /seed1/src and /seed1/build are removed at the end, so the
# published layer holds results only.
set -eu

JOBS=${JOBS:-4}
S=/seed1
SRC=$S/src
BLD=$S/build
# The target. What differs between the two: the kernel's name for it, the line
# of gcc's multilib config that sends 64-bit libraries to lib64, and the dynamic
# loader's absolute name. The aarch64 loader lives in /lib, so that sysroot has
# no lib64 at all.
# Not named ARCH: the kernel's and other makefiles read that from the environment.
SEED_ARCH=${SEED_ARCH:-x86_64}
case $SEED_ARCH in
x86_64)
	KARCH=x86_64 T_LINUX=i386/t-linux64 ABI=m64=
	LOADER=/lib64/ld-linux-x86-64.so.2
	;;
aarch64)
	KARCH=arm64 T_LINUX=aarch64/t-aarch64-linux ABI=mabi.lp64=
	LOADER=/lib/ld-linux-aarch64.so.1
	;;
*)
	echo "unknown SEED_ARCH $SEED_ARCH" >&2
	exit 1
	;;
esac
TGT=$SEED_ARCH-seed-linux-gnu
TOOLS=$S/tools
SYSROOT=$S/sysroot

export LC_ALL=POSIX
export PATH=$TOOLS/bin:/usr/bin
# Fixed so that a second, independent build embeds the same strings.
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1}
umask 022

now() { date +%s; }
T0=$(now)
step() {
	local name=$1
	shift
	local t=$(now)
	echo "=== $name: start (+$((t - T0))s)"
	"$@"
	echo "=== $name: done in $(($(now) - t))s"
}

extract() {
	local f=$1
	case $f in
	*.tar.xz) tar --no-same-owner -xJf "$f" -C "$SRC" ;;
	*.tar.gz) tar --no-same-owner -xzf "$f" -C "$SRC" ;;
	*) echo "unknown archive $f" >&2; return 1 ;;
	esac
}

# sortlt: libtool lists the members of an extracted convenience archive with
# `find`, in directory order, and that order is that of the file system: the
# same build laid libsframe's objects into libbfd.a in two orders on two ext4
# volumes, and linked objdump differently (the seed1-repro job measured it,
# run 51274060375). Sorting the list makes the archives independent of the
# volume. The edit keeps the file's time, so nothing is regenerated.
sortlt() {
	local f
	for f in $(find "$SRC" -name ltmain.sh); do
		sed -e 's/-print | \$NL2SP`$/-print | sort | $NL2SP`/' "$f" >"$f.new"
		touch -r "$f" "$f.new"
		mv "$f.new" "$f"
	done
	grep -q -e '-print | sort | \$NL2SP`$' "$SRC/binutils-2.41/ltmain.sh"
}

unpack() {
	rm -rf "$S/src" "$S/build" "$S/tools" "$S/sysroot"
	mkdir -p "$SRC" "$BLD" "$TOOLS" "$SYSROOT/usr"
	extract /in/s1src/glibc-2.41.tar.xz
	extract /in/s1src/linux-6.12.120.tar.xz
	extract /in/mirror/binutils-2.41.tar.xz
	extract /in/mirror/gcc-15.2.0.tar.xz
	extract /in/mirror/gmp-6.2.1.tar.xz
	extract /in/mirror/mpfr-4.1.0.tar.xz
	extract /in/mirror/mpc-1.2.1.tar.gz
	# gcc builds its three math libraries in-tree (LFS 5.3).
	mv "$SRC/gmp-6.2.1" "$SRC/gcc-15.2.0/gmp"
	mv "$SRC/mpfr-4.1.0" "$SRC/gcc-15.2.0/mpfr"
	mv "$SRC/mpc-1.2.1" "$SRC/gcc-15.2.0/mpc"
	sortlt
	# Merged-usr sysroot, and the x86_64 loader's directory.
	ln -s usr/lib "$SYSROOT/lib"
	mkdir -p "$SYSROOT/usr/lib" "$SYSROOT/usr/bin" "$SYSROOT/usr/sbin"
	if [ "$SEED_ARCH" = x86_64 ]; then mkdir -p "$SYSROOT/lib64"; fi
	ln -s usr/bin "$SYSROOT/bin"
	ln -s usr/sbin "$SYSROOT/sbin"
}

headers() {
	cd "$SRC/linux-6.12.120"
	make mrproper
	# `headers_install` needs rsync, which pass3 lacks: build into usr/include
	# in the tree and copy the .h files (the LFS 5.4 recipe).
	make -j"$JOBS" ARCH="$KARCH" HOSTCC=gcc headers
	find usr/include -type f ! -name '*.h' -delete
	cp -r usr/include "$SYSROOT/usr"
}

binutils() {
	mkdir -p "$BLD/binutils"
	cd "$BLD/binutils"
	"$SRC/binutils-2.41/configure" --prefix="$TOOLS" --with-sysroot="$SYSROOT" \
		--target="$TGT" --disable-nls --enable-gprofng=no --disable-werror \
		--enable-new-dtags --enable-default-hash-style=gnu --enable-deterministic-archives
	make -j"$JOBS"
	make install
}

gcc1() {
	# 64-bit libraries go in lib, not lib64 (LFS 5.3): the target libraries that
	# stage 2 installs with this compiler's multi-os-directory land in /usr/lib.
	local t=$SRC/gcc-15.2.0/gcc/config/$T_LINUX
	sed -e "/$ABI/s/lib64/lib/" -i.orig "$t"
	# A sed that matches nothing succeeds: assert the edit is there.
	grep -q -F "$ABI../lib\$(" "$t"
	mkdir -p "$BLD/gcc"
	cd "$BLD/gcc"
	"$SRC/gcc-15.2.0/configure" --target="$TGT" --prefix="$TOOLS" \
		--with-glibc-version=2.41 --with-sysroot="$SYSROOT" --with-newlib \
		--without-headers --enable-default-pie --enable-default-ssp \
		--disable-nls --disable-shared --disable-multilib --disable-threads \
		--disable-libatomic --disable-libgomp --disable-libquadmath \
		--disable-libssp --disable-libvtv --disable-libstdcxx \
		--enable-languages=c,c++
	make -j"$JOBS"
	make install
	# The limits.h that the full gcc would have made (LFS 5.3).
	local d
	d=$(dirname "$("$TOOLS/bin/$TGT-gcc" -print-libgcc-file-name)")
	cat "$SRC/gcc-15.2.0/gcc/limitx.h" "$SRC/gcc-15.2.0/gcc/glimits.h" \
		"$SRC/gcc-15.2.0/gcc/limity.h" >"$d/include/limits.h"
}

glibc() {
	mkdir -p "$BLD/glibc"
	cd "$BLD/glibc"
	echo "rootsbindir=/usr/sbin" >configparms
	"$SRC/glibc-2.41/configure" --prefix=/usr --host="$TGT" \
		--build="$("$SRC/glibc-2.41/scripts/config.guess")" \
		--enable-kernel=5.4 --with-headers="$SYSROOT/usr/include" \
		--disable-nscd libc_cv_slibdir=/usr/lib BUILD_CC=gcc
	make -j"$JOBS"
	make DESTDIR="$SYSROOT" install
	# ldd names the loader by its absolute path; the sysroot is the root at run time.
	sed '/RTLDLIST=/s@/usr@@g' -i "$SYSROOT/usr/bin/ldd"
}

sanity() {
	cd "$BLD"
	echo 'int main(void){return 0;}' >dummy.c
	"$TGT-gcc" -xc dummy.c -o dummy
	readelf -l dummy >dummy.rl
	grep -F "$LOADER]" dummy.rl
	if [ "$SEED_ARCH" != x86_64 ]; then
		# Nothing built for the target runs here: check what the files say.
		readelf -h dummy >dummy.rh
		grep -F 'AArch64' dummy.rh
		readelf -h "$SYSROOT/usr/lib/${LOADER##*/}" >dummy.rh
		grep -F 'AArch64' dummy.rh
		grep -a -q -F 'release version 2.41' "$SYSROOT/usr/lib/libc.so.6"
		echo 'int main(){return 0;}' >dummy.cc
		"$TGT-g++" -c dummy.cc -o dummy.o
		test ! -e "$SYSROOT/lib64"
		test ! -e "$SYSROOT/usr/lib64"
		rm -f dummy dummy.c dummy.cc dummy.o dummy.rl dummy.rh
		return 0
	fi
	# The new loader must be glibc 2.41 and must run the binary against the new
	# libc: that proves the glibc we built is the one in use (the /lib64 link is
	# made when the sysroot becomes a root, in a later job).
	local ld=$SYSROOT/usr/lib/ld-linux-x86-64.so.2
	"$ld" --version | grep -F 'release version 2.41'
	"$ld" --library-path "$SYSROOT/usr/lib" ./dummy
	rm -f dummy dummy.c dummy.rl
}

step unpack unpack
step headers headers
step binutils binutils
step gcc-pass1 gcc1
step glibc glibc
step sanity sanity
rm -rf "$S/src" "$S/build"
echo "=== cross: complete in $(($(now) - T0))s"
