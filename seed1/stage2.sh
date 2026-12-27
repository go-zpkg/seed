#!/usr/bin/bash
# seed1 `stage2` (DESIGN.md, M3 plan): libstdc++, the base userland, binutils and
# gcc pass 2, cross-compiled with the `cross` tools into the sysroot (LFS 5.6 and
# chapter 6), so the sysroot becomes a self-hosting root. It runs as root inside
# bwrap with the `cross` image as `/`, no network, and reads only:
#
#   /in/mirror   the seed0-sources distfile mirror (checksums from live-bootstrap)
#   /in/s1src    the verified seed1-sources (coreutils, findutils: not in the mirror
#                in a buildable form); the mirror is tried first
#
# The sysroot ($S/sysroot) is merged-usr, for $SEED_ARCH (default x86_64, loader at
# /lib64/ld-linux-x86-64.so.2; aarch64, DESIGN.md M5, at
# /lib/ld-linux-aarch64.so.1); it is the root of the next stage. Sources and build
# trees are removed at the end: the layer holds results only.
set -eu

JOBS=${JOBS:-4}
S=/seed1
SRC=$S/src
BLD=$S/build
# The target, as in cross.sh.
SEED_ARCH=${SEED_ARCH:-x86_64}
case $SEED_ARCH in
x86_64) T_LINUX=i386/t-linux64 ABI=m64= ;;
aarch64) T_LINUX=aarch64/t-aarch64-linux ABI=mabi.lp64= ;;
*)
	echo "unknown SEED_ARCH $SEED_ARCH" >&2
	exit 1
	;;
esac
TGT=$SEED_ARCH-seed-linux-gnu
TOOLS=$S/tools
ROOT=$S/sysroot
GCCV=15.2.0

export LC_ALL=POSIX
# Build-host tools only: the target's binaries (needing the target's loader) never run here.
export PATH=$TOOLS/bin:/usr/bin
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1}
umask 022

now() { date +%s; }
T0=$(now)
step() {
	local name=$1
	shift
	# STAGE2_FROM=<step> resumes a development run on a tree that already holds
	# the earlier steps; CI never sets it.
	if [ -n "${STAGE2_FROM:-}" ] && [ "$name" != prepare ]; then
		if [ "$name" = "$STAGE2_FROM" ]; then STAGE2_FROM=; else return 0; fi
	fi
	local t=$(now)
	echo "=== $name: start (+$((t - T0))s)"
	"$@"
	echo "=== $name: done in $(($(now) - t))s"
}

# sortlt: libtool lists the members of an extracted convenience archive in
# directory order, which is the file system's; sorting it makes the archives
# independent of the volume (see cross.sh). The file's time is kept.
sortlt() {
	local f
	for f in $(find "$SRC" -name ltmain.sh); do
		sed -e 's/-print | \$NL2SP`$/-print | sort | $NL2SP`/' "$f" >"$f.new"
		touch -r "$f" "$f.new"
		mv "$f.new" "$f"
	done
}

# unpack NAME-VERSION ARCHIVE: the tree lands in $SRC/NAME-VERSION.
unpack() {
	local f=/in/mirror/$1
	[ -f "$f" ] || f=/in/s1src/$1
	tar --no-same-owner -xf "$f" -C "$SRC"
	sortlt
}

# fresh DIR: an empty build directory, entered.
fresh() {
	rm -rf "$BLD/$1"
	mkdir -p "$BLD/$1"
	cd "$BLD/$1"
}

BUILD=x86_64-pc-linux-gnu
# gcc 15 defaults to C23; the older GNU packages (m4, make, findutils...) are C17
# code (a `bool`/`false` keyword clash otherwise), so they are built as gnu17.
CC17="$TGT-gcc -std=gnu17 -Wno-error=implicit-function-declaration -Wno-error=implicit-int -Wno-error=int-conversion -Wno-error=incompatible-pointer-types"

# gnu NAME ARCHIVE [configure args...]: the LFS ch. 6 recipe for a GNU package.
gnu() {
	local name=$1 archive=$2
	shift 2
	unpack "$archive"
	fresh "$name"
	"$SRC/$name/configure" --prefix=/usr --build="$BUILD" --host="$TGT" "CC=$CC17" "$@"
	make -j"$JOBS"
	make DESTDIR="$ROOT" install
}

prepare() {
	rm -rf "$SRC" "$BLD"
	mkdir -p "$SRC" "$BLD"
	mkdir -p "$ROOT/etc" "$ROOT/var" "$ROOT/tmp" "$ROOT/proc" "$ROOT/dev" "$ROOT/sys" "$ROOT/root"
	chmod 1777 "$ROOT/tmp"
	# The x86_64 loader's absolute name is /lib64/ld-linux-x86-64.so.2
	# (merged-usr); aarch64 has no lib64.
	rm -rf "$ROOT/lib64"
	if [ "$SEED_ARCH" = x86_64 ]; then ln -s usr/lib "$ROOT/lib64"; fi
}

libstdcxx() {
	unpack gcc-$GCCV.tar.xz
	fresh libstdcxx
	"$SRC/gcc-$GCCV/libstdc++-v3/configure" --host="$TGT" --build="$BUILD" \
		--prefix=/usr --disable-multilib --disable-nls --disable-libstdcxx-pch \
		--with-gxx-include-dir="/tools/$TGT/include/c++/$GCCV"
	make -j"$JOBS"
	make DESTDIR="$ROOT" install
	rm -f "$ROOT"/usr/lib/lib{stdc++{,exp,fs},supc++}.la
	# The cross g++ looks for its C++ headers under its own prefix ($TOOLS), not
	# under the sysroot; LFS has no such gap because its prefix is the sysroot's /tools.
	mkdir -p "$TOOLS/$TGT/include/c++"
	ln -sfn "$ROOT/tools/$TGT/include/c++/$GCCV" "$TOOLS/$TGT/include/c++/$GCCV"
}

m4() { gnu m4-1.4.19 m4-1.4.19.tar.xz; }
bash_() {
	gnu bash-5.2.15 bash-5.2.15.tar.gz --without-bash-malloc \
		"CC_FOR_BUILD=gcc -std=gnu17 -Wno-error=implicit-function-declaration -Wno-error=implicit-int"
	ln -sf bash "$ROOT/usr/bin/sh"
}
coreutils() {
	# The mirror's coreutils-9.4.tar.gz is a git snapshot (no configure); the release
	# tarball is pinned in seed1/sources.txt and comes from seed1-sources.
	gnu coreutils-9.4 coreutils-9.4.tar.xz --enable-install-program=hostname \
		--enable-no-install-program=kill,uptime
	mkdir -p "$ROOT/usr/sbin"
	mv "$ROOT/usr/bin/chroot" "$ROOT/usr/sbin/chroot"
}
diffutils() { gnu diffutils-3.10 diffutils-3.10.tar.xz; }
file_() {
	unpack file-5.44.tar.gz
	# file needs a native `file` of the same version to compile its magic.
	fresh file-native
	"$SRC/file-5.44/configure" --disable-bzlib --disable-libseccomp \
		--disable-xzlib --disable-zlib
	make -j"$JOBS"
	local native=$PWD
	fresh file
	"$SRC/file-5.44/configure" --prefix=/usr --host="$TGT" --build="$BUILD" "CC=$CC17"
	make -j"$JOBS" FILE_COMPILE="$native/src/file"
	make DESTDIR="$ROOT" install
	rm -f "$ROOT/usr/lib/libmagic.la"
}
findutils() { gnu findutils-4.10.0 findutils-4.10.0.tar.xz --localstatedir=/var/lib/locate; }
gawk_() {
	unpack gawk-5.3.0.tar.xz
	sed 's/extras//' -i "$SRC/gawk-5.3.0/Makefile.in"
	fresh gawk
	"$SRC/gawk-5.3.0/configure" --prefix=/usr --host="$TGT" --build="$BUILD" "CC=$CC17"
	make -j"$JOBS"
	make DESTDIR="$ROOT" install
}
grep_() { gnu grep-3.12 grep-3.12.tar.xz; }
gzip_() { gnu gzip-1.13 gzip-1.13.tar.xz; }
# make 4.2.1's bundled glob.c names glibc-internal __alloca/__stat on glibc >= 2.27.
make_() { gnu make-4.2.1 make-4.2.1.tar.gz --without-guile "CPPFLAGS=-D__alloca=alloca -D__stat=stat"; }
patch_() { gnu patch-2.8 patch-2.8.tar.xz; }
sed_() { gnu sed-4.8 sed-4.8.tar.xz; }
tar_() { gnu tar-1.34 tar-1.34.tar.xz; }

binutils2() {
	unpack binutils-2.41.tar.xz
	fresh binutils2
	"$SRC/binutils-2.41/configure" --prefix=/usr --build="$BUILD" --host="$TGT" \
		--disable-nls --enable-shared --enable-gprofng=no --disable-werror \
		--enable-64-bit-bfd --enable-new-dtags --enable-default-hash-style=gnu \
		--enable-deterministic-archives
	make -j"$JOBS"
	make DESTDIR="$ROOT" install
	rm -f "$ROOT"/usr/lib/lib{bfd,ctf,ctf-nobfd,opcodes,sframe}.{a,la}
}

gcc2() {
	# libstdcxx unpacked the same tree; do not unpack over it, and let tar errors show.
	[ -d "$SRC/gcc-$GCCV" ] || unpack gcc-$GCCV.tar.xz
	unpack gmp-6.2.1.tar.xz
	unpack mpfr-4.1.0.tar.xz
	unpack mpc-1.2.1.tar.gz
	local g=$SRC/gcc-$GCCV
	ln -sfn "$SRC/gmp-6.2.1" "$g/gmp"
	ln -sfn "$SRC/mpfr-4.1.0" "$g/mpfr"
	ln -sfn "$SRC/mpc-1.2.1" "$g/mpc"
	# 64-bit libraries go in lib, not lib64 (LFS 6.18).
	sed -e "/$ABI/s/lib64/lib/" -i.orig "$g/gcc/config/$T_LINUX"
	grep -q -F "$ABI../lib\$(" "$g/gcc/config/$T_LINUX"
	fresh gcc2
	mkdir -p "$TGT/libgcc"
	"$g/configure" --build="$BUILD" --host="$TGT" --target="$TGT" \
		LDFLAGS_FOR_TARGET="-L$PWD/$TGT/libgcc" --prefix=/usr \
		--with-build-sysroot="$ROOT" --enable-default-pie --enable-default-ssp \
		--disable-nls --disable-multilib --disable-libatomic --disable-libgomp \
		--disable-libquadmath --disable-libsanitizer --disable-libssp \
		--disable-libvtv --enable-languages=c,c++
	make -j"$JOBS"
	make DESTDIR="$ROOT" install
	ln -sf gcc "$ROOT/usr/bin/cc"
}

# cross_sanity: the checks for a target whose binaries cannot run here. Every
# ELF file in the sysroot, objects and archive members included, must be for the
# target: one build-host binary that slipped in would only fail on the target.
cross_sanity() {
	cd "$BLD"
	printf '#include <iostream>\nint main(){std::cout<<"ok\\n";}\n' >d.cc
	"$TGT-g++" d.cc -o d.cc.out -L"$ROOT/usr/lib" -lgcc_s
	readelf -l d.cc.out >rl.txt
	grep -F '/lib/ld-linux-aarch64.so.1]' rl.txt
	local f
	for f in usr/bin/bash usr/bin/gcc usr/bin/g++ usr/bin/ld usr/bin/make; do
		readelf -l "$ROOT/$f" >rl.txt
		grep -F '/lib/ld-linux-aarch64.so.1]' rl.txt
	done
	# readelf fails on the files that are not ELF; only what it could read counts.
	# This sweep alone does not see an unreadable ELF file, or a sweep that read
	# almost nothing: the workflow then runs `seedtool elf check`, which does.
	find "$ROOT" -type f -exec readelf -h {} + >headers.txt 2>/dev/null || true
	grep -E '^ *Machine:' headers.txt >machines.txt
	echo "ELF headers read: $(grep -c . machines.txt)"
	if grep -v -F 'AArch64' machines.txt; then
		echo "not every ELF file of the sysroot is AArch64" >&2
		return 1
	fi
	test ! -e "$ROOT/usr/lib64"
	test ! -e "$ROOT/lib64"
	test -e "$ROOT/usr/lib/libgcc_s.so.1"
	test -d "$ROOT/usr/include/c++/$GCCV"
	rm -f d.cc d.cc.out rl.txt headers.txt machines.txt
	rm -rf "$ROOT/tools"
}

sanity() {
	if [ "$SEED_ARCH" != x86_64 ]; then
		cross_sanity
		return
	fi
	cd "$BLD"
	echo 'int main(void){return 0;}' >dummy.c
	"$TGT-gcc" -xc dummy.c -o dummy
	"$ROOT/usr/lib/ld-linux-x86-64.so.2" --library-path "$ROOT/usr/lib" ./dummy
	# libstdc++.so needs libgcc_s, which the stage-1 g++ (built --disable-shared,
	# so it links the static libgcc) does not add by itself.
	printf '#include <iostream>\nint main(){std::cout<<"ok\\n";}\n' >d.cc
	"$TGT-g++" d.cc -o d.cc.out -L"$ROOT/usr/lib" -lgcc_s
	test ! -e "$ROOT/usr/lib64/libgcc_s.so.1"
	"$ROOT/usr/lib/ld-linux-x86-64.so.2" --library-path "$ROOT/usr/lib" ./d.cc.out | grep -x ok
	test -x "$ROOT/usr/bin/gcc" && test -L "$ROOT/lib64"
	rm -f dummy dummy.c d.cc d.cc.out
	# The pass-1 libstdc++ headers installed under $ROOT/tools (the cross g++'s
	# include dir) are stale once gcc pass 2 has installed its own under /usr
	# (LFS removes /tools at this point too); the native g++ must not see them.
	test -d "$ROOT/usr/include/c++/$GCCV"
	rm -rf "$ROOT/tools"
}

step prepare prepare
step libstdc++ libstdcxx
for p in m4 bash_ coreutils diffutils file_ findutils gawk_ grep_ gzip_ make_ patch_ sed_ tar_; do
	step "${p%_}" "$p"
done
step binutils-pass2 binutils2
step gcc-pass2 gcc2
step sanity sanity
rm -rf "$SRC" "$BLD"
echo "=== stage2: complete in $(($(now) - T0))s"
