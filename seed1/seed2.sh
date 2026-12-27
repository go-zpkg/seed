#!/usr/bin/bash
# seed `rebuild` (DESIGN.md, M4): rebuilds the whole of seed1, toolchain and
# userland, NATIVELY, from the same pinned sources, into a fresh tree. The same
# script produces seed2 (inside seed1), seed3 (inside seed2) and seed4 (inside
# seed3); seed2 and seed3 bit-identical is the fixed point (seed3 and seed4 too).
# seed1 ends with a native gcc pass 3 built by the same recipe (toolchain.sh), in
# the same paths, so what seed2 links statically from seed1 is what seed3 links
# from seed2. It runs as root inside bwrap with the previous seed as
# `/`, no network, and reads only:
#
#   /in/mirror   the seed0-sources distfile mirror
#   /in/s1src    the verified seed1-sources (glibc, linux, coreutils, findutils)
#   /in/toolchain.sh   the recipes shared with native.sh (gcc, file)
#
# Everything is installed with DESTDIR=$O into an empty tree, so a file that the
# rebuild does not produce is absent from the result (nothing is inherited from
# the previous seed). The layer is $O: the runner
# publishes `root/out` as the image root. Sources and build trees are removed at
# the end. The build paths are the same in every stage, and those of seed1.
#
# The recipes are those of cross.sh, stage2.sh and native.sh with the cross
# machinery removed (host = build = target). That duplication is deliberate: the
# M3 scripts are part of the published seed1 provenance. What both must build the
# same way is in toolchain.sh.
set -eu

JOBS=${JOBS:-4}
# The build paths are those of seed1 (/seed1/src, /seed1/build): they are written
# into the debug info and the libtool files of everything built, and seed1's own
# libc and libgcc objects, which every binary links, carry them. Using the same
# paths in every stage is what lets seed2 equal seed3 (the previous /rebuild left
# 354 debug-path differences).
R=/seed1
SRC=$R/src
BLD=$R/build
O=/out
TGT=x86_64-seed-linux-gnu
GCCV=15.2.0
# shellcheck source=toolchain.sh
. /in/toolchain.sh

export LC_ALL=POSIX
export PATH=/usr/bin
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1}
# The build runs as root (uid 0 in the user namespace); the GNU configure scripts
# refuse that unless told it is deliberate (LFS ch. 7 does the same).
export FORCE_UNSAFE_CONFIGURE=1
umask 022

# gcc 15 defaults to C23; the older packages are C17 code (see stage2.sh).
CC17="gcc -std=gnu17 -Wno-error=implicit-function-declaration -Wno-error=implicit-int -Wno-error=int-conversion -Wno-error=incompatible-pointer-types"
# withcc FUNC: runs FUNC with CC set, as native.sh did for its packages (the
# toolchain itself is built with the default compiler, as stage2.sh did).
withcc() { (
	export CC="$CC17"
	"$@"
); }

now() { date +%s; }
T0=$(now)
step() {
	local name=$1
	shift
	# REBUILD_FROM=<step> resumes a development run on a tree that already holds
	# the earlier steps; CI never sets it.
	if [ -n "${REBUILD_FROM:-}" ]; then
		if [ "$name" = "$REBUILD_FROM" ]; then REBUILD_FROM=; else return 0; fi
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

# unpack ARCHIVE: from the mirror, else from seed1-sources; the tree lands in $SRC.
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

# gnu NAME ARCHIVE [configure args...]: the recipe of a GNU package.
gnu() {
	local name=$1 archive=$2
	shift 2
	unpack "$archive"
	fresh "$name"
	"$SRC/$name/configure" --prefix=/usr --build="$TGT" --host="$TGT" "CC=$CC17" "$@"
	make -j"$JOBS"
	make DESTDIR="$O" install
}

prepare() {
	rm -rf "$R" "$O"
	mkdir -p "$SRC" "$BLD"
	# Merged-usr, and the x86_64 loader's directory (cross.sh, stage2.sh).
	mkdir -p "$O/usr/lib" "$O/usr/bin" "$O/usr/sbin" "$O/etc" "$O/var" "$O/tmp" \
		"$O/proc" "$O/dev" "$O/sys" "$O/root"
	chmod 1777 "$O/tmp"
	ln -s usr/lib "$O/lib"
	ln -s usr/lib "$O/lib64"
	ln -s usr/bin "$O/bin"
	ln -s usr/sbin "$O/sbin"
}

headers() {
	unpack linux-6.12.120.tar.xz
	cd "$SRC/linux-6.12.120"
	make mrproper
	# `headers_install` needs rsync: build into usr/include in the tree and copy
	# the .h files (see cross.sh).
	make -j"$JOBS" ARCH=x86_64 HOSTCC=gcc headers
	find usr/include -type f ! -name '*.h' -delete
	cp -r usr/include "$O/usr"
}

glibc() {
	unpack glibc-2.41.tar.xz
	fresh glibc
	echo "rootsbindir=/usr/sbin" >configparms
	"$SRC/glibc-2.41/configure" --prefix=/usr --build="$TGT" --host="$TGT" \
		--enable-kernel=5.4 --disable-nscd libc_cv_slibdir=/usr/lib
	make -j"$JOBS"
	make DESTDIR="$O" install
	# ldd names the loader by its absolute path; the image is the root at run time.
	sed '/RTLDLIST=/s@/usr@@g' -i "$O/usr/bin/ldd"
}

m4() { gnu m4-1.4.19 m4-1.4.19.tar.xz; }
bash_() {
	gnu bash-5.2.15 bash-5.2.15.tar.gz --without-bash-malloc
	ln -sf bash "$O/usr/bin/sh"
}
coreutils() {
	gnu coreutils-9.4 coreutils-9.4.tar.xz --enable-install-program=hostname \
		--enable-no-install-program=kill,uptime
	mkdir -p "$O/usr/sbin"
	mv "$O/usr/bin/chroot" "$O/usr/sbin/chroot"
}
diffutils() { gnu diffutils-3.10 diffutils-3.10.tar.xz; }
# The recipe is toolchain.sh's, the one native.sh runs.
file_() {
	DEST=$O withcc toolchain_file
}
findutils() { gnu findutils-4.10.0 findutils-4.10.0.tar.xz --localstatedir=/var/lib/locate; }
gawk_() {
	unpack gawk-5.3.0.tar.xz
	sed 's/extras//' -i "$SRC/gawk-5.3.0/Makefile.in"
	fresh gawk
	"$SRC/gawk-5.3.0/configure" --prefix=/usr --build="$TGT" --host="$TGT" "CC=$CC17"
	make -j"$JOBS"
	make DESTDIR="$O" install
}
grep_() { gnu grep-3.12 grep-3.12.tar.xz; }
gzip_() { gnu gzip-1.13 gzip-1.13.tar.xz; }
# make 4.2.1's bundled glob.c names glibc-internal __alloca/__stat on glibc >= 2.27.
make_() { gnu make-4.2.1 make-4.2.1.tar.gz --without-guile "CPPFLAGS=-D__alloca=alloca -D__stat=stat"; }
patch_() { gnu patch-2.8 patch-2.8.tar.xz; }
sed_() { gnu sed-4.8 sed-4.8.tar.xz; }
tar_() { gnu tar-1.34 tar-1.34.tar.xz; }

binutils() {
	unpack binutils-2.41.tar.xz
	fresh binutils
	"$SRC/binutils-2.41/configure" --prefix=/usr --build="$TGT" --host="$TGT" \
		--disable-nls --enable-shared --enable-gprofng=no --disable-werror \
		--enable-64-bit-bfd --enable-new-dtags --enable-default-hash-style=gnu \
		--enable-deterministic-archives
	make -j"$JOBS"
	make DESTDIR="$O" install
	rm -f "$O"/usr/lib/lib{bfd,ctf,ctf-nobfd,opcodes,sframe}.{a,la}
}

# The recipe is toolchain.sh's, the one seed1's native.sh runs for its gcc pass 3.
gcc_() {
	DEST=$O toolchain_gcc
}

bzip2_() {
	unpack bzip2-1.0.8.tar.gz
	cd "$SRC/bzip2-1.0.8"
	# The static libbz2.a is linked into Python's _bz2.so: position independent.
	make -j"$JOBS" CC="$CC -fPIC"
	make PREFIX="$O/usr" install
	# The Makefile names its links by the install prefix; they are absolute names
	# in the image (as in seed1).
	local l t
	for l in $(find "$O/usr/bin" -type l); do
		t=$(readlink "$l")
		case $t in "$O"/*) ln -sf "${t#"$O"}" "$l" ;; esac
	done
}

xz_() {
	unpack xz-5.6.4.tar.bz2
	fresh xz-5.6.4
	"$SRC/xz-5.6.4/configure" --prefix=/usr --build="$TGT" --host="$TGT" --disable-static --disable-doc
	make -j"$JOBS"
	make DESTDIR="$O" install
}

zlib_() {
	unpack zlib-1.3.1.tar.gz
	cd "$SRC/zlib-1.3.1"
	./configure --prefix=/usr
	make -j"$JOBS"
	make DESTDIR="$O" install
	rm -f "$O/usr/lib/libz.a"
}

perl_() {
	unpack perl-5.42.0.tar.xz
	cd "$SRC/perl-5.42.0"
	# See native.sh: the build host's identity and time are fixed.
	cat >config.over <<EOF
osvers='seed'
cf_time='$(TZ=UTC date -d "@$SOURCE_DATE_EPOCH")'
EOF
	# userelocatableinc, and no vendorprefix: see native.sh.
	sh Configure -des -Dprefix=/usr -Duserelocatableinc \
		-Dcc=gcc -Dcf_by=seed -Dcf_email=seed@localhost -Dperladmin=root \
		-Dmyhostname=localhost -Dmydomain=.local -Dmyuname=x86_64-seed-linux-gnu \
		-Dman1dir=none -Dman3dir=none
	make -j"$JOBS"
	# install.perl, not install: with man1dir and man3dir "none" the man target
	# of a DESTDIR install writes one page per module straight into $O (1700
	# files named Foo::Bar.0), where an install without DESTDIR drops them in
	# the source directory. seed1 has none of them.
	make DESTDIR="$O" install.perl
}

python_() {
	unpack Python-3.11.1.tar.xz
	fresh Python-3.11.1
	"$SRC/Python-3.11.1/configure" --prefix=/usr --enable-shared --without-ensurepip
	make -j"$JOBS"
	make DESTDIR="$O" install
}

nat() {
	local name=$1 archive=$2
	shift 2
	unpack "$archive"
	fresh "$name"
	"$SRC/$name/configure" --prefix=/usr "$@"
	make -j"$JOBS"
	make DESTDIR="$O" install
}

# The options are those of native.sh, which gives the reasons.
bison_() { nat bison-3.8.2 bison-3.8.2.tar.xz --enable-relocatable ac_cv_path_M4=m4; }

gettext_() {
	unpack gettext-0.26.tar.xz
	fresh gettext-0.26
	"$SRC/gettext-0.26/configure" --disable-shared --disable-nls --disable-java --disable-csharp
	make -j"$JOBS"
	cp gettext-tools/src/{msgfmt,msgmerge,xgettext} "$O/usr/bin"
}

texinfo_() { nat texinfo-7.2 texinfo-7.2.tar.xz; }

# The image is a whole root: its own loader and libraries must run a binary built
# with its own compiler.
sanity() {
	cd "$BLD"
	echo 'int main(void){return 0;}' >dummy.c
	gcc dummy.c -o dummy
	"$O/usr/lib/ld-linux-x86-64.so.2" --version | grep -F 'release version 2.41'
	"$O/usr/lib/ld-linux-x86-64.so.2" --library-path "$O/usr/lib" ./dummy
	test -L "$O/lib64" && test -x "$O/usr/bin/gcc" && test -x "$O/usr/bin/perl"
	test -z "$(find "$O" -type l -lname "$O/*")"
	rm -f dummy dummy.c
	DEST=$O relocated_check
	# glibc's native install ran ldconfig into $O; that cache describes the
	# libraries as they were at that step, not the final tree. seed1 has none.
	rm -f "$O/etc/ld.so.cache"
}

step prepare prepare
step headers headers
step glibc glibc
for p in m4 bash_ coreutils diffutils file_ findutils gawk_ grep_ gzip_ make_ patch_ sed_ tar_; do
	step "${p%_}" "$p"
done
step binutils binutils
step gcc gcc_
for p in bzip2_ xz_ zlib_ perl_ python_ bison_ gettext_ texinfo_; do
	step "${p%_}" withcc "$p"
done
step sanity sanity
rm -rf "$R"
echo "=== rebuild: complete in $(($(now) - T0))s"
