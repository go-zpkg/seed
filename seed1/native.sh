#!/usr/bin/bash
# seed1 `native` (DESIGN.md, M3 plan): the tools a later stage needs that stage2
# could not cross-build: bzip2, xz, zlib, perl 5.42, Python 3.11.1, bison, gettext
# and texinfo (LFS chapter 7.7 to 7.11, built with the native gcc 15.2.0 that stage2
# installed). It also rebuilds file, so that it works outside /usr.
# It runs as root inside bwrap with the stage2 SYSROOT as `/` (the image is
# published with that sysroot as its root, loader /lib64/ld-linux-x86-64.so.2), no
# network. With SEED_ARCH=aarch64 the root is the sysroot inside the stage2-aarch64
# image (loader /lib/ld-linux-aarch64.so.1) and it runs on an aarch64 machine. It
# reads only:
#
#   /in/mirror   the seed0-sources distfile mirror
#
# After unpacking tools (bzip2 and xz, below) it rebuilds gcc 15.2.0 natively ("pass 3", /in/toolchain.sh, the recipe
# seed2.sh also sources) with the stage2 compiler: stage2's gcc is cross-built, so
# its libgcc and libstdc++ were compiled by the stage1 cross compiler; the final
# compiler's runtime libraries must come from a native build for seed2 == seed3.
# The tarballs it builds all come from the mirror (checksum-verified by seedtool).
# Sources and build trees are removed at the end: the layer holds results only.
set -eu

JOBS=${JOBS:-4}
# The same paths as seed2.sh (/seed1/src, /seed1/build): they are written into the
# debug info of the compiler's libraries, which seed2 links statically.
N=/seed1
SRC=$N/src
BLD=$N/build
# The machine this builds on and for (a native build), as in stage2.sh.
SEED_ARCH=${SEED_ARCH:-x86_64}
case $SEED_ARCH in
x86_64 | aarch64) ;;
*)
	echo "unknown SEED_ARCH $SEED_ARCH" >&2
	exit 1
	;;
esac
TGT=$SEED_ARCH-seed-linux-gnu
GCCV=15.2.0
DEST=
# shellcheck source=toolchain.sh
. /in/toolchain.sh

export LC_ALL=POSIX
export PATH=/usr/bin
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1}
# Native, but the old packages predate C23 (gcc 15's default): see stage2.sh.
export CC="gcc -std=gnu17 -Wno-error=implicit-function-declaration -Wno-error=implicit-int -Wno-error=int-conversion -Wno-error=incompatible-pointer-types"
umask 022

now() { date +%s; }
T0=$(now)
step() {
	local name=$1
	shift
	# NATIVE_FROM=<step> resumes a development run; CI never sets it.
	if [ -n "${NATIVE_FROM:-}" ] && [ "$name" != prepare ]; then
		if [ "$name" = "$NATIVE_FROM" ]; then NATIVE_FROM=; else return 0; fi
	fi
	local t=$(now)
	echo "=== $name: start (+$((t - T0))s)"
	"$@"
	echo "=== $name: done in $(($(now) - t))s"
	# NATIVE_TO=<step> stops after it (development only; CI never sets it).
	if [ "${NATIVE_TO:-}" = "$name" ]; then exit 0; fi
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

unpack() {
	tar --no-same-owner -xf "/in/mirror/$1" -C "$SRC"
	sortlt
}

fresh() {
	rm -rf "$BLD/$1"
	mkdir -p "$BLD/$1"
	cd "$BLD/$1"
}

prepare() {
	rm -rf "$N"
	mkdir -p "$SRC" "$BLD"
}

# gcc pass 3 (M4): a NATIVE build of gcc 15.2.0 by the pass-2 compiler, by the
# recipe seed2.sh runs too (toolchain.sh), installed over pass 2. Pass 2 is a cross
# build, whose libgcc and libstdc++ were compiled by the stage-1 cross compiler;
# this pass compiles them with the compiler just built, as seed2 will. It runs
# with the default compiler, not the gnu17 CC the old packages need.
gcc3() { (
	unset CC
	toolchain_gcc
); }

bzip2_() {
	unpack bzip2-1.0.8.tar.gz
	cd "$SRC/bzip2-1.0.8"
	# gcc is --enable-default-pie, but be explicit: the static libbz2.a is linked
	# into Python's _bz2.so, so it must be position independent.
	make -j"$JOBS" CC="$CC -fPIC"
	make PREFIX=/usr install
}

xz_() {
	unpack xz-5.6.4.tar.bz2
	fresh xz-5.6.4
	"$SRC/xz-5.6.4/configure" --prefix=/usr --disable-static --disable-doc
	make -j"$JOBS"
	make install
}

zlib_() {
	unpack zlib-1.3.1.tar.gz
	cd "$SRC/zlib-1.3.1"
	./configure --prefix=/usr
	make -j"$JOBS"
	make install
	rm -f /usr/lib/libz.a
}

perl_() {
	unpack perl-5.42.0.tar.xz
	cd "$SRC/perl-5.42.0"
	# The identity of the build host (uname, host and domain names, the user) is
	# written into Config.pm; fixing it removes most of that dependence. The
	# remaining two, the running kernel's release (osvers, from `uname -r`) and
	# the build time (cf_time, which Configure computes unconditionally), reach
	# Config_heavy.pl, config.h, perlbug and perlthanks; the first reproducibility
	# run caught both. Configure sources config.over after it has computed them.
	cat >config.over <<EOF
osvers='seed'
cf_time='$(TZ=UTC date -d "@$SOURCE_DATE_EPOCH")'
EOF
	# userelocatableinc: @INC and %Config follow the perl binary, so a package cut
	# from this image works in any directory. INSTALL ("Relocatable @INC") says it
	# excludes useshrplib, so libperl is linked into perl. No vendorprefix: Configure
	# keeps it absolute in @INC, and nothing here installs vendor modules.
	sh Configure -des -Dprefix=/usr -Duserelocatableinc \
		-Dcc=gcc -Dcf_by=seed -Dcf_email=seed@localhost -Dperladmin=root \
		-Dmyhostname=localhost -Dmydomain=.local -Dmyuname="$TGT" \
		-Dman1dir=none -Dman3dir=none
	make -j"$JOBS"
	make install
}

python_() {
	unpack Python-3.11.1.tar.xz
	fresh Python-3.11.1
	"$SRC/Python-3.11.1/configure" --prefix=/usr --enable-shared --without-ensurepip
	make -j"$JOBS"
	make install
}

gnu() {
	local name=$1 archive=$2
	shift 2
	unpack "$archive"
	fresh "$name"
	"$SRC/$name/configure" --prefix=/usr "$@"
	make -j"$JOBS"
	make install
}

# enable-relocatable: bison finds its skeletons beside itself. m4 is named without
# a directory, so that it is looked up in PATH: relocate() would otherwise move the
# absolute path configure finds into bison's own directory, where there is no m4.
bison_() { gnu bison-3.8.2 bison-3.8.2.tar.xz --enable-relocatable ac_cv_path_M4=m4; }

gettext_() {
	unpack gettext-0.26.tar.xz
	fresh gettext-0.26
	"$SRC/gettext-0.26/configure" --disable-shared --disable-nls --disable-java --disable-csharp
	make -j"$JOBS"
	cp gettext-tools/src/{msgfmt,msgmerge,xgettext} /usr/bin
}

texinfo_() { gnu texinfo-7.2 texinfo-7.2.tar.xz; }

sanity() {
	cd "$N"
	echo 'int main(void){return 0;}' >t.c
	gcc t.c -o t
	./t
	perl -e 'print "perl ok\n"' | grep -x 'perl ok'
	python3 -c 'import zlib, bz2, lzma; print("python ok")' | grep -x 'python ok'
	bison --version | grep -F 3.8.2
	msgfmt --version | grep -F 0.26
	makeinfo --version | grep -F 7.2
	xz --version | grep -F 5.6.4
	echo hi | bzip2 | bzip2 -d | grep -x hi
	rm -f t t.c
	relocated_check
}

step prepare prepare
# The stage2 root has tar and gzip but no bzip2 or xz, and gcc's, gmp's and
# mpfr's tarballs are .xz (xz's own is .bz2). So bzip2, then xz, are built once
# with the stage2 compiler only to unpack; live-bootstrap orders them the same way
# (bzip2 before xz before the later gcc). The trees are then thrown away (`clean`):
# bzip2 builds in its source tree, where make would keep the old objects, and the
# loop below must rebuild all of them with the pass-3 compiler, since libbz2.a is
# linked statically into what seed2 builds.
step bzip2-boot bzip2_
step xz-boot xz_
step clean prepare
step gcc-pass3 gcc3
# file replaces the one stage2 cross-built, which knows its database only in /usr.
for p in toolchain_file bzip2_ xz_ zlib_ perl_ python_ bison_ gettext_ texinfo_; do
	step "${p%_}" "$p"
done
step sanity sanity
rm -rf "$N"
echo "=== native: complete in $(($(now) - T0))s"
