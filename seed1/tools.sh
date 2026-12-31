#!/usr/bin/bash
# tools.sh — seed1 plus the build tools it lacks (M6). Runs as root of a copy of
# the seed1 image, in bubblewrap, without network, like native.sh.
#
# zpkb stages a base toolchain for every recipe (BaseToolchain, build/build.go in
# go-zpkg/zpkb). seed1 has most of it, but not autoconf, automake, libtool, help2man
# and pkg-config, and its perl is 5.42 where zpkb asks for ~5.44. This adds the
# first five and replaces perl, and with it texinfo, whose XS modules are compiled
# against one perl. Nothing else in the image is touched, so the packages cut from
# it are byte for byte those cut from seed1.
#
# /in/mirror holds the verified sources; the result is the image root itself.
set -eu

JOBS=${JOBS:-4}
N=/seed1
SRC=$N/src
BLD=$N/build
SEED_ARCH=${SEED_ARCH:-x86_64}
case $SEED_ARCH in
x86_64 | aarch64) ;;
*)
	echo "unknown SEED_ARCH $SEED_ARCH" >&2
	exit 1
	;;
esac
TGT=$SEED_ARCH-seed-linux-gnu

export LC_ALL=POSIX
export PATH=/usr/bin
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1}
# As in native.sh: pkg-config's bundled glib predates C23, gcc 15's default.
OLDCC="gcc -std=gnu17 -Wno-error=implicit-function-declaration -Wno-error=implicit-int -Wno-error=int-conversion -Wno-error=incompatible-pointer-types"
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

# sortlt: see native.sh. libtool's own tree is left alone: it INSTALLS its ltmain.sh,
# which must stay upstream's.
sortlt() {
	local f
	for f in $(find "$SRC" -path "$SRC/libtool-*" -prune -o -name ltmain.sh -print); do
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

# remove: the files of the perl and the texinfo that are replaced. A file the new
# version no longer installs would otherwise stay and be packed with it. Each name
# must exist: a name that does not is a list out of step with seed1. The search at
# the end catches the opposite, a directory of theirs that the list forgets.
remove() {
	local f left
	for f in corelist cpan enc2xs encguess h2ph h2xs instmodsh json_pp libnetcfg perl \
		perl5.42.0 perlbug perldoc perlivp perlthanks piconv pl2pm pod2html \
		pod2man pod2text pod2usage podchecker prove ptar ptardiff ptargrep \
		shasum splain streamzip xsubpp zipdetails \
		install-info makeinfo pdftexi2dvi pod2texi texi2any texi2dvi texi2pdf \
		texindex; do
		rm "/usr/bin/$f"
	done
	rm -r /usr/lib/perl5 /usr/lib/texi2any /usr/share/texi2any /usr/share/texinfo
	left=$(find /usr/bin /usr/lib /usr/libexec /usr/share -maxdepth 1 \
		\( -name '*perl*' -o -name '*texi*' \))
	if [ -n "$left" ]; then
		printf 'tools.sh: left of the replaced perl and texinfo:\n%s\n' "$left" >&2
		return 1
	fi
}

# perl_: the recipe of native.sh, where each switch is explained.
perl_() {
	unpack perl-5.44.0.tar.gz
	cd "$SRC/perl-5.44.0"
	cat >config.over <<EOF
osvers='seed'
cf_time='$(TZ=UTC date -d "@$SOURCE_DATE_EPOCH")'
EOF
	sh Configure -des -Dprefix=/usr -Duserelocatableinc \
		-Dcc=gcc -Dcf_by=seed -Dcf_email=seed@localhost -Dperladmin=root \
		-Dmyhostname=localhost -Dmydomain=.local -Dmyuname="$TGT" \
		-Dman1dir=none -Dman3dir=none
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

texinfo_() { gnu texinfo-7.3 texinfo-7.3.tar.xz CC="$OLDCC"; }

# A package cut from this image is installed in a directory of its own, never in
# /usr. The autotools are scripts with the prefix written in them, so each script is
# changed to work it out from its own place. relocated, below, runs the result.

# only: apart from comments and the lines that match $2, the file $1 does not name
# /usr. Line 1 is not a comment: it may be a #! line.
only() {
	local got
	got=$(grep -n /usr "$1" | grep -vE '^([2-9]|[1-9][0-9]+):[[:space:]]*#' | grep -vE "$2" || :)
	if [ -n "$got" ]; then
		echo "$1 still names /usr: $got" >&2
		exit 1
	fi
}

# selfperl: the prefix of a perl script in <prefix>/bin is two names up from it. The
# #! line stays: the packer rewrites it. The prefix is set before the first BEGIN block,
# the one that adds the script's own modules to @INC; automake has a second one.
selfperl() {
	local f
	for f in "$@"; do
		f=/usr/bin/$f
		if ! grep -qx BEGIN "$f"; then
			echo "$f: no BEGIN line" >&2
			exit 1
		fi
		sed -i -e '0,/^BEGIN$/{/^BEGIN$/i\
my $seed_prefix;\
BEGIN { require Cwd; ($seed_prefix = Cwd::abs_path ($0)) =~ s{/[^/]+/[^/]+\\z}{}; }' -e '}' \
			-e "s|'/usr/|\$seed_prefix . '/|g" \
			-e 's|exec /usr/bin/perl -S|exec perl -S|g' "$f"
		perl -c "$f"
		only "$f" '^1:#! */usr/bin/perl$'
	done
}

# m4 is named without a directory, so autom4te and autoupdate look it up in PATH.
# autom4te.cfg is data: it gets a mark that autom4te replaces when it reads it.
autoconf_() {
	gnu autoconf-2.73 autoconf-2.73.tar.xz ac_cv_path_M4=m4
	selfperl autoconf autoheader autom4te autoreconf autoscan autoupdate ifnames
	sed -i "s|'/usr/share/autoconf'|'@pkgdatadir@'|" /usr/share/autoconf/autom4te.cfg
	only /usr/share/autoconf/autom4te.cfg '^$'
	sed -i '/^ *my @words = shellwords (\$_);$/a\
      s{\\@pkgdatadir\\@}{$pkgdatadir} for @words;' /usr/bin/autom4te
	grep -F '@pkgdatadir\@}{$pkgdatadir} for @words;' /usr/bin/autom4te
}

automake_() {
	local c=/usr/share/automake-1.20/Automake/Config.pm
	gnu automake-1.20 automake-1.20.tar.xz
	selfperl aclocal aclocal-1.20 automake automake-1.20
	sed -i "s,'/usr/share/automake-1.20',do { (my \$d = __FILE__) =~ s{/Automake/Config\\\\.pm\\\\z}{}; \$d }," "$c"
	only "$c" '^$'
}

# The tools' names are written into the libtool and libtoolize scripts. The C++ part
# of libtool also has the places of gcc's start files: it asks gcc for them instead,
# and leaves gcc's own library directories to gcc. What still names /usr is not the
# prefix: Solaris directories after $PATH, and lines for cygwin and darwin hosts.
# The longest command line is given, not measured: configure derives it from the stack
# limit of the machine that builds, and writes it into the script. 1572864 is what it
# finds under the usual 8 MiB limit, three quarters of ARG_MAX.
libtool_() {
	local solaris='^[0-9]+: +func_path_progs "(sed gsed|grep ggrep)" func_check_prog_(sed|grep) "\$PATH:/usr/xpg4/bin"$'
	gnu libtool-2.6.2 libtool-2.6.2.tar.xz CC=gcc LD=ld NM="nm -B" \
		ac_cv_path_lt_DD=dd ac_cv_path_SED=sed ac_cv_path_GREP=grep \
		ac_cv_path_EGREP="grep -E" ac_cv_path_FGREP="grep -F" \
		lt_cv_sys_max_cmd_len=1572864
	grep -x 'max_cmd_len=1572864' /usr/bin/libtool
	sed -i -e 's|^\( *\)prefix="/usr"$|\1prefix=$(readlink -f -- "$0"); prefix=${prefix%/bin/*}|' \
		-e 's|^\( *[a-z]*dir=\)"/usr/|\1"$prefix/|' /usr/bin/libtoolize
	only /usr/bin/libtoolize "^1:#!|$solaris"
	sed -i -e 's|^predep_objects="/.*|predep_objects="$(gcc -print-file-name=crti.o) $(gcc -print-file-name=crtbeginS.o)"|' \
		-e 's|^postdep_objects="/.*|postdep_objects="$(gcc -print-file-name=crtendS.o) $(gcc -print-file-name=crtn.o)"|' \
		-e 's|^compiler_lib_search_dirs="/.*|compiler_lib_search_dirs=""|' \
		-e 's|^compiler_lib_search_path="-L.*|compiler_lib_search_path=""|' \
		-e 's|^sys_lib_search_path_spec="/.*|sys_lib_search_path_spec="/usr/lib /lib"|' /usr/bin/libtool
	only /usr/bin/libtool '^[0-9]+:#! /usr/bin/env sh$|^[0-9]+:sys_lib_(dl)?search_path_spec="(/usr/lib /lib|/lib /usr/lib)"$|^[0-9]+:[[:space:]]+\*/usr/bin/install\*,\*cygwin\*\)$|^[0-9]+:[[:space:]]+if /usr/bin/file -L \$add 2> /dev/null \|$|'"$solaris"
}

# Without nls: it would need the Locale::gettext perl module. A #! line that goes
# through env takes no argument, so -w is set in the script.
help2man_() {
	gnu help2man-1.49.3 help2man-1.49.3.tar.xz --disable-nls
	sed -i '1s|^#!/usr/bin/perl -w$|#!/usr/bin/perl\
BEGIN { $^W = 1 }|' /usr/bin/help2man
	head -n 1 /usr/bin/help2man | grep -x '#!/usr/bin/perl'
}

# The bundled glib: glib itself needs pkg-config to build. The two system paths are
# empty so that -I and -L flags are never suppressed: a package outside /usr has no
# system directory. No $TGT-pkg-config link.
pkgconfig_() {
	gnu pkg-config-0.29.2 pkg-config-0.29.2.tar.gz CC="$OLDCC" \
		--with-internal-glib --disable-host-tool \
		--with-system-include-path= --with-system-library-path=
}

# sanity: every tool answers its version, texinfo loads its XS modules, and the
# autotools take a project with a shared library from configure.ac to a program that runs.
# libtool itself links a C++ library, the one place where it names gcc's files.
# pipefail: a tool that prints what grep looks for and then fails has failed.
sanity() {
	set -o pipefail
	rm -rf "$N/t"
	perl -e 'print "$^V\n"' | grep -Fx v5.44.0
	autoconf --version | grep -Fx 'autoconf (GNU Autoconf) 2.73'
	automake --version | grep -Fx 'automake (GNU automake) 1.20'
	libtoolize --version | grep -Fx 'libtoolize (GNU libtool) 2.6.2'
	help2man --version | grep -Fx 'GNU help2man 1.49.3'
	pkg-config --version | grep -Fx 0.29.2
	TEXINFO_XS=required makeinfo --version | grep -Fx 'texi2any (GNU texinfo) 7.3'

	mkdir -p "$N/t/m4"
	cd "$N/t"
	cat >configure.ac <<'EOF'
AC_INIT([seedt],[1.0])
AC_CONFIG_MACRO_DIRS([m4])
AM_INIT_AUTOMAKE([foreign])
LT_INIT([disable-static])
AC_PROG_CC
PKG_PROG_PKG_CONFIG([0.29])
AC_CONFIG_FILES([Makefile])
AC_OUTPUT
EOF
	cat >Makefile.am <<'EOF'
ACLOCAL_AMFLAGS = -I m4
lib_LTLIBRARIES = libt.la
libt_la_SOURCES = l.c
bin_PROGRAMS = t
t_SOURCES = t.c
t_LDADD = libt.la
EOF
	echo 'int f(void){return 42;}' >l.c
	echo 'int f(void); int main(void){return f() != 42;}' >t.c
	autoreconf -fi
	./configure
	make
	./t
	printf '%s\n' '\input texinfo' '@settitle t' '@node Top' '@top t' 'hello' '@bye' >t.texi
	TEXINFO_XS=required makeinfo --plaintext t.texi | grep -Fx hello

	mkdir cxx
	cd cxx
	printf '%s\n' '#include <string>' 'static std::string s("x");' 'int g() { return s.size(); }' >g.cc
	printf '%s\n' 'int g();' 'int main() { return g() != 1; }' >m.cc
	libtool --tag=CXX --mode=compile g++ -c g.cc -o g.lo
	libtool --tag=CXX --mode=link g++ -rpath "$PWD/lib" g.lo -o libg.la
	libtool --tag=CXX --mode=compile g++ -c m.cc -o m.lo
	libtool --tag=CXX --mode=link g++ m.lo libg.la -o m
	readelf -d .libs/libg.so | grep -F libstdc++
	./m
	cd /
}

# owned: the files of each tool that the checks below run or read. Not all that the
# packer gives it: perl's and texinfo's other commands, for example, are left out.
owned() {
	case $1 in
	perl) echo bin/perl lib/perl5 ;;
	texinfo) echo bin/makeinfo bin/texi2any share/texi2any share/texinfo lib/texi2any ;;
	autoconf) echo bin/{autoconf,autoheader,autom4te,autoreconf,autoscan,autoupdate,ifnames} share/autoconf ;;
	automake) echo bin/{aclocal,automake}{,-1.20} share/automake-1.20 share/aclocal-1.20 share/aclocal/README ;;
	libtool) echo bin/libtool bin/libtoolize share/libtool share/aclocal/{libtool,ltargz,ltdl,ltoptions,ltsugar,ltversion,lt~obsolete}.m4 ;;
	help2man) echo bin/help2man ;;
	pkg-config) echo bin/pkg-config share/aclocal/pkg.m4 ;;
	esac
}

# relocated: the same checks with those files of each tool in a directory of its own
# and gone from /usr, so that no tool can pass by finding the copy there. A failure
# ends the script, and the image is not published.
relocated() {
	local tools="perl texinfo autoconf automake libtool help2man pkg-config" t f m=$N/moved p=
	mkdir -p "$m" "$N/aside"
	for t in $tools; do
		for f in $(owned "$t"); do
			mkdir -p "$m/$t/${f%/*}" "$N/aside/${f%/*}"
			cp -a "/usr/$f" "$m/$t/$f"
			mv -T "/usr/$f" "$N/aside/$f"
		done
		p=$p$m/$t/bin:
		# As the packer does.
		for f in "$m/$t"/bin/*; do
			[ -L "$f" ] || sed -i '1s|^#! */usr/bin/perl$|#!/usr/bin/env perl|' "$f"
		done
	done
	(
		export PATH=$p/usr/bin ACLOCAL_PATH=$m/libtool/share/aclocal:$m/pkg-config/share/aclocal
		sanity
	)
	for t in $tools; do
		for f in $(owned "$t"); do
			mv -T "$N/aside/$f" "/usr/$f"
		done
	done
}

step prepare prepare
step remove remove
for p in perl_ texinfo_ autoconf_ automake_ libtool_ help2man_ pkgconfig_; do
	step "${p%_}" "$p"
done
step sanity sanity
step relocated relocated
rm -rf "$N"
echo "=== tools: complete in $(($(now) - T0))s"
