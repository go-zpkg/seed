#!/usr/bin/bash
# The recipes shared by seed1/native.sh, which finishes seed1, and seed1/seed2.sh,
# which rebuilds the whole seed; sourced, never run: the native gcc, file, and the
# check that the tools with data files work outside /usr.
#
# gcc is ONE recipe, so that the compiler of seed1 and the compiler of seed2 are built by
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
# the functions unpack and fresh. toolchain_file and relocated_check use the same.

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

# toolchain_file: file 5.44, for native.sh and seed2.sh, with CC exported by the
# caller. On Unix, libmagic knows its database only by the absolute path compiled
# into it (src/magic.c, get_default_magic); its Windows branch looks beside the
# library, and the patch below does the same here. Without it, `file` installed
# anywhere but /usr finds no database. The compiled path stays the fallback, and
# the MAGIC variable and -m still come first.
# The compression libraries are disabled, as in stage2.sh, where the cross build
# finds none: a native build would link the ones of the running root.
toolchain_file() {
	unpack file-5.44.tar.gz
	cd "$SRC/file-5.44"
	patch -p1 <<'EOF'
--- a/src/magic.c
+++ b/src/magic.c
@@ -69,5 +69,37 @@
 #endif
 #endif

+#include <dlfcn.h>
+
+/*
+ * The database beside this library (lib/../share/misc), else the compiled path.
+ * A relative library path would be read from the working directory, and a ':'
+ * separates two databases: neither is used.
+ */
+static const char *
+relocated_magic(void)
+{
+	static const char compiled[] = MAGIC;
+	static char path[4096];
+	Dl_info info;
+	const char *slash;
+	int n;
+
+	if (dladdr(compiled, &info) == 0 || info.dli_fname == NULL ||
+	    info.dli_fname[0] != '/' || strchr(info.dli_fname, ':') != NULL)
+		return compiled;
+	slash = strrchr(info.dli_fname, '/');
+	n = snprintf(path, sizeof(path), "%.*s/../share/misc/magic.mgc",
+	    (int)(slash - info.dli_fname), info.dli_fname);
+	if (n < 0 || (size_t)n >= sizeof(path) || access(path, R_OK) == -1)
+		return compiled;
+	/* The callers add the suffix, as they do to the compiled path. */
+	path[n - 4] = '\0';
+	return path;
+}
+
+#undef MAGIC
+#define MAGIC relocated_magic()
+
 file_private void close_and_restore(const struct magic_set *, const char *, int,
     const struct stat *);
EOF
	fresh file-5.44
	"$SRC/file-5.44/configure" --prefix=/usr --build="$TGT" --host="$TGT" \
		--disable-bzlib --disable-libseccomp --disable-xzlib --disable-zlib
	make -j"$JOBS"
	make DESTDIR="$DEST" install
	rm -f "$DEST/usr/lib/libmagic.la"
}

# relocated_check: a package cut from this image is installed in a directory of its
# own, never in /usr. Copy the tools that carry data away from the tree just built
# and run them there. The running root has the same tools in /usr, so each check
# asks the tool WHERE its data is: finding a copy in /usr must not pass.
relocated_check() {
	local m=$BLD/moved got perl
	rm -rf "$m"
	mkdir -p "$m/bin" "$m/lib" "$m/share/misc"
	cp -a "$DEST"/usr/bin/{perl,bison,file,makeinfo,texi2any} "$m/bin"
	cp -a "$DEST"/usr/lib/perl5 "$DEST"/usr/lib/libmagic.so* "$m/lib"
	cp -a "$DEST"/usr/share/{bison,texinfo} "$m/share"
	cp -a "$DEST"/usr/share/misc/magic.mgc "$m/share/misc"
	if [ -d "$DEST/usr/lib/texi2any" ]; then cp -a "$DEST/usr/lib/texi2any" "$m/lib"; fi
	cd "$m"

	# perl finds itself through /proc/self/exe, if Configure saw that link. Without
	# it, a perl started by its bare name has an @INC relative to the working
	# directory: so it is also run that way, from another directory.
	got=$("$m/bin/perl" -MConfig -e 'print $Config{d_procselfexe}')
	if [ "$got" != define ]; then
		echo "perl was built without /proc/self/exe" >&2
		exit 1
	fi
	for perl in "$m/bin/perl" perl; do
		got=$(cd / && PATH=$m/bin && "$perl" -MConfig -MPOSIX -MData::Dumper -e 'print join "\n", grep { !m{^\Q$ARGV[0]\E/} } @INC, values %INC, @Config{qw(privlibexp archlibexp)}' "$m")
		if [ -n "$got" ]; then
			echo "relocated $perl looks outside its own directory: $got" >&2
			exit 1
		fi
	done

	got=$(realpath "$("$m/bin/bison" --print-datadir)")
	if [ "$got" != "$m/share/bison" ]; then
		echo "relocated bison reads its skeletons from $got" >&2
		exit 1
	fi
	printf '%%{\nint yylex(void);\nvoid yyerror(const char *);\n%%}\n%%token A\n%%%%\ns: A;\n%%%%\n' >t.y
	"$m/bin/bison" -o t.c t.y
	gcc -c t.c -o t.o

	got=$(LD_LIBRARY_PATH=$m/lib "$m/bin/file" --version)
	case $got in
	*"magic file from $m/lib/../share/misc/magic"*) ;;
	*)
		echo "relocated file: $got" >&2
		exit 1
		;;
	esac
	LD_LIBRARY_PATH=$m/lib "$m/bin/file" t.o | grep -F 'ELF 64-bit'

	printf '\\input texinfo\n@settitle t\n@node Top\n@top t\nrelocated\n@bye\n' >t.texi
	# makeinfo is a perl script that names /usr/bin/perl. The packages name it
	# through env (DESIGN.md), so the copy does too, and is run by that line.
	sed -i '1s|^#! */usr/bin/perl$|#!/usr/bin/env perl|' "$m/bin/texi2any"
	head -n 1 "$m/bin/makeinfo" | grep -x '#!/usr/bin/env perl'
	# makeinfo looks beside itself only when /usr has no Texinfo modules, so they
	# are set aside for this one run. The trap puts them back when it ends.
	cp -a "$DEST"/usr/share/texi2any "$m/share"
	if [ -e /usr/share/texi2any.aside ]; then
		echo "/usr/share/texi2any.aside is left from an interrupted run" >&2
		exit 1
	fi
	got=$(
		mv -T /usr/share/texi2any /usr/share/texi2any.aside &&
			trap 'mv -T /usr/share/texi2any.aside /usr/share/texi2any' EXIT &&
			PATH=$m/bin:$PATH &&
			makeinfo --plaintext t.texi 2>&1
	) || got="exit $?: $got"
	if [ ! -d /usr/share/texi2any ]; then
		echo "/usr/share/texi2any was not put back" >&2
		exit 1
	fi
	if ! printf '%s\n' "$got" | grep -x relocated; then
		echo "relocated makeinfo: $got" >&2
		exit 1
	fi
	cd "$BLD"
	rm -rf "$m"
}
