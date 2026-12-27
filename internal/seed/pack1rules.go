package seed

// Seed1Rules is the ownership table of the seed1 rootfs (seed1/native.sh and
// seed1/stage2.sh install everything into one merged-usr /usr tree with no
// per-package manifest, so the table IS the manifest). See Pack1.
//
// Order matters: a Drop rule is consulted first, then the first project rule
// that has the path. Specific rules come before the broad ones (lib/gcc before
// anything under lib/, the glibc catch-all for headers last). The table is
// closed: an image path nobody owns refuses the run, so a seed1 rebuild that
// adds a file must add a line here, in review.
//
// Versions are the pins of seed1/sources.txt (glibc, linux, coreutils,
// findutils, gcc, binutils; a test keeps those in step) and the tarball names
// of seed1/native.sh for the rest.
var Seed1Rules = []Pack1Rule{
	// Not repackaged: nothing builds from documentation, manual pages or
	// translations, and the .mo catalogues are the largest single group of
	// files in the image. etc/rpc and var/db are glibc's run-time
	// configuration and nss_db Makefile, outside the /usr prefix the artifacts
	// are relocated to. The libtool archives of lib/ name /usr and the build
	// directory, and libtool reads them before the library itself: zpkb drops
	// them from what it builds too. Those below lib/ (texinfo's modules, gcc's
	// plugins) are kept, their own program opens them.
	{Drop: true, Prefixes: []string{
		"share/doc", "share/info", "share/man", "share/locale", "man",
		"etc/rpc", "var/db",
	}, Globs: []string{"lib/*.la"}},

	// The kernel UAPI headers (linux-6.12.120 `make headers`). scsi/ is shared
	// with glibc, which owns the three headers named below.
	{Project: "kernel.org/linux-headers", Version: "6.12.120",
		Prefixes: []string{
			"include/asm", "include/asm-generic", "include/drm", "include/linux",
			"include/misc", "include/mtd", "include/rdma", "include/regulator",
			"include/sound", "include/video", "include/xen",
		},
		Globs: []string{"include/scsi/*/*", "include/scsi/scsi_bsg_*.h", "include/scsi/cxlflash_ioctl.h"}},

	// Binutils owns the cross-looking x86_64-seed-linux-gnu tree (its tools and
	// ldscripts), the bfd/opcodes/ctf/sframe libraries and their headers.
	{Project: "gnu.org/binutils", Version: "2.41",
		Prefixes: []string{
			"x86_64-seed-linux-gnu", "lib/bfd-plugins",
			"include/bfd.h", "include/bfdlink.h", "include/ctf.h", "include/ctf-api.h",
			"include/dis-asm.h", "include/diagnostics.h", "include/ansidecl.h",
			"include/plugin-api.h", "include/symcat.h", "include/sframe.h", "include/sframe-api.h",
		},
		Globs: []string{
			"lib/libbfd*", "lib/libopcodes*", "lib/libctf*", "lib/libsframe*",
			"bin/addr2line", "bin/ar", "bin/as", "bin/c++filt", "bin/elfedit", "bin/gprof",
			"bin/ld", "bin/ld.bfd", "bin/nm", "bin/objcopy", "bin/objdump", "bin/ranlib",
			"bin/readelf", "bin/size", "bin/strings", "bin/strip",
		}},

	// The C++ runtime is its own project (builder/toolchain.txt names it
	// gnu.org/gcc/libstdcxx: clang is a C++ program and links it).
	{Project: "gnu.org/gcc/libstdcxx", Version: "15.2.0",
		Prefixes: []string{"include/c++", "share/gcc-15.2.0"},
		Globs:    []string{"lib/libstdc++*", "lib/libsupc++*", "lib/libgcc_s*"}},

	{Project: "gnu.org/gcc", Version: "15.2.0",
		Prefixes: []string{"lib/gcc", "libexec/gcc", "include/finclude"},
		Globs: []string{
			"lib/libitm*", "lib/libcc1*", // libcc1: built by the native gcc pass only
			"bin/c++", "bin/cc", "bin/cpp", "bin/g++", "bin/gcc", "bin/gcc-ar", "bin/gcc-nm",
			"bin/gcc-ranlib", "bin/gcov", "bin/gcov-dump", "bin/gcov-tool", "bin/lto-dump",
			"bin/x86_64-seed-linux-gnu-*",
		}},

	{Project: "gnu.org/coreutils", Version: "9.4",
		Prefixes: []string{"libexec/coreutils", "sbin/chroot", "bin/["}, // "[" is no path.Match literal
		Globs: []string{
			"bin/b2sum", "bin/base32", "bin/base64", "bin/basename", "bin/basenc",
			"bin/cat", "bin/chcon", "bin/chgrp", "bin/chmod", "bin/chown", "bin/cksum",
			"bin/comm", "bin/cp", "bin/csplit", "bin/cut", "bin/date", "bin/dd", "bin/df",
			"bin/dir", "bin/dircolors", "bin/dirname", "bin/du", "bin/echo", "bin/env",
			"bin/expand", "bin/expr", "bin/factor", "bin/false", "bin/fmt", "bin/fold",
			"bin/groups", "bin/head", "bin/hostid", "bin/hostname", "bin/id", "bin/install",
			"bin/join", "bin/link", "bin/ln", "bin/logname", "bin/ls", "bin/md5sum",
			"bin/mkdir", "bin/mkfifo", "bin/mknod", "bin/mktemp", "bin/mv", "bin/nice",
			"bin/nl", "bin/nohup", "bin/nproc", "bin/numfmt", "bin/od", "bin/paste",
			"bin/pathchk", "bin/pinky", "bin/pr", "bin/printenv", "bin/printf", "bin/ptx",
			"bin/pwd", "bin/readlink", "bin/realpath", "bin/rm", "bin/rmdir", "bin/runcon",
			"bin/seq", "bin/sha1sum", "bin/sha224sum", "bin/sha256sum", "bin/sha384sum",
			"bin/sha512sum", "bin/shred", "bin/shuf", "bin/sleep", "bin/sort",
			"bin/split", "bin/stat", "bin/stdbuf", "bin/stty", "bin/sum", "bin/sync",
			"bin/tac", "bin/tail", "bin/tee", "bin/test", "bin/timeout", "bin/touch",
			"bin/tr", "bin/true", "bin/truncate", "bin/tsort", "bin/tty", "bin/uname",
			"bin/unexpand", "bin/uniq", "bin/unlink", "bin/users", "bin/vdir", "bin/wc",
			"bin/who", "bin/whoami", "bin/yes",
		}},

	{Project: "gnu.org/findutils", Version: "4.10.0",
		Prefixes: []string{"libexec/frcode"},
		Globs:    []string{"bin/find", "bin/xargs", "bin/locate", "bin/updatedb"}},
	{Project: "gnu.org/diffutils", Version: "3.10",
		Globs: []string{"bin/cmp", "bin/diff", "bin/diff3", "bin/sdiff"}},
	{Project: "gnu.org/grep", Version: "3.12",
		Globs: []string{"bin/grep", "bin/egrep", "bin/fgrep"}},
	{Project: "gnu.org/sed", Version: "4.8", Globs: []string{"bin/sed"}},
	{Project: "gnu.org/tar", Version: "1.34",
		Prefixes: []string{"bin/tar", "libexec/rmt"}},
	{Project: "gnu.org/gzip", Version: "1.13",
		Globs: []string{
			"bin/gunzip", "bin/gzexe", "bin/gzip", "bin/zcat", "bin/zcmp", "bin/zdiff",
			"bin/zegrep", "bin/zfgrep", "bin/zforce", "bin/zgrep", "bin/zmore", "bin/znew",
			"bin/uncompress",
		}},
	{Project: "gnu.org/m4", Version: "1.4.19", Globs: []string{"bin/m4"}},
	{Project: "gnu.org/make", Version: "4.2.1",
		Prefixes: []string{"bin/make", "include/gnumake.h"}},
	{Project: "gnu.org/patch", Version: "2.8", Globs: []string{"bin/patch"}},
	{Project: "gnu.org/bash", Version: "5.2.15",
		Prefixes: []string{"bin/bash", "bin/bashbug", "bin/sh", "lib/bash", "include/bash", "lib/pkgconfig/bash.pc"}},
	{Project: "gnu.org/gawk", Version: "5.3.0",
		Prefixes: []string{"bin/awk", "bin/gawk", "bin/gawk-5.3.0", "bin/gawkbug", "lib/gawk", "libexec/awk", "share/awk", "include/gawkapi.h"}},
	{Project: "gnu.org/bison", Version: "3.8.2",
		Prefixes: []string{"bin/bison", "bin/yacc", "lib/liby.a", "share/bison", "share/aclocal"}},
	{Project: "gnu.org/gettext", Version: "0.26",
		Globs: []string{"bin/msgfmt", "bin/msgmerge", "bin/xgettext"}},
	{Project: "gnu.org/texinfo", Version: "7.2",
		Prefixes: []string{"lib/texi2any", "share/texi2any", "share/texinfo"},
		Globs: []string{
			"bin/install-info", "bin/makeinfo", "bin/pdftexi2dvi", "bin/pod2texi",
			"bin/texi2any", "bin/texi2dvi", "bin/texi2pdf", "bin/texindex",
		}},

	{Project: "perl.org", Version: "5.42.0",
		Prefixes: []string{"lib/perl5"},
		Globs: []string{
			"bin/corelist", "bin/cpan", "bin/enc2xs", "bin/encguess", "bin/h2ph", "bin/h2xs",
			"bin/instmodsh", "bin/json_pp", "bin/libnetcfg", "bin/perl", "bin/perl5.*",
			"bin/perlbug", "bin/perldoc", "bin/perlivp", "bin/perlthanks", "bin/piconv",
			"bin/pl2pm", "bin/pod2html", "bin/pod2man", "bin/pod2text", "bin/pod2usage",
			"bin/podchecker", "bin/prove", "bin/ptar", "bin/ptardiff", "bin/ptargrep",
			"bin/shasum", "bin/splain", "bin/streamzip", "bin/xsubpp", "bin/zipdetails",
		}},
	{Project: "python.org", Version: "3.11.1",
		Prefixes: []string{"lib/python3.11", "include/python3.11"},
		Globs: []string{
			"bin/2to3*", "bin/idle3*", "bin/pydoc3*", "bin/python3*",
			"lib/libpython3*", "lib/pkgconfig/python*",
		}},
	{Project: "tukaani.org/xz", Version: "5.6.4",
		Prefixes: []string{"include/lzma", "include/lzma.h", "lib/pkgconfig/liblzma.pc"},
		Globs: []string{
			"lib/liblzma*", "bin/lz*", "bin/unlzma", "bin/unxz", "bin/xz*",
		}},
	{Project: "sourceware.org/bzip2", Version: "1.0.8",
		Prefixes: []string{"include/bzlib.h", "lib/libbz2.a"},
		Globs:    []string{"bin/bunzip2", "bin/bzcat", "bin/bz*"}},
	{Project: "zlib.net", Version: "1.3.1",
		Prefixes: []string{"include/zlib.h", "include/zconf.h", "lib/pkgconfig/zlib.pc"},
		Globs:    []string{"lib/libz.*"}},
	{Project: "darwinsys.com/file", Version: "5.44",
		Prefixes: []string{"bin/file", "include/magic.h", "share/misc", "lib/pkgconfig/libmagic.pc"},
		Globs:    []string{"lib/libmagic*"}},

	// glibc's headers are listed one by one: a pattern over include/ would
	// give it, without a word, the header of a project nobody listed.
	{Project: "gnu.org/glibc", Version: "2.41",
		Prefixes: []string{
			"include/a.out.h", "include/aio.h", "include/aliases.h", "include/alloca.h",
			"include/ar.h", "include/argp.h", "include/argz.h", "include/assert.h",
			"include/byteswap.h", "include/complex.h", "include/cpio.h", "include/ctype.h",
			"include/dirent.h", "include/dlfcn.h", "include/elf.h", "include/endian.h",
			"include/envz.h", "include/err.h", "include/errno.h", "include/error.h",
			"include/execinfo.h", "include/fcntl.h", "include/features-time64.h",
			"include/features.h", "include/fenv.h", "include/fmtmsg.h", "include/fnmatch.h",
			"include/fpu_control.h", "include/fstab.h", "include/fts.h", "include/ftw.h",
			"include/gconv.h", "include/getopt.h", "include/glob.h", "include/gnu-versions.h",
			"include/grp.h", "include/gshadow.h", "include/iconv.h", "include/ieee754.h",
			"include/ifaddrs.h", "include/inttypes.h", "include/langinfo.h", "include/lastlog.h",
			"include/libgen.h", "include/libintl.h", "include/limits.h", "include/link.h",
			"include/locale.h", "include/malloc.h", "include/math.h", "include/mcheck.h",
			"include/memory.h", "include/mntent.h", "include/monetary.h", "include/mqueue.h",
			"include/netdb.h", "include/nl_types.h", "include/nss.h", "include/obstack.h",
			"include/paths.h", "include/poll.h", "include/printf.h", "include/proc_service.h",
			"include/pthread.h", "include/pty.h", "include/pwd.h", "include/re_comp.h",
			"include/regex.h", "include/regexp.h", "include/resolv.h", "include/sched.h",
			"include/search.h", "include/semaphore.h", "include/setjmp.h", "include/sgtty.h",
			"include/shadow.h", "include/signal.h", "include/spawn.h", "include/stab.h",
			"include/stdbit.h", "include/stdc-predef.h", "include/stdint.h", "include/stdio.h",
			"include/stdio_ext.h", "include/stdlib.h", "include/string.h", "include/strings.h",
			"include/syscall.h", "include/sysexits.h", "include/syslog.h", "include/tar.h",
			"include/termio.h", "include/termios.h", "include/tgmath.h", "include/thread_db.h",
			"include/threads.h", "include/time.h", "include/ttyent.h", "include/uchar.h",
			"include/ucontext.h", "include/ulimit.h", "include/unistd.h", "include/utime.h",
			"include/utmp.h", "include/utmpx.h", "include/values.h", "include/wait.h",
			"include/wchar.h", "include/wctype.h", "include/wordexp.h",
			"lib/audit", "lib/gconv", "libexec/getconf", "share/i18n",
			"include/arpa", "include/bits", "include/gnu", "include/net", "include/netash",
			"include/netatalk", "include/netax25", "include/neteconet", "include/netinet",
			"include/netipx", "include/netiucv", "include/netpacket", "include/netrom",
			"include/netrose", "include/nfs", "include/protocols", "include/rpc",
			"include/sys", "include/scsi",
		},
		Globs: []string{
			"lib/*crt1.o", "lib/crti.o", "lib/crtn.o",
			"lib/ld-linux-*", "lib/libBrokenLocale*", "lib/libanl*", "lib/libc.*",
			"lib/libc-*", "lib/libc_*", "lib/libdl*", "lib/libg.a", "lib/libm.*",
			"lib/libm-*", "lib/libmcheck.a", "lib/libmemusage.so", "lib/libmvec*",
			"lib/libnsl*", "lib/libnss_*", "lib/libpcprofile.so", "lib/libpthread*",
			"lib/libresolv*", "lib/librt.*", "lib/libthread_db*", "lib/libutil*",
			"bin/gencat", "bin/getconf", "bin/getent", "bin/iconv", "bin/ld.so", "bin/ldd",
			"bin/locale", "bin/localedef", "bin/makedb", "bin/mtrace", "bin/pcprofiledump",
			"bin/pldd", "bin/sotruss", "bin/sprof", "bin/tzselect", "bin/xtrace", "bin/zdump",
			"sbin/iconvconfig", "sbin/ldconfig", "sbin/sln", "sbin/zic",
		}},
}
