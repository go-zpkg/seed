#!/usr/bin/bash
# Does the aarch64 seed1 tree work ALONE? Run inside a container made of that
# tree only (`docker import` of it, FROM scratch), with no network: compile and
# run a C and a C++ program with nothing but what the tree holds.
set -euo pipefail

export LC_ALL=POSIX
export PATH=/usr/bin

# Loopback is the only interface: nothing can be fetched.
for i in /sys/class/net/*; do
	test "$i" = /sys/class/net/lo
done
test ! -e /lib64
test ! -e /usr/lib64
test "$(uname -m)" = aarch64
gcc -dumpmachine | grep -x aarch64-seed-linux-gnu

d=$(mktemp -d)
cd "$d"
cat >c.c <<'EOF'
#include <math.h>
#include <stdio.h>
int main(void) {
	volatile double x = 2.0;
	printf("c ok %.6f\n", sqrt(x));
	return 0;
}
EOF
cat >p.cc <<'EOF'
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <thread>
int main() {
	std::map<std::string, int> m;
	std::thread t([&m] { m["answer"] = 42; });
	t.join();
	try {
		throw std::runtime_error(std::to_string(m.at("answer")));
	} catch (const std::exception &e) {
		std::cout << "c++ ok " << e.what() << std::endl;
	}
	return 0;
}
EOF
gcc -O2 c.c -o c -lm
g++ -O2 -pthread p.cc -o p
for b in c p; do
	readelf -l "$b" | grep -F '/lib/ld-linux-aarch64.so.1'
done
./c | grep -x 'c ok 1.414214'
./p | grep -x 'c++ ok 42'
cd /
rm -rf "$d"
echo "scratch: ok"
