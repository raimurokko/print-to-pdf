#!/usr/bin/env bash
# What: Builds the Classic McEliece programs (mceliece6960119-keypair, -enc,
#   -dec) from the pinned sources in third_party/mceliece and packs them,
#   with their libraries, licences and patches, into one archive.
# Why: Encrypted case files can use Classic McEliece, a code-based method
#   with half a century of stable cryptanalysis, so that they do not depend
#   on lattice problems alone. libmceliece has no packages for most systems;
#   releases therefore ship the three programs, built in the open.
# Security/quality: Each archive must have the pinned SHA-256 or the build
#   stops; patches are applied visibly; libmceliece's own test suite can be
#   run with --test. The archive is packed with fixed owners, sorted names
#   and the commit time, so its contents are easy to compare.
# Usage: scripts/build-mceliece.sh <output.tar.gz> [--test]
set -euo pipefail
out=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
run_tests=${2:-}
here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
prefix="$work/prefix"
mkdir -p "$work/src" "$prefix" "$work/shim"
sha() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
os=$(uname -s | tr '[:upper:]' '[:lower:]')
arch=$(uname -m)
extra_cpath=""
extra_lib=""
if [ "$os" = darwin ]; then
  # Homebrew provides the OpenSSL headers librandombytes needs and an
  # ELF reader the libmceliece build calls as "readelf".
  ossl=$(brew --prefix openssl@3)
  extra_cpath=":$ossl/include"
  extra_lib=":$ossl/lib"
  ln -sf "$(brew --prefix llvm)/bin/llvm-readelf" "$work/shim/readelf"
  # What: Builds for macOS 26 and later, whatever macOS the build runs on.
  # Why: Without it the compiler takes the build machine's version, so
  #   programs built on macOS 27 would refuse to start on macOS 26.
  # Security/quality: Same minimum version on every build machine; the
  #   check after the build stops if any file asks for a newer one.
  export MACOSX_DEPLOYMENT_TARGET=26.0
fi
export CPATH="$prefix/include$extra_cpath" LIBRARY_PATH="$prefix/lib$extra_lib" LD_LIBRARY_PATH="$prefix/lib" DYLD_LIBRARY_PATH="$prefix/lib" PATH="$work/shim:$prefix/bin:$PATH"
node -e 'for (const s of require(process.argv[1]).sources) console.log([s.name, s.version, s.url, s.sha256, (s.patches ?? []).join(",")].join(" "))' "$here/third_party/mceliece/sources.json" |
while read -r name version url hash patches; do
  file="$work/src/$name-$version.tar.gz"
  curl -fsSL --max-time 300 -o "$file" "$url"
  got=$(sha "$file")
  if [ "$got" != "$hash" ]; then echo "checksum mismatch for $name: $got" >&2; exit 1; fi
  tar -xzf "$file" -C "$work/src"
  cd "$work/src/$name-$version"
  for p in ${patches//,/ }; do
    if [ "$os" = darwin ] || [ "$p" != limits-macos.patch ]; then patch -p1 < "$here/third_party/mceliece/$p"; fi
  done
  flags=""
  [ "$name" = libmceliece ] && flags="--no-valgrind"
  ./configure --prefix="$prefix" $flags >"$work/$name.log" 2>&1 && make -j4 install >>"$work/$name.log" 2>&1 || { tail -40 "$work/$name.log" >&2; exit 1; }
done
if [ "$run_tests" = --test ]; then "$prefix/bin/mceliece-test" | tail -1; fi
pkg="$work/mceliece-tools"
mkdir -p "$pkg/bin" "$pkg/lib" "$pkg/licenses"
for t in keypair enc dec; do cp "$prefix/bin/mceliece6960119-$t" "$pkg/bin/"; done
cp -P "$prefix"/lib/*.so* "$prefix"/lib/*.dylib "$pkg/lib/" 2>/dev/null || true
# The OpenSSL variant of librandombytes is not used (the kernel source is the
# default) and would only tie the archive to one OpenSSL installation.
rm -f "$pkg"/lib/librandombytes-openssl*
# On macOS the libraries carry bare names, which dyld also looks up in the
# current folder: a planted library there would run inside the program that
# receives the secret key. Point every reference at the archive itself and
# re-sign (ad hoc) after the change.
if [ "$os" = darwin ]; then
  fix_refs() {
    otool -L "$1" | tail -n +2 | awk '{print $1}' | while read -r dep; do
      case "$dep" in */*) ;; *) install_name_tool -change "$dep" "$2/$dep" "$1" ;; esac
    done
  }
  for lib in "$pkg"/lib/*.dylib; do
    [ -L "$lib" ] && continue
    install_name_tool -id "@loader_path/$(basename "$lib")" "$lib"
    fix_refs "$lib" @loader_path
    codesign -s - -f "$lib" 2>/dev/null
  done
  for prog in "$pkg"/bin/*; do
    fix_refs "$prog" @executable_path/../lib
    codesign -s - -f "$prog" 2>/dev/null
  done
  if otool -L "$pkg"/bin/* "$pkg"/lib/*.dylib | tail -n +1 | awk 'NF>1 && $1 !~ /^\// && $1 !~ /^@/ {print; bad=1} END {exit bad}'; then :; else echo "bare library names left" >&2; exit 1; fi
  # Every program and library must name exactly the minimum macOS version
  # set above, so a build machine change cannot silently drop older systems.
  for f in "$pkg"/bin/* "$pkg"/lib/*.dylib; do
    [ -L "$f" ] && continue
    minos=$(otool -l "$f" | awk '/LC_BUILD_VERSION/ {b=1} b && $1 == "minos" {print $2; exit}')
    if [ "$minos" != "$MACOSX_DEPLOYMENT_TARGET" ]; then echo "$f needs macOS ${minos:-unknown}, expected $MACOSX_DEPLOYMENT_TARGET" >&2; exit 1; fi
  done
fi
cp "$here/third_party/mceliece/sources.json" "$here/third_party/mceliece/limits-macos.patch" "$pkg/"
printf 'libmceliece, librandombytes, libcpucycles: placed into the public domain.\nSPDX-License-Identifier: LicenseRef-PD-hp OR CC0-1.0 OR 0BSD OR MIT-0 OR MIT\n' > "$pkg/licenses/README.txt"
printf 'Classic McEliece programs for print-to-pdf (%s-%s).\nSet PRINT_TO_PDF_MCELIECE_DIR to the bin folder of this archive.\n' "$os" "$arch" > "$pkg/README.txt"
epoch=${SOURCE_DATE_EPOCH:-$(git -C "$here" log -1 --format=%ct)}
find "$pkg" -exec touch -h -d "@$epoch" {} + 2>/dev/null || find "$pkg" -exec touch -h -t "$(date -r "$epoch" +%Y%m%d%H%M.%S)" {} +
cd "$work"
if tar --version 2>/dev/null | grep -q GNU; then
  tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$epoch" -cf - mceliece-tools | gzip -n > "$out"
else
  find mceliece-tools | LC_ALL=C sort | tar --uid 0 --gid 0 --numeric-owner -cf - -n -T - | gzip -n > "$out"
fi
echo "Built $out"
