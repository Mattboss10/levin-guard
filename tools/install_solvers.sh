#!/usr/bin/env bash
# Build the pinned solvers and proof checkers from tools/versions.lock.
#
#   tools/install_solvers.sh                 # all tools
#   tools/install_solvers.sh cake_lpr        # validators only need the LRAT checker
#
# Binaries go to $CERTUS_TOOLS_DIR/bin (default: <repo>/.tools/bin). Each checkout must
# match its pinned commit and file checksums, or the script stops. Re-running is cheap:
# a tool already built from its pinned commit is skipped.
# Needs: git, make, cmake and zlib headers (EvalMaxSAT; Debian/Ubuntu: zlib1g-dev), gcc, g++,
# sha256sum. On macOS (cadical and cake_lpr): the Xcode command line tools
# (xcode-select --install), which bring git, make, cc and c++; shasum stands in for sha256sum.
# Written for the bash 3.2 that macOS ships, too.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCK="$ROOT/tools/versions.lock"
DEST="${LEVIN_TOOLS_DIR:-${CERTUS_TOOLS_DIR:-$ROOT/.tools}}"
SRC="$DEST/src"
BIN="$DEST/bin"
JOBS="$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 2)"
mkdir -p "$SRC" "$BIN"

die() { echo "install_solvers: $*" >&2; exit 1; }

sha256_of() {  # <file>: its SHA-256 in hex, from sha256sum or, on macOS, shasum
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  else
    die "need sha256sum or shasum to check $1"
  fi
}

lock_field() {  # <name> <column>: column of the 'tool' line for <name>
  awk -v n="$1" -v c="$2" '$1 == "tool" && $2 == n { print $c }' "$LOCK"
}

fetch() {  # <name>: shallow-fetch the pinned commit into $SRC/<name> and verify it
  local name=$1 url commit dir="$SRC/$1"
  url="$(lock_field "$name" 3)"
  commit="$(lock_field "$name" 4)"
  [ -n "$commit" ] || die "no pin for '$name' in $LOCK"
  if [ "$(git -C "$dir" rev-parse HEAD 2>/dev/null || true)" != "$commit" ]; then
    rm -rf "$dir"
    git init -q "$dir"
    git -C "$dir" remote add origin "$url"
    git -C "$dir" fetch -q --depth 1 origin "$commit"
    git -C "$dir" -c advice.detachedHead=false checkout -q FETCH_HEAD
  fi
  [ "$(git -C "$dir" rev-parse HEAD)" = "$commit" ] || die "$name is not at pinned commit $commit"
  local file want
  while read -r file want; do
    [ "$(sha256_of "$dir/$file")" = "$want" ] || die "$name checksum mismatch: $file"
  done < <(awk -v n="$name" '$1 == "sha256" && $2 == n { print $3, $4 }' "$LOCK")
}

built() {  # <name> <binary>: true if <binary> was already built from the pinned commit
  [ -x "$BIN/$2" ] && [ "$(cat "$BIN/.$2.commit" 2>/dev/null)" = "$(lock_field "$1" 4)" ]
}

stamp() {  # <name> <binary> <built file>
  install -m 0755 "$3" "$BIN/$2"
  lock_field "$1" 4 > "$BIN/.$2.commit"
  echo "installed $2 ($(lock_field "$1" 5)) -> $BIN/$2"
}

build_kissat() {
  (cd "$SRC/kissat" && ./configure >/dev/null && make -s -j"$JOBS" >/dev/null)
  stamp kissat kissat "$SRC/kissat/build/kissat"
}

build_cadical() {
  (cd "$SRC/cadical" && ./configure >/dev/null && make -s -j"$JOBS" >/dev/null)
  stamp cadical cadical "$SRC/cadical/build/cadical"
}

build_drat_trim() {
  # Same command as upstream's Makefile, plus the feature macro that declares POSIX
  # getc_unlocked: under -std=c99 it is hidden, and GCC 14 and later reject the implicit
  # declaration (the CI runner's compiler did on 2026-11-12). The pinned source is untouched.
  (cd "$SRC/drat-trim" && gcc drat-trim.c -std=c99 -D_POSIX_C_SOURCE=200809L -O2 -o drat-trim)
  stamp drat-trim drat-trim "$SRC/drat-trim/drat-trim"
}

build_evalmaxsat() {
  # GPL-3.0; used only as a separate miner-side process, never linked.
  (cd "$SRC/evalmaxsat" && cmake -S . -B build -DCMAKE_BUILD_TYPE=Release >/dev/null &&
    cmake --build build -j"$JOBS" >/dev/null)
  stamp evalmaxsat evalmaxsat "$SRC/evalmaxsat/build/main/EvalMaxSAT_bin"
}

build_cake_lpr() {
  # Same command as upstream's Makefile, plus a non-executable stack on Linux: the generated
  # assembly lacks a .note.GNU-stack section, so the GNU linker would default to one. macOS's
  # linker has no -z options and its stacks are not executable; there, cc is Apple's clang,
  # and both assembly files carry upstream's own __APPLE__ branches.
  local asm=cake_lpr.S cc=gcc stack=-Wl,-z,noexecstack
  case "$(uname -m)" in
    x86_64) ;;
    aarch64 | arm64) asm=cake_lpr_arm8.S ;;
    *) die "cake_lpr has no build for $(uname -m)" ;;
  esac
  if [ "$(uname -s)" = Darwin ]; then
    cc=cc
    stack=
  fi
  # shellcheck disable=SC2086  # an empty $stack must vanish, not become an empty argument
  (cd "$SRC/cake_lpr" && "$cc" -O2 -std=c99 basis_ffi.c "$asm" -o cake_lpr $stack)
  stamp cake_lpr cake_lpr "$SRC/cake_lpr/cake_lpr"
}

tools=("$@")
[ ${#tools[@]} -gt 0 ] || tools=(cake_lpr drat-trim cadical kissat evalmaxsat)
for name in "${tools[@]}"; do
  case "$name" in
    kissat | cadical | drat-trim | cake_lpr | evalmaxsat) ;;
    *) die "unknown tool '$name' (expected: kissat cadical drat-trim cake_lpr evalmaxsat)" ;;
  esac
  if built "$name" "$name"; then
    echo "up to date: $name ($(lock_field "$name" 5))"
    continue
  fi
  fetch "$name"
  "build_${name//-/_}"
done
