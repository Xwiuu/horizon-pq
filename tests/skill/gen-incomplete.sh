#!/bin/sh
# Create fixture F in a new directory: a source tree nested deeper than the
# scanner's maximum directory depth (64), which makes any scan INCOMPLETE.
# Usage: gen-incomplete.sh NEW_DIRECTORY
set -eu
dest=${1:?destination directory (must not exist)}
[ ! -e "$dest" ] || { echo "gen-incomplete: destination exists" >&2; exit 2; }
mkdir "$dest"
printf 'group = "RSA"\n' > "$dest/top.py"
path=$dest
i=0
while [ "$i" -lt 66 ]; do
    path=$path/d
    i=$((i + 1))
done
mkdir -p "$path"
printf 'group = "ECDSA"\n' > "$path/deep.py"
