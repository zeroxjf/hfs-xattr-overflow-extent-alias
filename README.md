# HFS Xattr Overflow Extent Alias

PoC for the macOS HFS extended-attribute overflow-extent aliasing bug.

Writeup: https://www.patreon.com/posts/i-chased-mythos-159626707

Read evidence is in `evidence/`.

Build:

```sh
make
```

Run:

```sh
./run_hfs_xattr_overflow_read.sh /tmp/hfs_xattr_overflow_extent_alias_check
```
