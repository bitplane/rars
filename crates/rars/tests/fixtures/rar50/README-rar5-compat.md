# rar723_rar5_compat_solid.rar

A solid RAR 5 archive whose first two files have RAR 7 headers with the
RAR5-compat flag (`0x100000` in the compression information) over data RAR 5
coded, followed by a RAR 7 coded file. Every byte left is RAR's own; one file
block was cut out, as described below.

| File | Size | CRC32 | Compression information | Coding |
|---|---|---|---|---|
| `first.txt` | 20,000 | `bd2aa6c3` | `0x10bc81`: version 1, RAR5-compat, 4224 MiB | RAR 5 |
| `second.txt` | 30,000 | `3f36cb99` | `0x10bcc1`: the same, solid | RAR 5 |
| `third.txt` | 25,000 | `d536f5a7` | `0xbcc1`: version 1, solid, 4224 MiB | RAR 7 |

The three files are words picked by a xorshift generator (seeds 101, 202 and
303). RAR 7.23 for Linux x86-64 made the archive in two steps:

```sh
rar a -s -m1 -md128k -ds -qo- -y compat.rar first.txt second.txt </dev/null
truncate -s 4100M zz.bin
rar a -s -m1 -md4224m -ds -qo- -y compat.rar third.txt zz.bin </dev/null
```

The first step writes two RAR 5 coded files with RAR 5 headers (`0x80`,
`0xc0`, 128 KiB). The second appends to their solid stream. RAR does not
repack them: it rewrites their headers to declare the new 4224 MiB
dictionary, which only a RAR 7 header can, and sets RAR5-compat because
their data stays RAR 5 coded. `zz.bin`, 4100 MiB of zeros, is there so RAR
keeps a dictionary over 4 GiB; `-ds` keeps it last in the stream.

`rar d` would repack the solid archive and drop the flag, so the `zz.bin`
file block (173,004 packed bytes) was cut out of the archive instead,
leaving the main header, the three file blocks and the end header unchanged.
There is no quick-open record (`-qo-`) to hold a second copy of the headers.

UnRAR 7.23 refuses the archive without a switch, as its dictionary is over
4 GiB, and with `-md4224m` it lists the first two files as
`RAR 5.0(v50) -m1 -md=4224m`, the third as `RAR 5.0(v70)`, and tests all
three. RAR 7.23 `t -md4224m` passes too.
