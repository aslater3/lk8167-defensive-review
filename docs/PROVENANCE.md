# Firmware provenance and extraction record

Verified 2026-12-12 by re-deriving every payload from the committed
partition image. MTK LK container: magic `0x58881688` at offset 0x00,
`dsize` (u32 LE) at offset 0x04, payload begins at offset 0x200.
Extraction: `payload = image[0x200 : 0x200 + dsize]`. The emulator
(`target1_multi_lk_emu.py`) maps this payload at base 0x41E00000.

| Partition image | dsize | image sha256 | payload sha256 |
|---|---|---|---|
| `images/lidar/lk_a.bin` | 0x33d38 | `e1f541d1a793ca98d2d995f875d227998bd5ac6368e44d814f63a6515fff9d5c` | `ad322bf21bf5d6aa3c54a1bcde445020a39fae3097513374d879eed3d998cfe8` |
| `images/octave/lk-20190622.img` | 0x379d4 | `14a682608e8ad8cb69110d868733327dc53be224b1932316de3f29277975339b` | `fc17254dbfd723b0121c3ef14e26c254c2b042dc531791e97f34098632a78602` |
| `images/octave/lk-20230407.img` | 0x39e6c | `c69c3a1da42fa36f574320cfc3a08d57bd88006982c396e114f40229f0444581` | `84b95a0d9f37a9701fd829417e1abf08c705f698b78623a45ea6140a74cfb296` |

All three derived payload hashes equal the hashes of the payload files the
emulator suite consumed (`payload.bin`, `octave-lk-2019-payload.bin`,
`octave-lk-2023-payload.bin`): **verified, deterministic**.

## Dependency versions (suite interpreter)

- Python 3.14.9
- unicorn 2.1.4
- capstone 5.0.7

## Known provenance gaps (unchanged by this record)

- Payload files themselves are not committed (dump-derived binaries); they
  are reproducible from the committed images via the rule above.
- The download-buffer address (0x44FFF000) and sink ABI remain unverified on
  silicon — see README "Known gaps".
