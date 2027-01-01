import csv
import hashlib
import struct
from collections import Counter
from pathlib import Path

root = Path(__file__).resolve().parent
counts = []
one_byte = Counter()
for path in sorted(root.glob('*.trace')):
    raw = path.read_bytes()
    rows = []
    offset = 0
    last_end = 0
    short = 0
    while offset < len(raw):
        if len(raw) - offset < 8:
            raise ValueError(f'{path.name}: truncated frame header')
        start, duration, flags = struct.unpack_from('<IHH', raw, offset)
        size = flags & 0x7fff
        end = offset + 8 + size + (size + 7) // 8
        if not size or end > len(raw) or not duration or start < last_end:
            raise ValueError(f'{path.name}: invalid frame at {offset}')
        payload = raw[offset + 8:offset + 8 + size]
        source = 'Tag' if flags & 0x8000 else 'Rdr'
        if size == 1 and source == 'Tag':
            if duration not in (576, 640):
                raise ValueError(f'{path.name}: unknown tag short duration {duration}')
            bits = 4
        elif size == 1 and source == 'Rdr':
            bits = {992: 7, 1056: 7, 1248: 8, 1312: 8}.get(duration)
            if bits is None:
                raise ValueError(f'{path.name}: unknown reader short duration {duration}')
        else:
            bits = 8 * size
        if size == 1:
            one_byte[(source, bits, duration)] += 1
        if bits < size * 8:
            short += 1
        rows.append((start, start + duration, source, bits, payload.hex().upper()))
        offset = end
        last_end = start + duration
    if not rows:
        raise ValueError(f'{path.name}: empty trace')
    with path.with_suffix('.tsv').open('w', newline='') as stream:
        writer = csv.writer(stream, delimiter='\t', lineterminator='\n')
        writer.writerow(('start_ticks', 'end_ticks', 'source', 'bits', 'data_hex'))
        writer.writerows(rows)
    counts.append((path.name, len(rows), short))

with (root / 'FRAME_COUNTS.tsv').open('w', newline='') as stream:
    writer = csv.writer(stream, delimiter='\t', lineterminator='\n')
    writer.writerow(('trace', 'frames', 'short_frames'))
    writer.writerows(counts)
with (root / 'ONE_BYTE_TIMING.tsv').open('w', newline='') as stream:
    writer = csv.writer(stream, delimiter='\t', lineterminator='\n')
    writer.writerow(('source', 'bits', 'duration_ticks', 'count'))
    for key, count in sorted(one_byte.items()):
        writer.writerow((*key, count))
print('traces', len(counts), 'frames', sum(x[1] for x in counts), 'short frames', sum(x[2] for x in counts))
print('one-byte timing', one_byte)

with (root / 'SHA256SUMS').open('w') as stream:
    for path in sorted(root.iterdir()):
        if path.is_file() and path.name != 'SHA256SUMS':
            stream.write(f'{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n')
