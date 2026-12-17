/** Minimal ustar writer for security tests (absolute paths, traversal, symlinks). */
export interface TarEntry {
  name: string;
  content?: string;
  type?: '0' | '2' | '5';
  linkname?: string;
  mode?: string;
}

function field(buf: Buffer, offset: number, length: number, value: string): void {
  buf.write(value.slice(0, length), offset, length, 'utf8');
}

function octal(buf: Buffer, offset: number, length: number, value: number): void {
  const s = value.toString(8).padStart(length - 1, '0') + '\0';
  buf.write(s, offset, length, 'ascii');
}

export function makeTar(entries: TarEntry[]): Buffer {
  const chunks: Buffer[] = [];
  for (const e of entries) {
    const data = Buffer.from(e.content ?? '', 'utf8');
    const header = Buffer.alloc(512, 0);
    field(header, 0, 100, e.name);
    field(header, 100, 8, (e.mode || (e.type === '5' ? '0000755' : '0000644')).padEnd(7, '\0') + '\0');
    octal(header, 108, 8, 0);
    octal(header, 116, 8, 0);
    octal(header, 124, 12, e.type === '0' || !e.type ? data.length : 0);
    octal(header, 136, 12, Math.floor(Date.now() / 1000));
    field(header, 148, 8, '        ');
    field(header, 156, 1, e.type || '0');
    if (e.linkname) field(header, 157, 100, e.linkname);
    field(header, 257, 6, 'ustar\0');
    field(header, 263, 2, '00');
    let sum = 0;
    for (const b of header) sum += b;
    field(header, 148, 8, sum.toString(8).padStart(6, '0') + '\0 ');
    chunks.push(header);
    if ((!e.type || e.type === '0') && data.length) {
      chunks.push(data);
      const pad = (512 - (data.length % 512)) % 512;
      if (pad) chunks.push(Buffer.alloc(pad, 0));
    }
  }
  chunks.push(Buffer.alloc(1024, 0));
  return Buffer.concat(chunks);
}
