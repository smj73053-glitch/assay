import { createHash } from 'node:crypto';
import { createWriteStream, lstatSync, readdirSync, readFileSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';
import * as tar from 'tar';

export interface ExtractLimits {
  maxEntries: number;
  maxTotalBytes: number;
  maxFileBytes: number;
}

export const DEFAULT_EXTRACT_LIMITS: ExtractLimits = {
  maxEntries: 12000,
  maxTotalBytes: 160 * 1024 * 1024,
  maxFileBytes: 48 * 1024 * 1024,
};

export class ArchiveRejected extends Error {
  constructor(message: string, public readonly reason: string) {
    super(message);
    this.name = 'ArchiveRejected';
  }
}

function validateEntryPath(p: string): string {
  if (!p || p.includes('\0')) throw new ArchiveRejected('Archive entry has an empty or NUL path', 'bad-path');
  const norm = p.replace(/\\/g, '/');
  if (norm.startsWith('/') || /^[a-zA-Z]:\//.test(norm)) throw new ArchiveRejected(`Absolute path in archive: ${p}`, 'absolute-path');
  const segments = norm.split('/');
  if (segments.includes('..')) throw new ArchiveRejected(`Path traversal in archive: ${p}`, 'traversal');
  return segments.filter((s) => s && s !== '.').join('/');
}

/**
 * Safely extracts an npm/PyPI archive. Rejects absolute paths, traversal,
 * links, device nodes, and archives exceeding entry/size limits. Validates
 * every entry before writing anything to disk.
 */
export async function safeExtract(
  archivePath: string,
  destDir: string,
  opts: { strip?: number; limits?: ExtractLimits; gzip?: boolean } = {}
): Promise<{ entries: number; bytes: number; topLevel: string[] }> {
  const limits = opts.limits || DEFAULT_EXTRACT_LIMITS;
  const strip = opts.strip ?? 0;
  let entries = 0;
  let bytes = 0;
  const top = new Set<string>();
  const paths: string[] = [];

  // `tar.list` invokes `onentry` as a synchronous EventEmitter handler, so an
  // ArchiveRejected thrown inside it escapes as an uncaught exception rather
  // than a promise rejection. Capture it here and re-throw after tar.t settles.
  let listError: ArchiveRejected | null = null;

  await tar.t({
    file: archivePath,
    gzip: opts.gzip ?? true,
    strict: true,
    onentry(entry) {
      if (listError) {
        entry.resume();
        return;
      }
      try {
        entries++;
        if (entries > limits.maxEntries) throw new ArchiveRejected(`Archive exceeds ${limits.maxEntries} entries`, 'too-many-entries');
        const type = String((entry as unknown as { type: string }).type || '');
        if (!['File', 'Directory'].includes(type)) {
          throw new ArchiveRejected(`Archive entry type "${type}" is not allowed (${entry.path})`, 'disallowed-type');
        }
        const clean = validateEntryPath(entry.path);
        const segs = clean.split('/');
        top.add(segs[0]);
        const size = Number((entry as unknown as { size?: number }).size || 0);
        if (size > limits.maxFileBytes) throw new ArchiveRejected(`Archive entry exceeds size limit: ${clean}`, 'file-too-large');
        bytes += size;
        if (bytes > limits.maxTotalBytes) throw new ArchiveRejected('Archive exceeds total uncompressed size limit', 'archive-too-large');
        const stripped = segs.slice(strip).join('/');
        if (stripped) paths.push(stripped);
      } catch (err) {
        if (err instanceof ArchiveRejected) {
          listError = err;
          entry.resume();
          return;
        }
        throw err;
      }
    },
  });

  if (listError) throw listError;

  // npm tarballs have a single top-level directory; require it so strip is predictable.
  if (strip > 0 && top.size !== 1) {
    throw new ArchiveRejected(`Expected exactly one top-level directory, found ${top.size}`, 'layout');
  }
  const destRoot = resolve(destDir);
  for (const p of paths) {
    const target = resolve(destRoot, p);
    if (target !== destRoot && !target.startsWith(destRoot + sep)) {
      throw new ArchiveRejected(`Entry resolves outside destination: ${p}`, 'traversal');
    }
  }

  let extractError: ArchiveRejected | null = null;

  await tar.x({
    file: archivePath,
    cwd: destDir,
    gzip: opts.gzip ?? true,
    strip,
    strict: true,
    preservePaths: false,
    preserveOwner: false,
    noMtime: true,
    unlink: true,
    onentry(entry) {
      if (extractError) {
        entry.resume();
        return;
      }
      try {
        // Belt-and-braces: re-check the final path inside the extractor.
        const type = String((entry as unknown as { type: string }).type || '');
        if (!['File', 'Directory'].includes(type)) throw new ArchiveRejected(`Disallowed entry type ${type}`, 'disallowed-type');
      } catch (err) {
        if (err instanceof ArchiveRejected) {
          extractError = err;
          entry.resume();
          return;
        }
        throw err;
      }
    },
  });

  if (extractError) throw extractError;

  // Post-extraction check: ensure nothing in the tree is a link/special file.
  const stack = [destRoot];
  while (stack.length) {
    const dir = stack.pop()!;
    for (const name of readdirSync(dir)) {
      const child = join(dir, name);
      const st = lstatSync(child);
      if (st.isSymbolicLink()) throw new ArchiveRejected(`Symlink extracted: ${child}`, 'symlink');
      if (st.isDirectory()) stack.push(child);
      else if (!st.isFile()) throw new ArchiveRejected(`Special file extracted: ${child}`, 'special-file');
    }
  }
  return { entries, bytes, topLevel: [...top] };
}

/** Deterministic directory digest used for artifact provenance. */
export function dirFingerprint(root: string): string {
  const hash = createHash('sha256');
  const stack = [''];
  const lines: string[] = [];
  while (stack.length) {
    const rel = stack.pop()!;
    for (const name of readdirSync(rel ? join(root, rel) : root).sort()) {
      const childRel = rel ? `${rel}/${name}` : name;
      const st = lstatSync(join(root, childRel));
      if (st.isDirectory()) stack.push(childRel);
      else lines.push(`${childRel}:${st.size}:${createHash('sha256').update(readFileSync(join(root, childRel))).digest('hex')}`);
    }
  }
  hash.update(lines.sort().join('\n'));
  return hash.digest('hex');
}
