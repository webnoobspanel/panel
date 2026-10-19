import fs from 'node:fs';
import path from 'node:path';
import { config } from '../config.js';
import { HttpError } from './http.js';
import { fileName, relPath } from './validate.js';

// Confines every operation to one docroot:
//   1. the relative path is split and each segment validated (no "..", no NUL, no backslashes)
//   2. the joined path must stay under the root lexically
//   3. the real path (symlinks resolved) must also stay under the root
//   4. symlinks themselves are never opened, written through or followed

const NOFOLLOW = fs.constants.O_NOFOLLOW ?? 0;

export function segments(rel) {
  const parts = relPath(rel).split('/').filter(Boolean);
  for (const part of parts) {
    if (part === '.' || part === '..') throw new HttpError(400, 'That path is not allowed.');
    fileName(part);
  }
  return parts;
}

export function resolveInside(root, rel) {
  const base = path.resolve(root);
  const target = path.resolve(base, ...segments(rel));
  if (target !== base && !target.startsWith(base + path.sep)) throw new HttpError(400, 'That path is not allowed.');

  // Walk existing ancestors and make sure none of them is a symlink.
  let cursor = base;
  for (const part of path.relative(base, target).split(path.sep).filter(Boolean)) {
    cursor = path.join(cursor, part);
    let st;
    try { st = fs.lstatSync(cursor); } catch (err) {
      if (err.code === 'ENOENT') break;
      throw err;
    }
    if (st.isSymbolicLink()) throw new HttpError(400, 'Symbolic links cannot be opened from the panel.');
  }

  const realBase = fs.realpathSync(base);
  let realTarget;
  try { realTarget = fs.realpathSync(target); } catch (err) {
    if (err.code !== 'ENOENT') throw err;
    try {
      realTarget = path.join(fs.realpathSync(path.dirname(target)), path.basename(target));
    } catch (inner) {
      if (inner.code === 'ENOENT') throw new HttpError(404, 'Folder not found.');
      throw inner;
    }
  }
  if (realTarget !== realBase && !realTarget.startsWith(realBase + path.sep)) throw new HttpError(400, 'That path is not allowed.');
  return target;
}

export function ensureRoot(root) {
  fs.mkdirSync(root, { recursive: true, mode: 0o750 });
}

export function listDir(root, rel) {
  const dir = resolveInside(root, rel);
  const st = fs.statSync(dir, { throwIfNoEntry: false });
  if (!st?.isDirectory()) throw new HttpError(404, 'Folder not found.');
  return fs.readdirSync(dir, { withFileTypes: true })
    .filter((e) => /^[A-Za-z0-9._ -]{1,128}$/.test(e.name))
    .map((e) => {
      const full = path.join(dir, e.name);
      const s = fs.lstatSync(full);
      return {
        name: e.name,
        type: s.isSymbolicLink() ? 'link' : s.isDirectory() ? 'dir' : 'file',
        size: s.size,
        mtime: s.mtimeMs,
      };
    })
    .sort((a, b) => (b.type === 'dir') - (a.type === 'dir') || a.name.localeCompare(b.name));
}

export function readText(root, rel) {
  const file = resolveInside(root, rel);
  const fd = fs.openSync(file, fs.constants.O_RDONLY | NOFOLLOW);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw new HttpError(400, 'Only regular files can be edited.');
    if (st.size > config.maxEditableFileBytes) throw new HttpError(400, 'This file is too large to edit in the browser.');
    const buf = Buffer.alloc(st.size);
    fs.readSync(fd, buf, 0, st.size, 0);
    if (buf.includes(0)) throw new HttpError(400, 'Binary files cannot be edited in the browser.');
    return buf.toString('utf8');
  } finally {
    fs.closeSync(fd);
  }
}

export function writeText(root, rel, contents, { create = false } = {}) {
  const file = resolveInside(root, rel);
  if (Buffer.byteLength(contents) > config.maxEditableFileBytes) throw new HttpError(400, 'That file is too large.');
  // No O_TRUNC here: we only truncate after confirming the target is a regular file.
  const flags = fs.constants.O_WRONLY | NOFOLLOW | (create ? fs.constants.O_CREAT | fs.constants.O_EXCL : 0);
  let fd;
  try {
    fd = fs.openSync(file, flags, 0o640);
  } catch (err) {
    if (err.code === 'EEXIST') throw new HttpError(409, 'A file with that name already exists.');
    if (err.code === 'ENOENT') throw new HttpError(404, 'File not found.');
    throw err;
  }
  try {
    if (!fs.fstatSync(fd).isFile()) throw new HttpError(400, 'Only regular files can be edited.');
    fs.ftruncateSync(fd, 0);
    fs.writeSync(fd, contents, 0);
  } finally {
    fs.closeSync(fd);
  }
}

export function makeDir(root, rel) {
  const dir = resolveInside(root, rel);
  try {
    fs.mkdirSync(dir, { mode: 0o750 });
  } catch (err) {
    if (err.code === 'EEXIST') throw new HttpError(409, 'Something with that name already exists.');
    throw err;
  }
}

export function remove(root, rel) {
  const target = resolveInside(root, rel);
  if (target === path.resolve(root)) throw new HttpError(400, 'The web root itself cannot be deleted.');
  // fs.rm removes a symlink itself, never what it points to.
  fs.rmSync(target, { recursive: true, force: false });
}
