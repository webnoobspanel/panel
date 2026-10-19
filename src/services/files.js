import { HttpError } from '../lib/http.js';
import { domainFor, writableDomainFor } from '../lib/access.js';
import { audit } from '../lib/audit.js';
import * as files from '../lib/files.js';
import * as v from '../lib/validate.js';
import { docroot } from '../provision/index.js';

// Paths are always relative to the domain's httpdocs and normalised to "a/b/c".
export const clean = (rel) => files.segments(rel || '').join('/');
const join = (dir, name) => (dir ? `${dir}/${name}` : name);

export function list(actor, domainId, dir) {
  const domain = domainFor(actor.user, domainId);
  const rel = clean(dir);
  const root = docroot(domain.name);
  files.ensureRoot(root);
  return { domain, path: rel, entries: files.listDir(root, rel) };
}

export function read(actor, domainId, path) {
  const domain = domainFor(actor.user, domainId);
  const rel = clean(path);
  if (!rel) throw new HttpError(400, 'Pick a file.');
  return { domain, path: rel, contents: files.readText(docroot(domain.name), rel) };
}

export function write(actor, domainId, path, contents, { create = false } = {}) {
  const domain = writableDomainFor(actor.user, domainId);
  const rel = clean(path);
  if (!rel) throw new HttpError(400, 'Pick a file.');
  if (typeof contents !== 'string') throw new v.ValidationError('contents must be a string.');
  files.writeText(docroot(domain.name), rel, contents.replace(/\r\n/g, '\n'), { create });
  audit(actor, create ? 'file.create' : 'file.save', `${domain.name}/${rel}`);
  return { domain, path: rel };
}

export function createFile(actor, domainId, dir, name) {
  return write(actor, domainId, join(clean(dir), v.fileName(name)), '', { create: true });
}

export function makeDir(actor, domainId, dir, name) {
  const domain = writableDomainFor(actor.user, domainId);
  const rel = join(clean(dir), v.fileName(name));
  files.makeDir(docroot(domain.name), rel);
  audit(actor, 'file.mkdir', `${domain.name}/${rel}`);
  return { domain, path: rel };
}

export function remove(actor, domainId, path) {
  const domain = writableDomainFor(actor.user, domainId);
  const rel = clean(path);
  if (!rel) throw new HttpError(400, 'The web root itself cannot be deleted.');
  files.remove(docroot(domain.name), rel);
  audit(actor, 'file.delete', `${domain.name}/${rel}`);
  return { domain, path: rel };
}
