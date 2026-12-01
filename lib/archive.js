// Read a repository without cloning it: a .zip on disk, or a GitHub URL fetched as a zip (over Tor by
// default). Everything stays in memory. Nothing is unpacked to disk, so no hook, symlink or
// case-colliding path ever lands on your filesystem, and nothing is executed.
import fs from 'node:fs';
import zlib from 'node:zlib';
import { request } from './net.js';

const MAX_ARCHIVE = 64 * 1024 * 1024;
const MAX_ENTRIES = 5000;
const MAX_READ = 512 * 1024;
// Only these are inflated; everything else is listed by name (that is enough for the binary check).
const READ_NAME = /\.(?:[cm]?[jt]sx?|json|ya?ml|toml|py|sh|bash|zsh|ps1|psm1|bat|cmd|rb|md|mdc|txt|cfg|ini|rs|go|mk|in)$|(?:^|\/)(?:\.[\w.-]+|[A-Z]?[\w-]*file(?:\.[\w.-]+)?|config|Makefile|GNUmakefile)$/i;

const u16 = (b, o) => b.readUInt16LE(o);
const u32 = (b, o) => b.readUInt32LE(o);

// Returns { entries: [{ path, data|null } | { path, link }], unsafePaths, truncated }.
export function readZip(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 22) throw new Error('Not a zip file.');
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 22 - 0xffff); i--) {
    if (u32(buf, i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('Not a zip file (no central directory).');
  const count = u16(buf, eocd + 10);
  let p = u32(buf, eocd + 16);
  if (p === 0xffffffff || count === 0xffff) throw new Error('ZIP64 archives are not supported; unzip it into a folder and inspect that.');
  const raw = [];
  for (let i = 0; i < count; i++) {
    if (p + 46 > buf.length || u32(buf, p) !== 0x02014b50) throw new Error('Corrupt zip central directory.');
    const madeBy = u16(buf, p + 4) >> 8;
    const method = u16(buf, p + 10);
    const csize = u32(buf, p + 20);
    const usize = u32(buf, p + 24);
    const nl = u16(buf, p + 28), el = u16(buf, p + 30), cl = u16(buf, p + 32);
    const ext = u32(buf, p + 38);
    const local = u32(buf, p + 42);
    const name = buf.subarray(p + 46, p + 46 + nl).toString('utf8');
    raw.push({ name, method, csize, usize, local, link: madeBy === 3 && ((ext >>> 16) & 0o170000) === 0o120000 });
    p += 46 + nl + el + cl;
  }
  // GitHub archives wrap everything in "repo-<sha>/". Strip one shared top folder.
  const files = raw.filter((r) => !r.name.endsWith('/'));
  const tops = new Set(files.map((r) => r.name.split('/')[0]));
  const strip = tops.size === 1 && files.every((r) => r.name.includes('/')) ? [...tops][0].length + 1 : 0;

  const entries = [];
  const unsafePaths = [];
  let truncated = false;
  for (const r of files) {
    const name = r.name.slice(strip);
    if (!name) continue;
    if (/^[\\/]|^[A-Za-z]:|(^|[\\/])\.\.([\\/]|$)/.test(r.name)) { unsafePaths.push(r.name); continue; }
    if (entries.length >= MAX_ENTRIES) { truncated = true; break; }
    const wanted = r.link || (READ_NAME.test(name) && r.usize <= MAX_READ);
    let data = null;
    if (wanted) {
      if (u32(buf, r.local) !== 0x04034b50) throw new Error('Corrupt zip local header.');
      const start = r.local + 30 + u16(buf, r.local + 26) + u16(buf, r.local + 28);
      const body = buf.subarray(start, start + r.csize);
      try {
        if (r.method === 0) data = Buffer.from(body.subarray(0, MAX_READ + 1));
        else if (r.method === 8) data = zlib.inflateRawSync(body, { maxOutputLength: MAX_READ + 1 });
      } catch { data = null; } // over the cap or corrupt: listed, not read
    }
    if (r.link) entries.push({ path: name, link: data ? data.toString('utf8') : '' });
    else entries.push({ path: name, data });
  }
  return { entries, unsafePaths, truncated };
}

// https://github.com/OWNER/REPO, optionally /tree/REF. Returns null when it is not a GitHub repo URL.
export function parseGitHub(arg) {
  const m = /^https?:\/\/(?:www\.)?github\.com\/([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:\/tree\/([^?#]+))?\/?(?:[?#].*)?$/i.exec(String(arg));
  if (!m) return null;
  return { owner: m[1], repo: m[2], ref: m[3] ? decodeURIComponent(m[3]) : 'HEAD' };
}

const GH_HOSTS = new Set(['github.com', 'codeload.github.com']);

// Fetch the repository as a zip. Redirects are followed only within github.com and codeload.github.com.
export async function fetchGitHubZip({ owner, repo, ref }, { proxy = null, fetcher = request } = {}) {
  let url = `https://github.com/${owner}/${repo}/archive/${encodeURIComponent(ref).replace(/%2F/g, '/')}.zip`;
  for (let hop = 0; hop < 4; hop++) {
    const r = await fetcher(url, { proxy, maxBytes: MAX_ARCHIVE, headers: { accept: 'application/zip' } });
    if (r.status >= 300 && r.status < 400 && r.headers?.location) {
      const next = new URL(r.headers.location, url);
      if (next.protocol !== 'https:' || !GH_HOSTS.has(next.hostname)) throw new Error(`Refusing redirect off GitHub (${next.hostname}).`);
      url = next.href;
      continue;
    }
    if (r.status === 404) throw new Error(`GitHub has no public repository or ref ${owner}/${repo}@${ref}.`);
    if (r.status !== 200) throw new Error(`GitHub answered HTTP ${r.status} for ${owner}/${repo}.`);
    return r.body;
  }
  throw new Error('Too many redirects from GitHub.');
}

export function readZipFile(file) {
  const st = fs.statSync(file);
  if (st.size > MAX_ARCHIVE) throw new Error(`${file} is over ${MAX_ARCHIVE / 1024 / 1024} MB.`);
  return fs.readFileSync(file);
}
