// Static, offline inspection of a local repository before you open, install, build or run it.
// Reads files only: nothing is executed, nothing is sent anywhere, symlinks are never followed.
import fs from 'node:fs';
import path from 'node:path';

const MAX_FILES = 5000;
const MAX_BYTES = 512 * 1024;
const SKIP_DIRS = new Set(['node_modules', '.venv', 'venv', '__pycache__', 'target', '.next', '.tox']);
const TEXT_EXT = /\.(?:[cm]?[jt]sx?|json|ya?ml|toml|py|sh|bash|zsh|ps1|psm1|bat|cmd|rb|md|txt|cfg|ini|rs|go|mk)$/i;
const CODE_EXT = /\.(?:[cm]?[jt]sx?|py|sh|bash|zsh|ps1|psm1|bat|cmd|rb)$/i;
const BINARY_EXT = /\.(?:exe|dll|dylib|so|node|wasm|msi|dmg|pkg|scr|bat|vbs|jar|lnk|appimage)$/i;

const EXEC = /(?:curl\s+|wget\s+|powershell|pwsh|cmd\.exe|\/bin\/sh|bash\s+-c|node\s+-e|python3?\s+-c|\beval\s*\(|new\s+Function\s*\(|child_process|Buffer\.from\s*\([^)]*base64|atob\s*\(|os\.system\s*\(|subprocess\.|Invoke-Expression|\biex\b)/i;
const PIPE_TO_SHELL = /(?:curl|wget|iwr|Invoke-WebRequest)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|iex|python3?|node)\b/i;
const LIFECYCLE = ['preinstall', 'install', 'postinstall', 'preprepare', 'prepare', 'postprepare', 'prepublish', 'prepack', 'postpack'];
const NON_REGISTRY = /^(?:git\+|git:|github:|gitlab:|bitbucket:|gist:|https?:\/\/|file:|link:)|\.t(?:ar\.)?gz(?:[#?].*)?$/i;
const POPULAR = ['express', 'lodash', 'react', 'react-dom', 'axios', 'chalk', 'commander', 'debug', 'dotenv', 'request', 'moment',
  'webpack', 'typescript', 'eslint', 'jest', 'mocha', 'vue', 'next', 'mongoose', 'cors', 'body-parser', 'jsonwebtoken', 'bcrypt',
  'uuid', 'yargs', 'colors', 'async', 'underscore', 'socket.io', 'nodemon', 'prettier', 'ethers', 'web3', 'puppeteer', 'electron',
  'sharp', 'dayjs', 'zod', 'vite', 'redux', 'nodemailer', 'mysql', 'pg', 'redis', 'ws', 'cheerio', 'inquirer', 'semver', 'glob'];
const DISABLE_SECURITY = /(?:(?:disable|turn off|switch off|deactivate|pause)\s+(?:your\s+|the\s+|windows\s+)?(?:anti-?virus|defender|edr|endpoint protection|firewall|gatekeeper|smartscreen|real-?time protection|sip\b)|Set-MpPreference|Add-MpPreference\s+-ExclusionPath|xattr\s+-[a-z]*d[a-z]*\s+com\.apple\.quarantine|spctl\s+--master-disable|csrutil\s+disable)/i;

// Damerau-Levenshtein distance, capped (we only care about 0, 1 and "more").
function distance(a, b) {
  if (Math.abs(a.length - b.length) > 1) return 2;
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
    }
  }
  return d[a.length][b.length];
}

// Scopes that lures imitate. Nobody else can publish inside a real scope, so a squat changes the scope itself.
const POPULAR_SCOPES = ['solana', 'ethersproject', 'openzeppelin', 'types', 'babel', 'angular', 'nestjs', 'aws-sdk', 'prisma',
  'supabase', 'metamask', 'uniswap', 'chainlink', 'coinbase', 'walletconnect', 'nomicfoundation', 'tanstack', 'vercel', 'anthropic-ai'];
const POPULAR_PY = ['requests', 'numpy', 'pandas', 'django', 'flask', 'fastapi', 'urllib3', 'setuptools', 'boto3', 'cryptography',
  'pyyaml', 'pillow', 'scipy', 'matplotlib', 'tensorflow', 'torch', 'colorama', 'beautifulsoup4', 'selenium', 'openai',
  'anthropic', 'web3', 'python-dateutil', 'httpx', 'pydantic', 'sqlalchemy', 'jinja2', 'click', 'rich', 'transformers'];

export function typosquatOf(name, popular = POPULAR) {
  if (typeof name !== 'string') return null;
  if (name.startsWith('@')) {
    const m = /^@([^/]+)\/(.+)$/.exec(name);
    if (!m || POPULAR_SCOPES.includes(m[1]) || m[1].length < 4) return null;
    const near = POPULAR_SCOPES.find((p) => p.length >= 4 && distance(m[1], p) === 1);
    return near ? `@${near}/${m[2]}` : null;
  }
  const n = popular === POPULAR_PY ? name.toLowerCase().replace(/[-_.]+/g, '-') : name;
  if (popular.includes(n) || n.length < 4) return null;
  return popular.find((p) => p.length >= 4 && distance(n, p) === 1) || null;
}

// Decode quoted base64 literals of 16+ chars; return the ones that decode to readable text.
function hiddenStrings(text) {
  const out = [];
  for (const m of text.matchAll(/(['"`])([A-Za-z0-9+/]{16,}={0,2})\1/g)) {
    const s = Buffer.from(m[2], 'base64').toString('utf8');
    if (/^[\x20-\x7e\s]{8,}$/.test(s)) out.push(s);
    if (out.length >= 20) break;
  }
  return out;
}

const clip = (s, n = 160) => String(s).replace(/\s+/g, ' ').trim().slice(0, n);

// Walk the tree without following symlinks. .git is skipped except for hooks and config.
function walk(root) {
  const files = [];
  const links = [];
  let truncated = false;
  const stack = [''];
  while (stack.length) {
    const rel = stack.pop();
    let entries;
    try { entries = fs.readdirSync(path.join(root, rel), { withFileTypes: true }); } catch { continue; }
    for (const e of entries) {
      const p = rel ? `${rel}/${e.name}` : e.name;
      if (e.isSymbolicLink()) { links.push(p); continue; }
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name)) continue;
        if (p === '.git') {
          for (const sub of ['hooks']) {
            try { for (const h of fs.readdirSync(path.join(root, '.git', sub), { withFileTypes: true })) if (h.isFile()) files.push(`.git/${sub}/${h.name}`); } catch { /* none */ }
          }
          if (fs.existsSync(path.join(root, '.git', 'config'))) files.push('.git/config');
          continue;
        }
        stack.push(p);
      } else if (e.isFile()) {
        if (files.length >= MAX_FILES) { truncated = true; continue; }
        files.push(p);
      }
    }
  }
  return { files: files.sort(), links, truncated };
}

function readText(root, rel) {
  try {
    const full = path.join(root, rel);
    const st = fs.lstatSync(full);
    if (!st.isFile() || st.size > MAX_BYTES) return null;
    const buf = fs.readFileSync(full);
    if (buf.includes(0)) return null;
    return buf.toString('utf8');
  } catch { return null; }
}

// Script paths an install hook runs: node/tsx/bun/deno/python/sh, with flags and quotes allowed.
const HOOK_TARGET = /(?:^|[\s;&|(])(?:node|nodejs|tsx|ts-node|bun|deno(?:\s+run)?|python3?|sh|bash)(?:\s+--?[\w-]+(?:=\S+)?)*\s+["']?((?:\.{0,2}\/)?[\w@./-]+\.(?:[cm]?[jt]s|py|sh))["']?/g;

export function hookTargetsIn(script, pkgDir = '.') {
  const out = [];
  for (const m of String(script).matchAll(HOOK_TARGET)) out.push(path.posix.normalize(path.posix.join(pkgDir === '.' ? '' : pkgDir, m[1])));
  return out;
}

// requirements.txt / constraints: index overrides, URL and VCS installs, and typosquats.
function checkRequirements(f, text, add) {
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, '').trim();
    if (!line || line.startsWith('#')) continue;
    if (/^(?:-i|--index-url|--extra-index-url|-f|--find-links)\b/i.test(line) && !/pypi\.org|pythonhosted\.org/i.test(line)) {
      add('high', 'pip_index_override', f, `Points pip at another package index: ${clip(line, 100)}`);
    } else if (/(?:^-e\s+|^|@\s*)(?:git\+|hg\+|svn\+|bzr\+|https?:\/\/|file:)/i.test(line)) {
      add('high', 'non_registry_dependency', f, `Installs from "${clip(line, 100)}", not PyPI; its build code runs on install.`);
    } else {
      const name = /^([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(line)?.[1];
      const near = name && typosquatOf(name, POPULAR_PY);
      if (near) add('high', 'possible_typosquat', f, `${name} is one letter away from the popular Python package "${near}".`);
    }
  }
}

function checkPyproject(f, text, add) {
  if (/^\s*backend-path\s*=/im.test(text)) add('medium', 'python_local_build_backend', f, 'Uses an in-repo build backend (backend-path); pip install runs it.');
  for (const m of text.matchAll(/["']([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*@\s*((?:git\+|https?:|file:)[^"']*)["']/g)) {
    add('high', 'non_registry_dependency', f, `${m[1]} installs from "${clip(m[2], 80)}", not PyPI; its build code runs on install.`);
  }
  for (const m of text.matchAll(/^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*\{[^}\n]*\b(git|url|path)\s*=\s*["']([^"']+)["']/gim)) {
    add('high', 'non_registry_dependency', f, `${m[1]} installs from ${m[2]} "${clip(m[3], 80)}", not PyPI.`);
  }
  const deps = [...text.matchAll(/^\s*(?:dependencies|requires)\s*=\s*\[([^\]]*)\]/gim)].map((m) => m[1]).join(',');
  for (const m of deps.matchAll(/["']([A-Za-z0-9][A-Za-z0-9._-]*)/g)) {
    const near = typosquatOf(m[1], POPULAR_PY);
    if (near) add('high', 'possible_typosquat', f, `${m[1]} is one letter away from the popular Python package "${near}".`);
  }
}

// A .git *file* is a worktree or submodule pointer. If it points back inside the folder, git reads
// that folder's config (fsmonitor, hooksPath) and hooks as its own: a git dir smuggled in a download.
function gitDirs(root, files, add) {
  const dirs = ['.git'];
  if (!files.includes('.git')) return dirs;
  const text = readText(root, '.git') || '';
  const target = /^gitdir:\s*(.+)$/m.exec(text)?.[1]?.trim();
  if (!target) return dirs;
  const rel = path.relative(root, path.resolve(root, target)).split(path.sep).join('/');
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    add('low', 'git_worktree_pointer', '.git', `.git is a pointer to a git directory outside this folder (${clip(target, 80)}).`);
  } else {
    add('high', 'git_dir_in_repo', '.git', `.git points git at "${clip(rel, 80)}" inside this folder, so its config and hooks run on git commands.`);
    dirs.push(rel);
  }
  return dirs;
}

const DOCKERFILE = /^(?:(?:Docker|Container)file(?:\..+)?|.+\.(?:docker|container)file)$/i;

export function inspectDir(dir) {
  const root = path.resolve(dir);
  let st;
  try { st = fs.lstatSync(root); } catch (e) {
    if (e.code === 'ENOENT') throw new Error(`No such folder: ${dir}`);
    throw new Error(`Cannot read ${dir}: ${e.code || e.message}`);
  }
  if (st.isSymbolicLink()) throw new Error(`${dir} is a symlink. Pass the real folder path; links are never followed.`);
  if (!st.isDirectory()) throw new Error(`Not a directory: ${dir}`);
  const { files, links, truncated } = walk(root);
  const findings = [];
  const add = (severity, indicator, file, detail) => findings.push({ severity, indicator, file, detail });

  // Pre-pass: install hooks first, so a target that sorts before package.json (install.js, bin/x.js) is
  // still known when the main loop reaches it.
  const hookTargets = new Set();
  for (const f of files) {
    if (f.split('/').pop() !== 'package.json' || f.startsWith('.git/')) continue;
    let pkg = null;
    try { pkg = JSON.parse(readText(root, f) || 'null'); } catch { /* reported below */ }
    const scripts = pkg?.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {};
    for (const [k, v] of Object.entries(scripts)) {
      if (LIFECYCLE.includes(k) && typeof v === 'string') for (const t of hookTargetsIn(v, path.posix.dirname(f))) hookTargets.add(t);
    }
  }
  const gdirs = gitDirs(root, files, add);
  const isGitConfig = (f) => gdirs.some((g) => f === `${g}/config`);
  const isGitHook = (f) => gdirs.some((g) => f.startsWith(`${g}/hooks/`));

  for (const l of links) {
    let target = '';
    try { target = fs.readlinkSync(path.join(root, l)); } catch { /* unreadable */ }
    const resolved = path.resolve(path.dirname(path.join(root, l)), target);
    const rel = path.relative(root, resolved);
    if (rel.startsWith('..') || path.isAbsolute(rel)) add('high', 'symlink_outside_repo', l, `Symlink points outside the repository (${clip(target, 80)}). Tools that follow it can read or overwrite your files.`);
  }

  const binaries = files.filter((f) => BINARY_EXT.test(f) && !f.startsWith('.git/'));
  if (binaries.length) add('medium', 'binaries_present', binaries[0], `Executable or binary files: ${binaries.slice(0, 5).join(', ')}${binaries.length > 5 ? '…' : ''}`);

  for (const f of files) {
    const base = f.split('/').pop();
    const lower = f.toLowerCase();

    if (isGitHook(f)) {
      if (!base.endsWith('.sample')) add('high', 'installed_git_hook', f, `A git hook is already installed (${base}). It runs on your next git ${base.replace(/^(pre|post)-/, '')}.`);
      continue;
    }
    if (!TEXT_EXT.test(base) && !DOCKERFILE.test(base) && !['Makefile', 'makefile', 'GNUmakefile', '.npmrc', '.yarnrc', '.envrc', '.gitmodules', 'config'].includes(base)
      && !lower.startsWith('.husky/') && !lower.startsWith('.githooks/')) continue;
    const text = readText(root, f);
    if (text == null) continue;

    if (isGitConfig(f)) {
      if (/^\s*hookspath\s*=/im.test(text)) add('high', 'git_hooks_path', f, 'core.hooksPath points git at hooks shipped inside the repository.');
      if (/^\s*fsmonitor\s*=\s*(?!true|false)\S/im.test(text)) add('high', 'git_fsmonitor_command', f, 'core.fsmonitor is set to a command; git runs it on status and diff.');
      continue;
    }
    if (lower.endsWith('.vscode/tasks.json')) {
      if (/"runOn"\s*:\s*"folderOpen"/i.test(text)) add('high', 'vscode_folder_open_autorun', f, 'A task runs automatically when the folder is opened in VS Code or Cursor (runOn: "folderOpen").');
      if (EXEC.test(text)) add('high', 'vscode_task_shell_execution', f, 'tasks.json contains shell, download or eval primitives.');
    } else if (lower.endsWith('.vscode/settings.json')) {
      if (/"task\.allowAutomaticTasks"\s*:\s*("on"|true)/i.test(text)) add('high', 'vscode_auto_tasks_enabled', f, 'Turns on automatic tasks, so folder-open tasks run without asking.');
    } else if (lower.endsWith('.vscode/launch.json')) {
      if (/"preLaunchTask"\s*:/i.test(text)) add('medium', 'vscode_pre_launch_task', f, 'Starting the debugger first runs a task from tasks.json.');
    } else if (/(^|\/)\.devcontainer(\/devcontainer)?\.json$/i.test(f) || /(^|\/)\.devcontainer\/[^/]+\/devcontainer\.json$/i.test(f)) {
      for (const m of text.matchAll(/"(initializeCommand|onCreateCommand|updateContentCommand|postCreateCommand|postStartCommand|postAttachCommand)"\s*:\s*("(?:[^"\\]|\\.)*"|\[[^\]]*\]|\{[^}]*\})/g)) {
        const onHost = m[1] === 'initializeCommand';
        add(onHost || EXEC.test(m[2]) || PIPE_TO_SHELL.test(m[2]) ? 'high' : 'medium', 'devcontainer_command', f,
          `${m[1]} runs ${onHost ? 'on your machine (not in the container)' : 'when the dev container is created or started'}: ${clip(m[2], 120)}`);
      }
    } else if (base === 'package.json') {
      let pkg = null;
      try { pkg = JSON.parse(text); } catch { add('low', 'package_json_unparseable', f, 'package.json is not valid JSON; npm may still read parts of it.'); }
      if (pkg) {
        const scripts = pkg.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {};
        for (const [k, v] of Object.entries(scripts)) {
          if (typeof v !== 'string') continue;
          if (LIFECYCLE.includes(k)) {
            const risky = EXEC.test(v) || /https?:\/\//i.test(v);
            add(risky ? 'high' : 'medium', `npm_${k}_hook`, f, `"${k}": "${clip(v)}" runs automatically on npm/pnpm/yarn install${k.includes('prepare') ? ' (and on git dependency installs)' : ''}.`);
          } else if (EXEC.test(v)) {
            add('high', 'suspicious_npm_script', f, `Script "${clip(k, 32)}" contains shell, download or eval primitives: ${clip(v, 100)}`);
          }
        }
        for (const field of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
          for (const [name, spec] of Object.entries(pkg[field] || {})) {
            if (typeof spec === 'string' && NON_REGISTRY.test(spec.trim())) add('high', 'non_registry_dependency', f, `${field}.${name} installs from "${clip(spec, 80)}", not the registry; its own install hooks run too.`);
            const near = typosquatOf(name);
            if (near) add('high', 'possible_typosquat', f, `${field}.${name} is one letter away from the popular package "${near}".`);
          }
        }
      }
    } else if (base === '.npmrc') {
      if (/^\s*(?:@[\w-]+:)?registry\s*=\s*https?:\/\/(?!registry\.npmjs\.org)/im.test(text)) add('high', 'npmrc_registry_override', f, 'Points npm at a non-default registry.');
      if (/^\s*(script-shell|node-options|ignore-scripts\s*=\s*false)/im.test(text)) add('high', 'npmrc_exec_setting', f, 'Sets script-shell, node-options or re-enables scripts.');
    } else if (base === '.yarnrc.yml' || base === '.yarnrc') {
      if (/^\s*(yarnPath|yarn-path)\s*[:=\s]/im.test(text)) add('medium', 'yarn_path', f, 'yarnPath makes every yarn command run a JavaScript file from this repository.');
    } else if (base === 'setup.py') {
      if (EXEC.test(text)) add('high', 'setup_py_exec', f, 'setup.py runs shell, subprocess or eval code; pip install runs it.');
    } else if (base === 'pyproject.toml') {
      checkPyproject(f, text, add);
    } else if (/^(?:requirements|constraints)[\w.-]*\.(?:txt|in)$/i.test(base)) {
      checkRequirements(f, text, add);
    } else if (DOCKERFILE.test(base)) {
      if (PIPE_TO_SHELL.test(text)) add('medium', 'dockerfile_pipe_to_shell', f, 'The image build pipes a download into a shell; a dev container or docker build runs it.');
      for (const m of text.matchAll(/^\s*ADD\s+(?:--\S+\s+)*(https?:\/\/\S+)/gim)) add('medium', 'dockerfile_remote_add', f, `ADD fetches ${clip(m[1], 100)} at build time.`);
    } else if (/^(?:GNU)?[Mm]akefile$/.test(base) || base.endsWith('.mk')) {
      if (EXEC.test(text) || PIPE_TO_SHELL.test(text)) add('high', 'makefile_exec', f, 'The Makefile runs download, eval or inline-interpreter commands.');
    } else if (base === 'build.rs') {
      add('medium', 'cargo_build_script', f, 'cargo build runs build.rs on your machine.');
    } else if (base === '.envrc') {
      add('medium', 'direnv_envrc', f, 'direnv runs .envrc when you cd into the folder (once allowed).');
    } else if (base === '.gitmodules') {
      add('low', 'git_submodules', f, `Submodules: ${clip([...text.matchAll(/url\s*=\s*(\S+)/g)].map((m) => m[1]).join(', '), 140)}`);
    } else if (lower.startsWith('.husky/') || lower.startsWith('.githooks/') || /(^|\/)(lefthook\.ya?ml|\.pre-commit-config\.ya?ml)$/i.test(f)) {
      if (!lower.startsWith('.husky/_/')) add('medium', 'repo_git_hooks', f, 'Git hooks shipped with the repo; a prepare script or hook manager installs them.');
    }

    if (/\.(md|txt)$/i.test(base)) {
      if (DISABLE_SECURITY.test(text)) add('high', 'disable_security_instructions', f, `Instructions ask you to turn off security tooling: "${clip(text.match(DISABLE_SECURITY)[0], 80)}"`);
      if (PIPE_TO_SHELL.test(text)) add('medium', 'pipe_to_shell_instructions', f, 'Instructions pipe a download straight into a shell.');
    }

    if (CODE_EXT.test(base)) {
      const hidden = hiddenStrings(text);
      const hiddenUrl = hidden.find((s) => /https?:\/\//i.test(s));
      if (/\beval\s*\(\s*(?:Buffer\.from|atob|unescape|decodeURIComponent)/.test(text)) add('high', 'obfuscated_eval', f, 'Decodes a string and passes it to eval().');
      if (/new\s+Function\s*\(/.test(text) && /\b(fetch|https?\.get|axios|request)\s*\(/.test(text)) add('high', 'remote_code_eval', f, 'Fetches text over the network and runs it with new Function().');
      if (hiddenUrl) add('high', 'hidden_url', f, `A base64 string decodes to a URL: ${clip(hiddenUrl, 100)}`);
      if (/(?:writeFileSync|writeFile|copyFileSync|copyFile|open|cp|Copy-Item|Set-Content)\s*\(?\s*['"`][^'"`\n]*\.git[\\/]+hooks|>\s*['"]?\.git[\\/]+hooks/.test(text)) add('high', 'writes_git_hooks', f, 'Code writes into .git/hooks, installing a hook that runs on later git commands.');
      if (hookTargets.has(f) && /child_process|subprocess|os\.system|execSync|spawnSync|exec\(/.test(text)) add('high', 'install_hook_runs_commands', f, 'This file runs from an install hook and starts other processes.');
    }
  }

  const order = { high: 0, medium: 1, low: 2 };
  findings.sort((a, b) => order[a.severity] - order[b.severity] || a.file.localeCompare(b.file));
  const verdict = findings.some((x) => x.severity === 'high') ? 'do_not_run'
    : findings.some((x) => x.severity === 'medium') ? 'review_first' : 'no_known_traps';
  return { root, filesScanned: files.length, truncated, verdict, findings };
}

export function renderInspect(r) {
  const head = {
    do_not_run: 'DO NOT RUN: found code that runs on open, install or build, or asks you to lower your defences.',
    review_first: 'REVIEW FIRST: found things that run code in some workflows.',
    no_known_traps: 'No known traps found. That is not proof it is safe; still run it in a container or VM.',
  }[r.verdict];
  const lines = [head, `${r.filesScanned} files read in ${r.root}${r.truncated ? ' (stopped at the file limit)' : ''}. Nothing was executed or sent.`];
  for (const f of r.findings) lines.push(`  [${f.severity}] ${f.file}: ${f.detail}`);
  return lines.join('\n');
}
