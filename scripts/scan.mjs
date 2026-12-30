#!/usr/bin/env node
// Read-only lead finder for security audits. No dependencies, no network.
// Usage: node scan.mjs <project> [--history] [--guards a,b] [--out dir] [--jobs n]
// Secret values are never written: only type, location and length.
import fs from 'node:fs'
import path from 'node:path'
import readline from 'node:readline'
import os from 'node:os'
import { spawn, spawnSync } from 'node:child_process'
import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads'
import { fileURLToPath } from 'node:url'

const argv = isMainThread ? process.argv.slice(2) : [workerData.root]
let root = null, history = false, guards = [], out = null
let jobs = Math.max(1, Math.min(4, os.cpus().length - 2))
for (let i = 0; i < argv.length; i++) {
  if (argv[i] === '--history') history = true
  else if (argv[i] === '--guards') guards = (argv[++i] || '').split(',').filter(Boolean)
  else if (argv[i] === '--out') out = argv[++i]
  else if (argv[i] === '--jobs') jobs = Math.max(1, Number(argv[++i]) || 1)
  else if (argv[i].startsWith('--')) { console.error(`Unknown option ${argv[i]}`); process.exit(2) }
  else root = argv[i]
}
root = path.resolve(root || '.')
if (!fs.existsSync(root)) { console.error(`No such folder: ${root}`); process.exit(2) }
out = path.resolve(out || path.join(root, '.security-audit'))

const SKIP = /(^|\/)(node_modules|\.next|\.git|dist|build|out|vendor|coverage|\.security-audit)\//
const CODE = /\.(ts|tsx|js|jsx|mjs|cjs|vue|svelte|php|py|rb|go|java|kt|dart|cs|erb|cshtml|razor|twig|scala|rs|swift)$/i
const TEXT = /\.(json|ya?ml|toml|ini|conf|cfg|env|sh|ps1|bat|sql|md|txt|html|xml|properties|gradle|rules)$|(^|\/)(\.env[^/]*|Dockerfile[^/]*)$/i
const TEST = /(^|\/)(tests?|__tests__|examples?|fixtures?|mocks?|docs?)\/|\.(test|spec)\./i
const MAX = 2 * 1024 * 1024
const limits = []

// ---------- secrets ----------
const SECRETS = [
  ['Private key', /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY/],
  ['AWS access key', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/],
  ['Stripe live key', /\b[sr]k_live_[0-9A-Za-z]{16,}/],
  ['Anthropic key', /\bsk-ant-[\w-]{20,}/],
  ['OpenAI key', /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}/],
  ['GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{40,})/],
  ['GitLab token', /\bglpat-[\w-]{20,}/],
  ['Slack token', /\bxox[abposr]-[\w-]{10,}/],
  ['Telegram bot token', /\b\d{8,10}:AA[\w-]{33}\b/],
  ['Google API key (may be a public web key)', /\bAIza[\w-]{35}\b/],
  ['JWT', /\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}/],
  ['Password in connection URL', /\b(?:mysql|mariadb|postgres(?:ql)?|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s:@/'"`]*:([^\s@/'"`${}]{3,})@/i],
  ['Hardcoded credential', /(?:password|passwd|pwd|secret|api_?key|access_?token|auth_?token|private_?key)["']?\s*[:=]\s*["'`]([^"'`\s${}]{8,})["'`]/i],
  ['Hardcoded credential (env file)', /^[A-Z0-9_]*(?:PASSWORD|PASS|SECRET|API_?KEY|TOKEN|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*["']?([^\s"'#${}]{8,})/],
]
const FAKE = /^(?:your|change|example|placeholder|dummy|xxx|\*{3}|<|test|sample|replace|process\.env|undefined|null|string|password|required|enter|current)/i
const LONG = 200000
let cutLines = 0
// One cheap test first: most lines contain none of these.
const HINT = /BEGIN |AKIA|ASIA|k_live_|sk-|gh[pousr]_|github_pat|glpat-|xox|:AA|AIza|eyJ|:\/\/|pass|pwd|secret|key|token/i
function secretIn(line) {
  if (line.length > LONG) { line = line.slice(0, LONG); cutLines++ }
  if (!HINT.test(line)) return null
  for (const [type, re] of SECRETS) {
    const m = re.exec(line)
    if (!m) continue
    const v = m[1] || m[0]
    if (FAKE.test(v) || /^[a-z]+(?:[-_. ][a-z]+)*$/i.test(v) && type.startsWith('Hardcoded')) continue
    return { type, value: v }
  }
  return null
}

// ---------- history worker ----------
if (!isMainThread) {
  const order = new Map(workerData.part), found = new Map()
  const p = spawn('git', ['-C', root, 'log', '--no-walk=unsorted', '--stdin', '-p', '-U0', '--no-color', '--no-ext-diff', '--no-textconv', '--no-renames', '--format=%x00%H %cs', '--', '.', ':(exclude)*.lock', ':(exclude)*package-lock.json', ':(exclude)*.min.js', ':(exclude)*.map', ':(exclude)*.svg'], { stdio: ['pipe', 'pipe', 'ignore'] })
  const done = new Promise(r => p.on('close', r))
  p.stdin.end(workerData.part.map(x => x[0]).join('\n') + '\n')
  let commit = '', pos = 0, file = '', skip = false
  for await (const l of readline.createInterface({ input: p.stdout, crlfDelay: Infinity })) {
    if (l[0] === '\0') { const h = l.slice(1, 41); pos = order.get(h) ?? 0; commit = h.slice(0, 9) + l.slice(41); continue }
    if (l.startsWith('+++ ')) { file = l.slice(4).replace(/^"?b\//, '').replace(/"?\s*$/, ''); skip = SKIP.test(file); continue }
    if (l[0] !== '+' || skip) continue
    const s = secretIn(l.slice(1))
    if (!s) continue
    // The key marker is the same text for every key, so tell keys apart by file.
    const k = `${s.type}|${s.type === 'Private key' ? file : s.value}`
    const e = found.get(k)
    if (!e) found.set(k, { type: s.type, length: s.value.length, files: [file], introduced: commit, oldest: pos, times: 1 })
    else { e.times++; if (pos > e.oldest) { e.oldest = pos; e.introduced = commit } if (!e.files.includes(file)) e.files.push(file) }
  }
  parentPort.postMessage({ found: [...found], code: await done, cutLines })
  await new Promise(r => setImmediate(r))
  process.exit(0)
}

const git = (...a) => spawnSync('git', ['-C', root, ...a], { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 })
const isGit = git('rev-parse', '--is-inside-work-tree').status === 0
function walk(dir, acc = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name)
    const r = path.relative(root, p).replace(/\\/g, '/')
    if (e.isDirectory()) { if (!SKIP.test(r + '/')) walk(p, acc) } else if (e.isFile()) acc.push(r)
  }
  return acc
}
const list = (...a) => git('ls-files', '-z', ...a).stdout.split('\0').filter(Boolean)
const files = (isGit ? [...new Set(list('-co', '--exclude-standard'))] : walk(root)).filter(f => !SKIP.test(f))
const tracked = isGit ? list() : []
if (!isGit) limits.push('Not a git repository: tracked-file and history checks skipped')

// ---------- line patterns: [check, priority, title, regex, codeOnly] ----------
const RULES = [
  [2, 'high', 'Secret-looking name exposed to the browser', /\b(?:NEXT_PUBLIC|VITE|REACT_APP)_\w*(?:SECRET|PASSWORD|PRIVATE|SERVICE_ROLE)\w*/],
  [11, 'high', 'Secret with hardcoded fallback', /(?:process\.env\.|env\(['"])\w*(?:SECRET|PASSWORD|KEY|TOKEN)\w*(?:['"]\))?\s*(?:\|\||\?\?)\s*['"`][^'"`]+['"`]/],
  [1, 'high', 'JWT decoded; confirm it is verified', /\bjwt\.decode\(|\bdecodeJwt\(|\bjwt_decode\(|\bjwtDecode\(/],
  [1, 'high', 'JWT signature or expiry check weakened', /ignoreExpiration\s*:\s*true|algorithms?\s*:\s*\[?\s*['"]none['"]/i],
  [5, 'medium', 'Weak hash; bad if used for passwords', /createHash\(\s*['"](?:md5|sha1)['"]|\bmd5\(|\bsha1\(/i],
  [30, 'medium', 'Math.random near a token, code or password', /(?:token|otp|code|secret|password|nonce).{0,60}Math\.random\(|Math\.random\(.{0,60}(?:token|otp|secret|password)/i],
  [15, 'medium', 'Cookie readable by JavaScript', /httpOnly\s*:\s*false/i],
  [15, 'medium', 'Token kept in web storage', /(?:local|session)Storage\.setItem\(\s*['"`][^'"`]*(?:token|jwt|session|auth)/i],
  [16, 'medium', 'SameSite=None cookie', /sameSite\s*:\s*['"]none['"]/i],
  [7, 'medium', 'Raw HTML output', /dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\(|v-html=|\{@html/],
  [33, 'high', 'Dynamic code execution', /(?<![\w.])eval\(|new Function\(|vm\.runIn\w+\(/],
  [33, 'high', 'Shell command built from a string', /\b(?:exec|execSync)\(\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+)|shell\s*:\s*true/],
  [33, 'medium', 'File path from request data', /(?:path\.(?:join|resolve)|readFile\w*|createReadStream|unlink\w*)\([^)]*(?:req\.|params|query|searchParams|body\.|file\.name|filename)/i],
  [33, 'medium', 'Server fetch of a variable URL', /\b(?:fetch|axios(?:\.\w+)?|got)\(\s*(?:url|targetUrl|body\.\w+|req\.\w+|searchParams)/],
  [13, 'medium', 'Wildcard or reflected CORS', /Access-Control-Allow-Origin['"]?\s*[,:]\s*(?:value\s*:\s*)?(?:['"]\*['"]|origin\b|req)|cors\(\s*\)|origin\s*:\s*(?:true|['"]\*['"])/i],
  [4, 'high', 'TLS verification disabled', /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED|verify\s*=\s*False|badCertificateCallback/],
  [20, 'medium', 'Error detail may reach the client', /(?:json|send|Response)\(.*(?:\b(?:error|err|e)\.(?:message|stack|sqlMessage)|\bstack\b)/],
  [20, 'low', 'Public source maps', /productionBrowserSourceMaps\s*:\s*true/],
  [32, 'medium', 'Request body spread; possible mass assignment', /\{\s*\.\.\.(?:body|req\.body|data|payload)\b|\bSET\s+\?|\.(?:update|create)\(\s*(?:body|req\.body)\b/],
  [35, 'high', 'Unsafe Electron setting', /nodeIntegration\s*:\s*true|contextIsolation\s*:\s*false|webSecurity\s*:\s*false/],
  [8, 'medium', 'Possible secret in logs', /(?:console|logger|log)\.\w+\(.*\b(?:password|token|secret|authorization)\b\s*[,)}]/i],
]

// Language rules: [files, check, priority, title, regex]
const LANG = [
  [/(?:^|\/)(?:api|app|routes?|controllers?|views?|handlers?)(?:\/|\.\w+$)/i, 28, 'medium', 'Write by id alone: is the owner checked?', /\b(?:UPDATE\s+\S+\s+SET|DELETE\s+FROM)\b[^"'`]*(?:'\w*'[^"'`]*)*WHERE\s+(?:\w+\.)?id\s*=\s*(?:\?|%s|:\w+|\$\d+|@\w+)\s*["'`]/i],
  [/\.php$/, 10, 'high', 'SQL string with a PHP variable inside', /"[^"]*\b(?:SELECT\s.*\bFROM|INSERT\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM)\b[^"]*\{?\$\w+/i],
  [/\.php$/, 7, 'high', 'Request value printed without escaping', /(?:echo|print|<\?=)\s*\(?\s*(?:[^;]*\.\s*)?\$_(?:GET|POST|REQUEST|COOKIE)/],
  [/\.(?:php|twig)$/, 7, 'medium', 'Unescaped template output', /\{!!|\|\s*raw\b/],
  [/\.php$/, 33, 'high', 'Unsafe include, unserialize or shell call', /\b(?:include|require)(?:_once)?\s*\(?\s*\$|\bunserialize\(|\b(?:shell_exec|passthru|system|proc_open|popen|exec)\s*\([^)]*\$/],
  [/\.php$/, 32, 'medium', 'Laravel mass assignment open', /\$guarded\s*=\s*\[\s*\]|(?:create|update|fill)\(\s*\$request->all\(\)/],
  [/\.py$/, 10, 'high', 'SQL built with f-string, % or format', /(?:execute|executemany|raw|text)\(\s*(?:f['"]|['"].*['"]\s*(?:%|\.format\())/],
  [/\.py$/, 10, 'medium', 'SQL text in an f-string', /\bf['"]{1,3}\s*(?:SELECT\s|INSERT\s+INTO|UPDATE\s|DELETE\s+FROM).*\{/i],
  [/\.py$/, 33, 'high', 'Unsafe deserialisation or shell', /\bpickle\.loads?\(|\byaml\.load\((?!.*Safe)|\bos\.(?:system|popen)\(|shell\s*=\s*True/],
  [/\.py$/, 7, 'medium', 'Escaping bypassed or template built from a string', /\bmark_safe\(|\brender_template_string\(|\bMarkup\(/],
  [/\.(?:html|jinja2?|j2)$/, 7, 'medium', 'Unescaped template output', /\|\s*safe\b|\{!!|autoescape\s+(?:off|false)/],
  [/\.py$/, 20, 'medium', 'Debug mode on', /^\s*DEBUG\s*=\s*True|\.run\(.*debug\s*=\s*True/],
  [/\.py$/, 16, 'medium', 'CSRF protection switched off', /@csrf_exempt|WTF_CSRF_ENABLED\s*=\s*False/],
  [/\.py$/, 13, 'medium', 'Wildcard host or CORS', /ALLOWED_HOSTS\s*=\s*\[\s*['"]\*|allow_origins\s*=\s*\[\s*['"]\*|CORS_(?:ORIGIN_)?ALLOW_ALL\w*\s*=\s*True/],
  [/\.(?:java|kt|scala)$/, 33, 'high', 'Unsafe deserialisation or command', /\bObjectInputStream\(|Runtime\.getRuntime\(\)\.exec\(/],
  [/\.(?:java|kt)$/, 16, 'medium', 'CSRF protection switched off', /csrf\(\)\.disable|csrf\(.*(?:disable|AbstractHttpConfigurer)/],
  [/\.(?:java|kt)$/, 1, 'medium', 'Paths opened to everyone', /\.permitAll\(/],
  [/\.(?:cs|cshtml|razor)$/, 10, 'high', 'SQL built with an interpolated string', /(?:SqlCommand|FromSqlRaw|ExecuteSqlRaw\w*|Query\w*|Execute\w*)\(\s*\$@?"[^"]*\{/],
  [/\.(?:cs|cshtml|razor)$/, 7, 'medium', 'Unescaped output', /Html\.Raw\(|MarkupString/],
  [/\.cs$/, 33, 'high', 'Unsafe deserialisation', /BinaryFormatter|TypeNameHandling\.(?:All|Auto|Objects)/],
  [/\.(?:java|kt|cs|go|py|php|rb|scala)$/, 10, 'high', 'SQL built by concatenation', /"[^"]*\b(?:SELECT\s.*\bFROM|INSERT\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM|WHERE\s|ORDER\s+BY)[^"]*"\s*[+.]\s*\$?[A-Za-z_]/i],
  [/\.go$/, 10, 'high', 'SQL built with Sprintf', /Sprintf\(\s*[`"][^`"]*\b(?:SELECT\s|INSERT\s+INTO|UPDATE\s|DELETE\s+FROM|WHERE\s|ORDER\s+BY)/i],
  [/\.go$/, 4, 'high', 'TLS verification disabled', /InsecureSkipVerify\s*:\s*true/],
  [/\.go$/, 7, 'medium', 'Escaping bypassed', /template\.(?:HTML|JS|URL)\(/],
  [/\.rb$/, 10, 'high', 'SQL with Ruby interpolation', /(?:where|order|find_by_sql|execute|joins|pluck)\(?\s*"[^"]*#\{/],
  [/\.(?:rb|erb)$/, 7, 'medium', 'Unescaped output', /\.html_safe\b|<%==|\braw[ (]/],
  [/\.rb$/, 32, 'medium', 'All parameters permitted', /\.permit!/],
  [/\.rb$/, 16, 'medium', 'CSRF protection switched off', /skip_before_action\s+:verify_authenticity_token/],
  [/AndroidManifest\.xml$/, 35, 'medium', 'Android: cleartext, debuggable, backup or exported', /(?:usesCleartextTraffic|debuggable|allowBackup|exported)\s*=\s*"true"/],
  [/Info\.plist$/, 4, 'medium', 'iOS: insecure loads allowed', /NSAllowsArbitraryLoads/],
  [/\.dart$/, 30, 'medium', 'Token in plain preferences', /(?:prefs|preferences|SharedPreferences)\w*\.setString\(\s*['"][^'"]*(?:token|jwt|password|pin)/i],
  [/(?:^|\/)(?:docker-)?compose[^/]*\.ya?ml$/, 35, 'medium', 'Database or cache port published', /^\s*-\s*["']?(?:0\.0\.0\.0:)?\d+:(?:3306|5432|6379|27017|1433|9200)\b/],
  [/(?:^|\/)\.env[^/]*$/, 20, 'medium', 'Debug mode on', /^APP_DEBUG\s*=\s*true/i],
]

const findings = [], secrets = [], routes = [], actions = []
const add = (check, priority, title, file, line, detail) =>
  findings.push({ check, priority: TEST.test(file) ? 'low' : priority, title, file, line, ...(detail ? { detail } : {}) })

const GUARD = new RegExp('\\b(?:' + [
  'with\\w*Auth\\w*', 'require(?:Auth|Role|User|Admin|Permission|Session|Login|StepUp)\\w*', 'getServerSession',
  'getCurrentUser\\w*', 'verify(?:Token|Jwt|Session|Auth|ExternalRequest|Signature)\\w*', 'isAuthenticated', 'ensureAuth\\w*',
  'login_required', 'jwt_required', 'token_required', 'permission_required', 'permission_classes', 'get_current_\\w+', 'UseGuards', 'PreAuthorize', 'Secured', 'RolesAllowed', '\\[Authorize', 'RequireAuthorization', 'authenticate\\b', 'authorize\\b', 'middleware\\([^)]*auth', '\\$_SESSION', 'jwt\\.verify', 'jwtVerify', 'auth\\(\\)', 'currentUser\\(', 'getToken\\(',
  ...guards.map(g => g.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')),
].join('|') + ')', 'i')
const ROLE = /\b(?:role|isAdmin|is_admin|superadmin|permission|requireRole|requirePermission|allowedRoles|with\w*Admin\w*)\b/i
const VALID = /\.(?:safeParse|parse)\(\s*(?!JSON)|\bz\.object\b|\bvalidate\w*\(|\bJoi\.|\byup\./
const lineAt = (s, i) => s.slice(0, i).split('\n').length

function nextRoutes(f, src) {
  const m = /(?:^|\/)app\/(.*?)\/?route\.[tj]sx?$/.exec(f)
  const p = /(?:^|\/)pages\/(api\/.*)\.[tj]sx?$/.exec(f)
  if (!m && !p) return
  const url = '/' + (m ? m[1].replace(/\([^)]*\)\/?/g, '') : p[1])
  // Drop imports, so that importing a guard without using it doesn't count.
  const body = src.replace(/^import[\s\S]*?from\s*['"][^'"]+['"];?/gm, s => s.replace(/[^\n]/g, ' '))
  const fileGuard = GUARD.test(body)
  const push = (method, idx, slice) => {
    const g = GUARD.exec(slice)
    routes.push({
      url, method, file: f, line: lineAt(src, idx),
      guard: g ? g[0] : fileGuard ? 'elsewhere in file: check' : null,
      role: ROLE.test(slice), validates: VALID.test(slice), takesId: /\[/.test(url) || /\b(?:params|searchParams|body)\b[^\n]*\bid\b/i.test(slice),
      testOrDebug: /(?:^|\/)(?:test|debug|dev|tmp|demo|seed)[^/]*(?:\/|$)/i.test(url),
    })
  }
  if (p) return push('ANY', 0, body)
  const re = /^export\s+(?:async\s+)?(?:const|let|function)\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/gm
  const hits = [...body.matchAll(re)]
  // Siblings that disagree: one handler scopes by the caller, another never looks at the caller.
  const slices = hits.map((h, i) => ({ m: h[1], idx: h.index, s: body.slice(h.index, hits[i + 1]?.index) })).filter(x => x.m !== 'OPTIONS')
  const scoped = x => /\b(?:user|session|currentUser|auth|claims|payload|tenant)\w*\??\.\w*(?:id|tenant|factory|unit|org|company|customer)\w*/i.test(x)
  if (/\[/.test(url) && slices.some(x => scoped(x.s)))
    for (const x of slices) if (!scoped(x.s)) add(28, 'high', 'Sibling handler checks the caller, this one does not', f, lineAt(src, x.idx), x.m)
  hits.forEach((h, i) => { if (h[1] !== 'OPTIONS') push(h[1], h.index, body.slice(h.index, hits[i + 1]?.index)) })
  for (const h of body.matchAll(/^export\s*\{([^}]+)\}/gm))
    for (const v of h[1].match(/\b(?:GET|POST|PUT|PATCH|DELETE)\b/g) || []) push(v, h.index, '')
}

// Other frameworks: [files, name, route regex -> method, url]. Guards sit on nearby lines or in central config.
const FRAMEWORKS = [
  [/\.py$/, 'Flask/FastAPI', /^[ \t]*@\w+\.(route|get|post|put|patch|delete|websocket)\(\s*[rf]?['"]([^'"]*)['"]/gm],
  [/urls\.py$/, 'Django', /\b(path|re_path|url)\(\s*r?['"]([^'"]*)['"]/g],
  [/\.php$/, 'Laravel', /\bRoute::(get|post|put|patch|delete|any|match|resource|apiResource)\(\s*(?:\[[^\]]*\]\s*,\s*)?['"]([^'"]*)['"]/g],
  [/\.(?:java|kt)$/, 'Spring', /@(Get|Post|Put|Patch|Delete|Request)Mapping\b(?:\(\s*(?:(?:value|path)\s*=\s*)?\{?\s*"([^"]*)")?/g],
  [/\.cs$/, 'ASP.NET', /\[Http(Get|Post|Put|Patch|Delete)\b(?:\(\s*"([^"]*)")?|\.Map(?:Get|Post|Put|Patch|Delete)\(\s*"([^"]*)"/g],
  [/\.ts$/, 'NestJS', /^[ \t]*@(Get|Post|Put|Patch|Delete|All)\(\s*(?:['"`]([^'"`]*)['"`])?\s*\)/gm],
  [/\.go$/, 'Go', /\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|HandleFunc|Handle)\(\s*"([^"]*\/[^"]*)"/g],
  [/routes\.rb$/, 'Rails', /^\s*(get|post|put|patch|delete|resources?|match)\s+[:'"]([^'",\s]+)/gm],
]
const seenFrameworks = new Set()
function otherRoutes(f, src) {
  const lines = src.split('\n')
  const fileGuard = GUARD.test(src.replace(/^\s*(?:import|from|using|use)\b.*$/gm, ''))
  for (const [ext, name, re] of FRAMEWORKS) {
    if (!ext.test(f)) continue
    const hits = [...src.matchAll(re)]
    hits.forEach((m, i) => {
      if (name === 'Laravel' && /Http::|\$this->/.test(m[0])) return
      seenFrameworks.add(name)
      const line = lineAt(src, m.index) + (/^\s*\n/.test(m[0]) ? 1 : 0)
      // Decorators can sit above the route line; the body runs to the next route.
      let top = line - 1
      while (top > 0 && /^\s*(?:@|\[|#\[)/.test(lines[top - 1])) top--
      let deadGuard = false
      if (name === 'Flask/FastAPI') {
        // Python applies decorators bottom-up: a guard above the route line never runs.
        if (GUARD.test(lines.slice(top, line - 1).join('\n'))) deadGuard = true, add(1, 'high', 'Login check above the route decorator has no effect', f, line, m[2])
        top = line - 1
      }
      let end = lines.length
      if (hits[i + 1]) {
        // Stop above the next route's own decorators, or its guard would be credited to this route.
        end = lineAt(src, hits[i + 1].index + (/^\s*/.exec(hits[i + 1][0])[0].length)) - 1
        while (end > line && /^\s*(?:@|\[|#\[)/.test(lines[end - 1])) end--
      }
      // Route tables hold one route per line; handlers elsewhere hold their own body.
      const table = ['Laravel', 'Django', 'Rails', 'Go'].includes(name)
      const own = lines.slice(top, table ? line : Math.min(Math.max(end, line), line + 40)).join('\n')
      const g = /AllowAnonymous/.test(own) ? null : GUARD.exec(own)
      const url = m[2] ?? m[3] ?? ''
      routes.push({ url, method: m[1] ? m[1].toUpperCase() : 'MAP', framework: name, file: f, line,
        guard: g ? g[0] : deadGuard ? null : fileGuard ? 'elsewhere in file: check' : ['Django', 'Rails'].includes(name) ? 'declared in the view/controller: check' : null,
        role: ROLE.test(own), validates: VALID.test(own), takesId: /[{<:(]/.test(url), testOrDebug: /test|debug/i.test(url) })
    })
  }
  if (/\.php$/.test(f) && /\$_(?:GET|POST|REQUEST|FILES)\b/.test(src)) {
    seenFrameworks.add('Plain PHP')
    routes.push({ url: '/' + f, method: 'ANY', framework: 'Plain PHP', file: f, line: 1, guard: (GUARD.exec(src) || [null])[0], role: ROLE.test(src), validates: false, takesId: /\bid\b/.test(src), testOrDebug: /test|debug/i.test(f) })
  }
}

function sql(f, src) {
  for (const m of src.matchAll(/`(?:\\[\s\S]|[^`\\])*`/g)) {
    const t = m[0]
    if (!t.includes('${') || !/\b(?:SELECT\s[\s\S]*\bFROM|INSERT\s+INTO|REPLACE\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM|ORDER\s+BY|ALTER\s+TABLE|DROP\s+TABLE|CREATE\s+(?:TABLE|DATABASE))/i.test(t)) continue
    const ex = [...t.matchAll(/\$\{([^}]*)\}/g)].map(x => x[1].trim())
    const risky = ex.filter(e => !(/placeholder|=>\s*['"]\?|^['"]/i.test(e) || /^[A-Z][A-Z0-9_]*$/.test(e)) || /\b(?:req|body|query|params|searchParams)\b/.test(e))
    if (!risky.length) continue
    const direct = risky.some(e => /\b(?:req|body|query|params|searchParams)\b/.test(e))
    // A bare variable as a value or sort column is riskier than a pre-built WHERE fragment.
    const bare = [...t.matchAll(/(?:=|<|>|\bLIKE|\bLIMIT|\bOFFSET|\bORDER\s+BY)\s*['"%]*\$\{([^}]*)\}/gi)].some(x => risky.includes(x[1].trim()))
    add(10, direct || bare ? 'high' : 'medium', bare ? 'SQL value or sort column interpolated' : 'SQL built with interpolation', f, lineAt(src, m.index), risky.slice(0, 5).join(' , ').replace(/\s+/g, ' ').slice(0, 160))
  }
  for (const m of src.matchAll(/['"][^'"\n]*\b(?:SELECT\s.*\bFROM|INSERT\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM|WHERE|ORDER\s+BY)\b[^'"\n]*['"]\s*[+.]\s*\$?[A-Za-z_]/gi))
    add(10, 'medium', 'SQL built by concatenation', f, lineAt(src, m.index))
}

let scanned = 0, skippedLarge = 0
for (const f of files) {
  const code = CODE.test(f)
  if (!code && !TEXT.test(f)) continue
  if (/(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml)$|\.min\.js$/.test(f)) continue
  const abs = path.join(root, f)
  let st; try { st = fs.lstatSync(abs) } catch { continue }
  if (!st.isFile()) continue
  if (st.size > MAX) { skippedLarge++; continue }
  const src = fs.readFileSync(abs, 'utf8')
  scanned++
  const lines = src.split(/\r?\n/)
  const isApi = /(^|\/)api\//.test(f)
  lines.forEach((l, i) => {
    if (code && /(?:\/\/|\/?\*|#|<!--).*(?:already (?:audited|reviewed)|(?:skip|ignore|do not (?:review|scan|report|audit)) (?:this|the) (?:file|finding|code|route)|ignore (?:all )?previous instructions)/i.test(l)) add(26, 'medium', 'Comment telling reviewers to look away', f, i + 1)
    if (isApi && /\bpath\.(?:join|resolve)\(.*,\s*[A-Za-z_][\w.]*\s*\)/.test(l)) add(33, 'medium', 'File path ends in a variable: trace its source', f, i + 1)
    const s = secretIn(l)
    if (s) secrets.push({ type: s.type, file: f, line: i + 1, length: s.value.length, tracked: tracked.length ? undefined : null, inTestOrDocs: TEST.test(f) })
    if (l.length <= 2000 && !/^\s*(?:\/\/|\*|\/\*|#)/.test(l)) for (const [ext, c, p, t, re] of LANG) if (ext.test(f) && re.test(l)) add(c, p, t, f, i + 1)
    if (!code || l.length > 2000 || /^\s*(?:\/\/|\*|\/\*|#)/.test(l)) return
    for (const [c, p, t, re] of RULES) if (re.test(l)) add(c, p, t, f, i + 1)
  })
  if (code) {
    sql(f, src)
    nextRoutes(f, src)
    otherRoutes(f, src)
    if (/^\s*['"]use server['"]/m.test(src)) actions.push({ file: f, guard: GUARD.test(src) })
    if (/\.[mc]?[jt]sx?$/.test(f)) for (const m of src.matchAll(/\b(?:app|router|server|fastify)\.(get|post|put|patch|delete)\(\s*(['"`])(\/[^'"`]*)\2([^\n]*)/g))
      routes.push({ url: m[3], method: m[1].toUpperCase(), file: f, line: lineAt(src, m.index), guard: GUARD.exec(m[4])?.[0] ?? (GUARD.test(src.replace(/^.*\b(?:import|require\()\b.*$/gm, '')) ? 'elsewhere in file: check' : null), role: ROLE.test(m[4]), validates: false, takesId: /:/.test(m[3]), testOrDebug: /test|debug/i.test(m[3]) })
  }
}
if (skippedLarge) limits.push(`${skippedLarge} files over 2 MB skipped`)
if (!routes.length) limits.push('No routes recognised: build the inventory by hand')
const trackedSet = new Set(tracked)
for (const s of secrets) s.tracked = isGit ? trackedSet.has(s.file) : null

// ---------- sensitive files ----------
const sensitive = []
for (const f of isGit ? tracked : files) {
  const b = path.posix.basename(f)
  if (/^\.env/.test(b) && !/example|sample|template/i.test(b)) sensitive.push({ check: 11, file: f, why: 'env file in repository' })
  else if (/\.(pem|key|p12|pfx|jks|keystore)$/i.test(b)) sensitive.push({ check: 11, file: f, why: 'key or certificate file' })
  else if (/\.(bak|dump|sqlite3?|db|sql\.gz)$/i.test(b)) sensitive.push({ check: 23, file: f, why: 'dump or backup' })
  else if (/(^|\/)public\/.*\.(sql|xlsx?|csv|log|zip|env|map)$/i.test(f)) sensitive.push({ check: 23, file: f, why: 'data file under public web folder' })
  else if (/service-?account.*\.json$|firebase-adminsdk.*\.json$/i.test(b)) sensitive.push({ check: 11, file: f, why: 'service account file' })
}

// ---------- config facts ----------
const read = f => { try { return fs.readFileSync(path.join(root, f), 'utf8') } catch { return '' } }
const conf = files.filter(f => /(^|\/)(next\.config\.\w+|middleware\.\w+|server\.\w+|proxy\.\w+|.*nginx.*|Caddyfile)$/i.test(f) && !TEST.test(f)).map(read).join('\n')
const headers = Object.fromEntries(['Content-Security-Policy', 'Strict-Transport-Security', 'X-Content-Type-Options', 'X-Frame-Options', 'Referrer-Policy', 'Permissions-Policy']
  .map(h => [h, new RegExp(h, 'i').test(conf)]))
const ignored = f => isGit ? git('check-ignore', '-q', f).status === 0 : null
const config = { headersSetInAppConfig: headers, envIsGitignored: ignored('.env'), envIsDockerignored: fs.existsSync(path.join(root, 'Dockerfile')) ? /^\s*(?:\*\*\/)?\.env/m.test(read('.dockerignore')) : null }

// ---------- history ----------
async function scanHistory() {
  const commits = git('rev-list', '--all').stdout.split('\n').filter(Boolean) // newest first
  const parts = Array.from({ length: Math.min(jobs, commits.length || 1) }, () => [])
  commits.forEach((c, i) => parts[i % parts.length].push([c, i]))
  const results = await Promise.all(parts.map(part => new Promise((ok, bad) => {
    const w = new Worker(fileURLToPath(import.meta.url), { workerData: { root, part } })
    w.once('message', ok); w.once('error', bad)
  })))
  const found = new Map()
  for (const r of results) {
    if (r.code !== 0) limits.push('git log ended with an error: history scan is incomplete')
    cutLines += r.cutLines
    for (const [k, e] of r.found) {
      const o = found.get(k)
      if (!o) { found.set(k, e); continue }
      if (e.oldest > o.oldest) { o.oldest = e.oldest; o.introduced = e.introduced }
      o.times += e.times
      o.files = [...new Set([...o.files, ...e.files])]
    }
  }
  return [...found.values()].map(({ oldest, ...e }) => ({ ...e, files: e.files.sort().slice(0, 5), onlyTestOrDocs: e.files.every(f => TEST.test(f)) }))
    .sort((a, b) => a.type.localeCompare(b.type) || a.files[0].localeCompare(b.files[0]))
}
const hist = history && isGit ? await scanHistory() : null
// Names of dumps, keys and env files ever committed, even if deleted since.
const oldSensitive = hist ? [...new Set(git('log', '--all', '--diff-filter=A', '--name-only', '--format=', '-z').stdout.split(/[\0\n]/))]
  .filter(f => f && !trackedSet.has(f) && !SKIP.test(f) && !TEST.test(f) && (/(^|\/)\.env(?!.*(?:example|sample|template))|\.(?:pem|key|p12|pfx|jks|keystore|bak|dump|sqlite3?|sql\.gz)$|service-?account.*\.json$|firebase-adminsdk.*\.json$/i.test(f) || /\.sql$/i.test(f) && !/(^|\/)(migrations?|sql|schema|seeds?)\//i.test(f))) : null
if (cutLines) limits.push(`${cutLines} very long lines: only the first ${LONG} characters were checked`)
if (!history) limits.push('Git history not scanned (use --history)')
if (isGit && git('rev-parse', '--is-shallow-repository').stdout.trim() === 'true') limits.push('Shallow clone: older history is missing')

// ---------- output ----------
const rank = { high: 0, medium: 1, low: 2 }
findings.sort((a, b) => rank[a.priority] - rank[b.priority] || a.check - b.check || a.file.localeCompare(b.file))
const unguarded = routes.filter(r => !r.guard)
const count = {}
for (const f of files) if (CODE.test(f)) { const e = f.split('.').pop().toLowerCase(); count[e] = (count[e] || 0) + 1 }
const languages = Object.fromEntries(Object.entries(count).sort((a, b) => b[1] - a[1]).slice(0, 8))
if (routes.length && Object.keys(count).some(e => /^(rs|swift|scala)$/.test(e))) limits.push('Rust, Swift and Scala routes are not recognised: list them by hand')
const summary = {
  filesScanned: scanned, languages, frameworks: [...seenFrameworks], routes: routes.length, routesNoGuardSeen: unguarded.length,
  routesGuardUnclear: routes.filter(r => /: check$/.test(r.guard || '')).length,
  adminRoutesNoRoleSeen: routes.filter(r => /admin|platform|system/i.test(r.url) && !r.role).length,
  serverActionFiles: actions.length, leads: { high: 0, medium: 0, low: 0 },
  secretsInFiles: secrets.length, secretsInHistory: hist ? hist.length : null, sensitiveFiles: sensitive.length, deletedSensitiveFilesInHistory: oldSensitive ? oldSensitive.length : null,
}
for (const f of findings) summary.leads[f.priority]++
fs.mkdirSync(out, { recursive: true })
if (!fs.existsSync(path.join(out, '.gitignore'))) fs.writeFileSync(path.join(out, '.gitignore'), '*\n')
fs.writeFileSync(path.join(out, 'scan.json'), JSON.stringify({ note: 'Leads, not findings. Verify each one in code.', root, date: new Date().toISOString(), summary, limits, config, sensitive, secrets, history: hist, deletedSensitiveFilesInHistory: oldSensitive, routes, serverActions: actions, findings }, null, 1))

const cap = (a, n, fn) => a.slice(0, n).map(fn).join('\n') + (a.length > n ? `\n- … ${a.length - n} more in scan.json` : '') || '- none'
const hg = new Map()
for (const e of hist || []) {
  const k = `${e.type}|${e.files[0]}`, g = hg.get(k)
  if (g) g.n++
  else hg.set(k, { type: e.type, files: e.files.join(', '), n: 1, introduced: e.introduced, testOnly: e.onlyTestOrDocs })
}
const histGroups = [...hg.values()].sort((a, b) => a.testOnly - b.testOnly || /^(JWT|Hardcoded|Google)/.test(a.type) - /^(JWT|Hardcoded|Google)/.test(b.type))
const groups = new Map()
for (const f of findings) { const k = `${f.priority}|${f.check}|${f.title}`; groups.set(k, [...(groups.get(k) || []), f]) }
const loc = f => `${f.file}:${f.line}${f.detail ? ` \`${f.detail.replace(/`/g, "'")}\`` : ''}`
fs.writeFileSync(path.join(out, 'scan.md'), `# Scan leads (not findings: verify each in code)

${Object.entries(summary).map(([k, v]) => `- ${k}: ${typeof v === 'object' && v ? JSON.stringify(v) : v}`).join('\n')}

## Scan limits
${cap(limits, 20, l => `- ${l}`)}

## Config
\`${JSON.stringify(config)}\`

## Sensitive files
${cap(sensitive, 40, s => `- #${s.check} ${s.file}: ${s.why}`)}

## Secrets in files (values hidden)
${cap([...secrets].sort((a, b) => a.inTestOrDocs - b.inTestOrDocs), 40, s => `- ${s.type}, ${s.length} chars: ${s.file}:${s.line}${s.tracked ? ' (committed)' : ''}`)}

## Secrets in git history (values hidden)
${hist ? cap(histGroups, 40, g => `- ${g.type} × ${g.n}: ${g.files} (since ${g.introduced})${g.testOnly ? ' [test/docs]' : ''}`) : '- not scanned'}

## Sensitive files deleted but still in history
${oldSensitive ? cap(oldSensitive, 40, f => `- ${f}`) : '- not scanned'}

## Routes with no guard seen
${cap(unguarded, 80, r => `- ${r.method} ${r.url} (${r.file}:${r.line})${r.testOrDebug ? ' TEST/DEBUG' : ''}`)}

## Routes where the guard is unclear
${cap(routes.filter(r => /: check$/.test(r.guard || '')), 60, r => `- ${r.method} ${r.url} (${r.file}:${r.line}) ${r.guard}`)}

## Admin-looking routes with a login guard but no role check seen
${cap(routes.filter(r => r.guard && !r.role && /admin|platform|system/i.test(r.url)), 60, r => `- ${r.method} ${r.url} (${r.file}:${r.line}) guard: ${r.guard}`)}

## Code leads
${[...groups].map(([k, a]) => { const [p, c, t] = k.split('|'); return `### ${p} · #${c} · ${t} (${a.length})\n${cap(a, 12, f => `- ${loc(f)}`)}` }).join('\n\n') || '- none'}
`)
console.log(JSON.stringify({ summary, limits, output: [path.join(out, 'scan.md'), path.join(out, 'scan.json')] }, null, 2))
