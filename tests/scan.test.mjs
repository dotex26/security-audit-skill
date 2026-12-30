import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const scanner = path.join(here, '..', 'scripts', 'scan.mjs')
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'scan-test-'))

function scan(root, ...args) {
  const out = tmp()
  const r = spawnSync(process.execPath, [scanner, root, '--out', out, ...args], { encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  const raw = fs.readFileSync(path.join(out, 'scan.json'), 'utf8')
  return { ...JSON.parse(raw), raw: raw + fs.readFileSync(path.join(out, 'scan.md'), 'utf8') + r.stdout }
}
const samples = scan(path.join(here, 'samples'))
const guardOf = (framework, url) => {
  const r = samples.routes.find(r => r.framework === framework && r.url === url)
  assert.ok(r, `${framework} ${url} not found`)
  return r.guard
}
const has = (s, check, file) => s.findings.some(f => f.check === check && f.file === file)

test('recognises routes in each framework', () => {
  for (const f of ['Flask/FastAPI', 'Django', 'Plain PHP', 'Laravel', 'Spring', 'ASP.NET', 'NestJS', 'Go', 'Rails'])
    assert.ok(samples.summary.frameworks.includes(f), f)
})

test("never credits an open route with the next route's guard", () => {
  for (const [f, url] of [['ASP.NET', 'open'], ['Spring', '/open'], ['NestJS', 'open'], ['Flask/FastAPI', '/open/{id}'], ['Laravel', '/admin/users']])
    assert.match(guardOf(f, url), /check$/, `${f} ${url}`)
  assert.equal(guardOf('Go', '/open'), null)
})

test('sees the guard on protected routes', () => {
  for (const [f, url] of [['ASP.NET', 'safe'], ['Spring', '/x/{id}'], ['NestJS', 'safe'], ['Flask/FastAPI', '/safe'], ['Laravel', '/orders']])
    assert.doesNotMatch(guardOf(f, url) ?? 'check', /check$/, `${f} ${url}`)
})

test('finds SQL injection leads in each language', () => {
  for (const f of ['cs/C.cs', 'go/main.go', 'java/A.java', 'php/old.php', 'py/main.py', 'rb/u.rb']) assert.ok(has(samples, 10, f), f)
})

test('Flask guard above the route line counts as no guard', () => {
  const s = scan(path.join(here, '..', 'evals', 'audit-flask-clinic', 'files'))
  assert.equal(s.routes.find(r => r.url === '/patients/export').guard, null)
  assert.ok(has(s, 1, 'app.py'))
})

test('Next.js: finds the odd handler out and the open route', () => {
  const s = scan(path.join(here, '..', 'evals', 'audit-order-app', 'files'))
  assert.ok(has(s, 28, 'app/api/orders/[id]/route.ts'))
  assert.equal(s.routes.find(r => r.url === '/api/files').guard, null)
})

test('finds a deleted secret in git history without revealing it', () => {
  const repo = tmp(), value = ['Zq8', 'mW4t', 'Rb1Y'].join('')
  const git = (...a) => {
    const r = spawnSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@example.com', ...a], { encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
  }
  git('init', '-q')
  fs.writeFileSync(path.join(repo, 'db.js'), `connect({ password: '${value}' })\n`)
  git('add', '-A'); git('commit', '-qm', 'one')
  fs.writeFileSync(path.join(repo, 'db.js'), 'connect({ password: process.env.DB_PASS })\n')
  git('add', '-A'); git('commit', '-qm', 'two')
  const s = scan(repo, '--history')
  assert.equal(s.secrets.length, 0)
  assert.equal(s.history.length, 1)
  assert.deepEqual(s.history[0].files, ['db.js'])
  assert.ok(!s.raw.includes(value), 'secret value leaked into output')
})
