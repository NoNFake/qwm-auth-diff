import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import crypto from "node:crypto"
import { Database } from "bun:sqlite"

const REQUEST_TIMEOUT = 30_000
const BODY_LIMIT = 200_000
const USER_AGENT =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
const CONFIG_NAMES = ["fuckcode.jsonc", "fuckcode.json", "opencode.jsonc", "opencode.json"]

export interface Scope {
  readonly domains: readonly string[]
  readonly cidrs: readonly string[]
  readonly ports?: readonly number[]
}

export interface PentestConfig {
  readonly enabled: boolean
  readonly scope: Scope
  readonly proxy?: string
  readonly evidenceDir: string
}

export interface Session {
  readonly name: string
  readonly baseUrl?: string
  readonly headers?: Record<string, string>
  readonly cookies?: string
}

export interface Probe {
  readonly status: number
  readonly body: string
  readonly length: number
  readonly headers: Record<string, string>
  readonly elapsed: number
  readonly error?: string
  readonly finalUrl?: string
}

export type Verdict = "LIKELY_BYPASS" | "BLOCKED" | "DIFF" | "ERROR"

export interface Comparison {
  readonly verdict: Verdict
  readonly similarity: number
  readonly differences: readonly string[]
}

export interface AuthDiffParams {
  readonly url: string
  readonly method?: string
  readonly body?: string
  readonly headers?: Record<string, string>
  readonly sessionA: string
  readonly sessionB: string
  readonly proxy?: string
}

export interface AuthDiffResult {
  readonly title: string
  readonly metadata: Record<string, unknown>
  readonly output: string
}

/* ------------------------------------------------------------------ JSONC */

/** Parse the JSONC used by fuckcode.jsonc: comments and trailing commas allowed. */
export function parseJsonc(text: string): unknown {
  // Pass 1: drop comments, keep strings intact.
  let uncommented = ""
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    const next = text[i + 1]
    if (c === '"') {
      let j = i + 1
      for (; j < text.length; j++) {
        if (text[j] === "\\") j++
        else if (text[j] === '"') break
      }
      uncommented += text.slice(i, j + 1)
      i = j
    } else if (c === "/" && next === "/") {
      while (i < text.length && text[i] !== "\n") i++
      uncommented += "\n"
    } else if (c === "/" && next === "*") {
      i += 2
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) i++
      i++
    } else {
      uncommented += c
    }
  }

  // Pass 2: drop trailing commas, again without touching string contents.
  let out = ""
  for (let i = 0; i < uncommented.length; i++) {
    const c = uncommented[i]
    if (c === '"') {
      let j = i + 1
      for (; j < uncommented.length; j++) {
        if (uncommented[j] === "\\") j++
        else if (uncommented[j] === '"') break
      }
      out += uncommented.slice(i, j + 1)
      i = j
    } else if (c === ",") {
      let j = i + 1
      while (j < uncommented.length && /\s/.test(uncommented[j])) j++
      if (uncommented[j] !== "}" && uncommented[j] !== "]") out += c
    } else {
      out += c
    }
  }

  return JSON.parse(out)
}

/* ----------------------------------------------------------------- config */

const isIp = (value: string) => /^(\d{1,3}\.){3}\d{1,3}$/.test(value)

function validCidr(value: string): boolean {
  const match = value.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/)
  if (!match) return false
  const octets = [match[1], match[2], match[3], match[4]].map(Number)
  const prefix = Number(match[5])
  return octets.every((o) => o <= 255) && prefix >= 1 && prefix <= 32
}

function validDomain(value: string): boolean {
  const host = value.replace(/^\*\./, "")
  return host.length > 0 && host.length <= 253 && !host.includes("://") && !host.includes("/") && !host.includes(" ")
}

function parseScope(raw: unknown): Scope {
  if (!raw || typeof raw !== "object") return { domains: [], cidrs: [] }
  const value = raw as Record<string, unknown>
  const domains = (Array.isArray(value.domains) ? value.domains : [])
    .filter((d): d is string => typeof d === "string")
    .map((d) => d.trim().toLowerCase())
    .filter(validDomain)
  const cidrs = (Array.isArray(value.cidrs) ? value.cidrs : [])
    .filter((c): c is string => typeof c === "string")
    .map((c) => c.trim())
    .filter(validCidr)
  const ports = Array.isArray(value.ports)
    ? value.ports.filter((p): p is number => Number.isInteger(p) && p > 0 && p <= 65535)
    : undefined
  return { domains, cidrs, ...(ports && ports.length ? { ports } : {}) }
}

function configDirs(directory: string): string[] {
  const configDir =
    process.env.OPENCODE_CONFIG_DIR ??
    path.join(process.env.XDG_CONFIG_HOME ?? path.join(os.homedir(), ".config"), "fuckcode")
  const dirs: string[] = []
  let current = path.resolve(directory)
  for (;;) {
    dirs.push(current)
    const parent = path.dirname(current)
    if (parent === current) break
    current = parent
  }
  return [configDir, ...dirs.reverse()]
}

/** Resolved pentest settings: global config first, project files override key by key. */
export function readPentestConfig(directory: string): PentestConfig {
  let enabled = false
  let scope: Scope = { domains: [], cidrs: [] }
  let proxy: string | undefined
  let evidenceDir = path.join(process.env.OPENCODE_TEST_HOME ?? os.homedir(), ".fuckcode", "pentest-evidence")

  for (const dir of configDirs(directory)) {
    for (const name of CONFIG_NAMES) {
      const file = path.join(dir, name)
      let document: unknown
      try {
        if (!fs.existsSync(file)) continue
        document = parseJsonc(fs.readFileSync(file, "utf-8"))
      } catch {
        continue
      }
      if (!document || typeof document !== "object") continue
      const pentest = (document as Record<string, unknown>).pentest
      if (!pentest || typeof pentest !== "object") continue
      const p = pentest as Record<string, unknown>
      if (typeof p.enabled === "boolean") enabled = p.enabled
      if (p.scope !== undefined) scope = parseScope(p.scope)
      if (typeof p.proxy === "string") proxy = p.proxy.trim() || undefined
      if (typeof p.evidenceDir === "string" && p.evidenceDir.trim()) evidenceDir = p.evidenceDir.trim()
    }
  }

  return { enabled, scope, proxy, evidenceDir }
}

export function ipInCidr(ip: string, cidr: string): boolean {
  const match = cidr.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/)
  if (!match) return false
  const toInt = (a: number, b: number, c: number, d: number) =>
    (((a << 24) | (b << 16) | (c << 8) | d) >>> 0)
  const parts = ip.split(".").map(Number)
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) return false
  const prefix = Number(match[5])
  const mask = prefix === 32 ? 0xffffffff : (~((1 << (32 - prefix)) - 1) >>> 0)
  return (toInt(parts[0], parts[1], parts[2], parts[3]) & mask) === (toInt(Number(match[1]), Number(match[2]), Number(match[3]), Number(match[4])) & mask)
}

export function checkScope(scope: Scope, url: URL): { allowed: boolean; reason: string } {
  const port = url.port ? Number(url.port) : url.protocol === "https:" ? 443 : 80
  if (scope.ports && scope.ports.length > 0 && !scope.ports.includes(port)) {
    return { allowed: false, reason: `port ${port} is not in scope` }
  }
  const host = url.hostname.toLowerCase().replace(/\.$/, "")
  if (isIp(host)) {
    return scope.cidrs.some((cidr) => ipInCidr(host, cidr))
      ? { allowed: true, reason: "matched scoped cidr" }
      : { allowed: false, reason: `ip ${host} is not in any scoped cidr` }
  }
  const matched = scope.domains.some((domain) => {
    const base = domain.replace(/^\*\./, "")
    return host === base || host.endsWith("." + base)
  })
  return matched
    ? { allowed: true, reason: "matched scoped domain" }
    : { allowed: false, reason: `host ${host} is not in scoped domains` }
}

export function redactProxy(proxy: string | undefined): string | undefined {
  if (!proxy) return undefined
  try {
    const parsed = new URL(proxy)
    return `${parsed.protocol}//${parsed.host}`
  } catch {
    return "[invalid proxy]"
  }
}

/* ---------------------------------------------------------------- sessions */

function sessionDb(evidenceDir: string): Database | undefined {
  const file = path.join(evidenceDir, "evidence.db")
  if (!fs.existsSync(file)) return undefined
  try {
    return new Database(file, { readonly: true })
  } catch {
    return undefined
  }
}

export function readSession(evidenceDir: string, name: string): Session | undefined {
  const db = sessionDb(evidenceDir)
  if (!db) return undefined
  try {
    const row = db.query("SELECT value FROM pentest_state WHERE key = ?").get(`session:${name}`) as {
      value: string
    } | null
    if (!row) return undefined
    return JSON.parse(row.value) as Session
  } catch {
    return undefined
  } finally {
    db.close()
  }
}

export function sessionNames(evidenceDir: string): string[] {
  const db = sessionDb(evidenceDir)
  if (!db) return []
  try {
    const rows = db.query("SELECT key FROM pentest_state WHERE key LIKE 'session:%'").all() as Array<{ key: string }>
    return rows
      .map((row) => row.key.slice("session:".length))
      .filter((name) => name !== "active")
      .sort()
  } catch {
    return []
  } finally {
    db.close()
  }
}

/* ------------------------------------------------------------------ fetch */

function resolveUrl(url: string, session: Session | undefined): string | undefined {
  if (/^https?:\/\//i.test(url)) return url
  if (!session?.baseUrl) return undefined
  try {
    return new URL(url, session.baseUrl).href
  } catch {
    return undefined
  }
}

function hasHeader(headers: Record<string, string>, name: string): boolean {
  const target = name.toLowerCase()
  return Object.keys(headers).some((key) => key.toLowerCase() === target)
}

const CREDENTIAL_HEADERS = new Set(["cookie", "authorization", "proxy-authorization", "x-api-key"])

function requestHeaders(
  session: Session | undefined,
  extra: Record<string, string> | undefined,
  body: string | undefined,
  sameHost: boolean,
): Record<string, string> {
  const headers: Record<string, string> = {
    "User-Agent": USER_AGENT,
    ...(sameHost ? (session?.headers ?? {}) : {}),
    ...(extra ?? {}),
  }
  if (!sameHost) {
    for (const key of Object.keys(headers)) {
      if (CREDENTIAL_HEADERS.has(key.toLowerCase())) delete headers[key]
    }
  }
  if (sameHost && session?.cookies && !hasHeader(headers, "cookie")) headers["Cookie"] = session.cookies
  if (body !== undefined && !hasHeader(headers, "content-type")) {
    const trimmed = body.trimStart()
    headers["Content-Type"] =
      trimmed.startsWith("{") || trimmed.startsWith("[") ? "application/json" : "application/x-www-form-urlencoded"
  }
  return headers
}

const REDIRECT_CODES = new Set([301, 302, 303, 307, 308])
const MAX_REDIRECTS = 5

async function probe(
  url: string,
  method: string,
  body: string | undefined,
  session: Session | undefined,
  headers: Record<string, string> | undefined,
  proxy: string | undefined,
  scope: Scope,
): Promise<Probe> {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT)
  const started = Date.now()
  let target = url
  let currentMethod = method
  let currentBody = body
  const sessionHost = new URL(url).hostname
  try {
    for (let hop = 0; ; hop += 1) {
      const sameHost = new URL(target).hostname === sessionHost
      const response = await fetch(target, {
        method: currentMethod,
        headers: requestHeaders(session, headers, currentBody, sameHost),
        ...(currentMethod === "GET" || currentMethod === "HEAD" ? {} : { body: currentBody }),
        redirect: "manual",
        signal: controller.signal,
        ...(proxy ? { proxy, tls: { rejectUnauthorized: false } } : {}),
      } as RequestInit)
      const responseHeaders: Record<string, string> = {}
      response.headers.forEach((value, key) => {
        responseHeaders[key.toLowerCase()] = value
      })
      const location = response.headers.get("location")
      if (!REDIRECT_CODES.has(response.status) || !location) {
        const text = await response.text()
        return {
          status: response.status,
          body: text.slice(0, BODY_LIMIT),
          length: Buffer.byteLength(text, "utf-8"),
          headers: responseHeaders,
          elapsed: Date.now() - started,
          ...(target !== url ? { finalUrl: target } : {}),
        }
      }
      let next: URL
      try {
        next = new URL(location, target)
      } catch {
        return {
          status: 0,
          body: "",
          length: 0,
          headers: responseHeaders,
          elapsed: Date.now() - started,
          error: `invalid redirect location: ${truncate(location, 200)}`,
        }
      }
      const check = checkScope(scope, next)
      if (!check.allowed) {
        return {
          status: 0,
          body: "",
          length: 0,
          headers: responseHeaders,
          elapsed: Date.now() - started,
          error: `redirect to ${next.href} blocked by pentest scope: ${check.reason}`,
        }
      }
      if (hop >= MAX_REDIRECTS) {
        return {
          status: 0,
          body: "",
          length: 0,
          headers: responseHeaders,
          elapsed: Date.now() - started,
          error: `too many redirects (limit ${MAX_REDIRECTS})`,
        }
      }
      if (
        response.status === 303 ||
        ((response.status === 301 || response.status === 302) && currentMethod !== "GET" && currentMethod !== "HEAD")
      ) {
        currentMethod = "GET"
        currentBody = undefined
      }
      await response.body?.cancel()
      target = next.href
    }
  } catch (error) {
    return {
      status: 0,
      body: "",
      length: 0,
      headers: {},
      elapsed: Date.now() - started,
      error: error instanceof Error ? error.message : String(error),
    }
  } finally {
    clearTimeout(timer)
  }
}

/* ------------------------------------------------------------- comparison */

function parseJsonBody(body: string): unknown {
  const trimmed = body.trim()
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return undefined
  try {
    return JSON.parse(trimmed)
  } catch {
    return undefined
  }
}

function flatten(value: unknown, out = new Map<string, string>(), prefix = "", depth = 0): Map<string, string> {
  if (depth <= 4) {
    if (Array.isArray(value)) {
      for (let i = 0; i < Math.min(value.length, 20); i++) flatten(value[i], out, `${prefix}[${i}]`, depth + 1)
      return out
    }
    if (value && typeof value === "object") {
      for (const [key, child] of Object.entries(value)) flatten(child, out, prefix ? `${prefix}.${key}` : key, depth + 1)
      return out
    }
  }
  out.set(prefix, JSON.stringify(value))
  return out
}

function jsonSimilarity(a: unknown, b: unknown): number {
  const left = flatten(a)
  const right = flatten(b)
  const keys = new Set([...left.keys(), ...right.keys()])
  if (keys.size === 0) return 1
  let same = 0
  for (const key of keys) if (left.get(key) === right.get(key)) same++
  return same / keys.size
}

/** 0..1 heuristic: identical JSON leaves, or text line overlap, or length ratio. */
export function bodySimilarity(a: string, b: string): number {
  if (a === b) return 1
  if (!a.length || !b.length) return 0
  const jsonA = parseJsonBody(a)
  const jsonB = parseJsonBody(b)
  if (jsonA !== undefined && jsonB !== undefined) return jsonSimilarity(jsonA, jsonB)
  const ratio = Math.min(a.length, b.length) / Math.max(a.length, b.length)
  const linesA = new Set(a.split("\n").map((line) => line.trim()).filter(Boolean))
  const linesB = new Set(b.split("\n").map((line) => line.trim()).filter(Boolean))
  let shared = 0
  for (const line of linesA) if (linesB.has(line)) shared++
  const union = linesA.size + linesB.size - shared
  const overlap = union === 0 ? 0 : shared / union
  return Math.max(ratio, overlap)
}

const truncate = (value: string, limit = 120) => (value.length > limit ? value.slice(0, limit) + "…" : value)

export function bodyDifferences(a: string, b: string): string[] {
  if (a === b) return []
  const jsonA = parseJsonBody(a)
  const jsonB = parseJsonBody(b)
  if (jsonA !== undefined && jsonB !== undefined) {
    const left = flatten(jsonA)
    const right = flatten(jsonB)
    const lines: string[] = []
    for (const key of left.keys()) if (!right.has(key)) lines.push(`only in A: ${key} = ${truncate(left.get(key) ?? "")}`)
    for (const key of right.keys()) if (!left.has(key)) lines.push(`only in B: ${key} = ${truncate(right.get(key) ?? "")}`)
    for (const key of left.keys()) {
      const value = right.get(key)
      if (value !== undefined && value !== left.get(key)) {
        lines.push(`${key}: A ${truncate(left.get(key) ?? "")} -> B ${truncate(value)}`)
      }
    }
    return lines.slice(0, 10)
  }

  const linesA = a.split("\n")
  const linesB = b.split("\n")
  const setA = new Set(linesA)
  const setB = new Set(linesB)
  const lines: string[] = []
  const firstMismatch = linesA.findIndex((line, index) => line !== linesB[index])
  if (firstMismatch >= 0) {
    lines.push(`first differing line: ${firstMismatch + 1}`)
    if (linesA[firstMismatch] !== undefined) lines.push(`A: ${truncate(linesA[firstMismatch])}`)
    if (linesB[firstMismatch] !== undefined) lines.push(`B: ${truncate(linesB[firstMismatch])}`)
  }
  for (const line of setA) {
    if (!setB.has(line) && line.trim()) lines.push(`only in A: ${truncate(line)}`)
  }
  for (const line of setB) {
    if (!setA.has(line) && line.trim()) lines.push(`only in B: ${truncate(line)}`)
  }
  return lines.slice(0, 10)
}

export function compareResponses(a: Probe, b: Probe): Comparison {
  if (a.status === 0 || b.status === 0) {
    return {
      verdict: "ERROR",
      similarity: 0,
      differences: [a.error ? `A failed: ${a.error}` : "", b.error ? `B failed: ${b.error}` : ""].filter(Boolean),
    }
  }
  const ok = (probe: Probe) => probe.status >= 200 && probe.status < 300
  const similarity = bodySimilarity(a.body, b.body)
  const differences = bodyDifferences(a.body, b.body)
  // shortcut: 0.85 similarity flags identical 2xx pages such as SPA shells; the verdict is a lead and the caller is told to verify.
  if (ok(a) && ok(b) && similarity >= 0.85) return { verdict: "LIKELY_BYPASS", similarity, differences }
  if (ok(a) && (b.status === 401 || b.status === 403)) return { verdict: "BLOCKED", similarity, differences }
  return { verdict: "DIFF", similarity, differences }
}

/* ---------------------------------------------------------------- evidence */

const SENSITIVE_HEADERS = new Set(["cookie", "set-cookie", "authorization", "proxy-authorization", "x-api-key"])

function visibleHeaders(headers: Record<string, string>): string {
  return Object.entries(headers)
    .map(([key, value]) => `${key}: ${SENSITIVE_HEADERS.has(key.toLowerCase()) ? "[redacted]" : truncate(value, 200)}`)
    .join("\n")
}

function rawLog(
  method: string,
  urlA: string,
  urlB: string,
  a: Probe,
  b: Probe,
  comparison: Comparison,
): string {
  const part = (label: string, url: string, probe: Probe) => [
    `== ${label} ${method} ${url} ==`,
    `status: ${probe.status}`,
    `length: ${probe.length}`,
    `elapsed_ms: ${probe.elapsed}`,
    probe.error ? `error: ${probe.error}` : "",
    `--- response headers ---`,
    visibleHeaders(probe.headers),
    `--- body ---`,
    probe.body.slice(0, 16_384),
  ].filter(Boolean).join("\n")
  return [
    part("A", urlA, a),
    part("B", urlB, b),
    `== comparison ==`,
    `verdict: ${comparison.verdict}`,
    `similarity: ${comparison.similarity.toFixed(3)}`,
    ...comparison.differences.map((line) => `- ${line}`),
  ].join("\n\n")
}

export interface Observation {
  readonly id?: string
  readonly description: string
  readonly host: string
  readonly port: number
  readonly data: Record<string, unknown>
}

function recordObservation(evidenceDir: string, command: string, raw: string, finding: Observation): string | undefined {
  const id = crypto.randomBytes(32).toString("hex")
  const rawPath = path.join(evidenceDir, id + ".log")
  try {
    fs.mkdirSync(evidenceDir, { recursive: true })
    fs.writeFileSync(rawPath, raw, "utf-8")
    const db = new Database(path.join(evidenceDir, "evidence.db"))
    try {
      db.run("PRAGMA busy_timeout = 5000")
      const insert = db.transaction(() => {
        db.run(
          "INSERT INTO audit_log (id, tool_name, command, summary, raw_path, size, created_at, trace_id, scope) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
          [id, "auth_diff", command, finding.description, rawPath, Buffer.byteLength(raw, "utf-8"), Date.now(), null, null],
        )
        db.run(
          "INSERT INTO findings (id, audit_log_id, category, severity, description, evidence_ref, created_at, host, port, protocol, service, data, confidence, cwe, cvss_score, cvss_vector) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
          [
            crypto.randomBytes(32).toString("hex"),
            id,
            "vulnerability",
            "medium",
            finding.description,
            null,
            Date.now(),
            finding.host,
            finding.port,
            "tcp",
            "http",
            JSON.stringify({ ...finding.data, evidence_id: id }),
            "tentative",
            "CWE-639",
            null,
            null,
          ],
        )
        try {
          db.run(
            "INSERT INTO evidence_fts (rowid, command, summary, raw_content) SELECT rowid, tool_name || ' ' || command, summary, ? FROM audit_log WHERE id = ?",
            [raw.slice(0, 65_536), id],
          )
        } catch {}
      })
      insert()
    } finally {
      db.close()
    }
    return id
  } catch {
    try {
      fs.rmSync(rawPath, { force: true })
    } catch {}
    return undefined
  }
}

/* -------------------------------------------------------------------- tool */

function failure(title: string, output: string): AuthDiffResult {
  return { title, metadata: {}, output }
}

export async function runAuthDiff(params: AuthDiffParams, ctx: { directory: string }): Promise<AuthDiffResult> {
  const config = readPentestConfig(ctx.directory)
  if (!config.enabled) {
    return failure(
      "auth_diff: pentest disabled",
      "auth_diff is disabled: set pentest.enabled to true in fuckcode.jsonc before testing access control.",
    )
  }

  const sessionA = params.sessionA === "anon" ? undefined : readSession(config.evidenceDir, params.sessionA)
  const sessionB = params.sessionB === "anon" ? undefined : readSession(config.evidenceDir, params.sessionB)
  const available = sessionNames(config.evidenceDir)
  const hint = available.length ? `Available sessions: ${available.join(", ")}.` : "No sessions saved."
  if (params.sessionA !== "anon" && !sessionA) {
    return failure("auth_diff: session not found", `Session '${params.sessionA}' not found. ${hint}`)
  }
  if (params.sessionB !== "anon" && !sessionB) {
    return failure("auth_diff: session not found", `Session '${params.sessionB}' not found. ${hint}`)
  }

  const urlA = resolveUrl(params.url, sessionA)
  const urlB = resolveUrl(params.url, sessionB)
  if (!urlA || !urlB) {
    return failure(
      "auth_diff: invalid url",
      "Provide an absolute URL, or a relative path when the session has a baseUrl.",
    )
  }

  const parsedA = (() => {
    try {
      return new URL(urlA)
    } catch {
      return undefined
    }
  })()
  const parsedB = (() => {
    try {
      return new URL(urlB)
    } catch {
      return undefined
    }
  })()
  if (!parsedA || !parsedB) {
    return failure("auth_diff: invalid url", `Not a valid absolute URL: ${!parsedA ? urlA : urlB}`)
  }
  for (const target of [parsedA, parsedB]) {
    const check = checkScope(config.scope, target)
    if (!check.allowed) {
      return failure(
        "auth_diff: scope violation",
        `Blocked by pentest scope: ${check.reason}. Refusing to send requests. Add the target to pentest.scope in fuckcode.jsonc.`,
      )
    }
  }

  const method = (params.method ?? "GET").toUpperCase()
  const proxy = params.proxy ?? config.proxy
  const [responseA, responseB] = await Promise.all([
    probe(urlA, method, params.body, sessionA, params.headers, proxy, config.scope),
    probe(urlB, method, params.body, sessionB, params.headers, proxy, config.scope),
  ])
  const comparison = compareResponses(responseA, responseB)

  const lines = [
    `auth_diff  ${comparison.verdict}`,
    `${method} ${urlA}`,
    ...(urlB !== urlA ? [`B url: ${urlB}`] : []),
    "",
    `A ${params.sessionA.padEnd(12)} ${responseA.status}  ${responseA.length}B  ${responseA.elapsed}ms`,
    `B ${params.sessionB.padEnd(12)} ${responseB.status}  ${responseB.length}B  ${responseB.elapsed}ms`,
    `similarity: ${(comparison.similarity * 100).toFixed(1)}%`,
    `via: ${redactProxy(proxy) ?? "direct"}`,
  ]

  if (responseA.finalUrl) lines.push(`A final: ${responseA.finalUrl}`)
  if (responseB.finalUrl) lines.push(`B final: ${responseB.finalUrl}`)
  if (responseA.error) lines.push(`A error: ${responseA.error}`)
  if (responseB.error) lines.push(`B error: ${responseB.error}`)
  if (comparison.differences.length) {
    lines.push("", "Differences:")
    for (const difference of comparison.differences) lines.push(`  - ${difference}`)
  }

  let evidenceId: string | undefined
  if (comparison.verdict === "LIKELY_BYPASS") {
    const description = `Possible broken access control / IDOR: ${method} ${urlA} returned ${responseA.status} for '${params.sessionA}' and ${responseB.status} for '${params.sessionB}' with ${(comparison.similarity * 100).toFixed(1)}% similar body (${responseA.length}B vs ${responseB.length}B).`
    evidenceId = recordObservation(config.evidenceDir, `auth_diff ${method} ${urlA}`, rawLog(method, urlA, urlB, responseA, responseB, comparison), {
      description,
      host: parsedA.hostname,
      port: parsedA.port ? Number(parsedA.port) : parsedA.protocol === "https:" ? 443 : 80,
      data: {
        url: urlA,
        method,
        session_a: params.sessionA,
        session_b: params.sessionB,
        status_a: responseA.status,
        status_b: responseB.status,
        length_a: responseA.length,
        length_b: responseB.length,
        similarity: Number(comparison.similarity.toFixed(3)),
        differences: comparison.differences,
      },
    })
  }

  lines.push("")
  if (comparison.verdict === "LIKELY_BYPASS") {
    if (responseA.finalUrl && responseA.finalUrl === responseB.finalUrl) {
      lines.push(
        "Note: both sessions ended at the same redirect target; if it is a login or error page, this is not a bypass.",
      )
    }
    lines.push(
      "Verdict: LIKELY_BYPASS — session B received a successful response with a body similar to session A.",
      "This is a heuristic lead, not a confirmed finding. Verify manually: does B legitimately own this resource? Try a write/side effect if the endpoint allows it.",
    )
    lines.push(
      evidenceId
        ? `[EVIDENCE: ${evidenceId}] tentative observation recorded (severity medium, confidence tentative).`
        : "[EVIDENCE: not recorded] the evidence database is not writable; the diff above is still valid.",
    )
  } else if (comparison.verdict === "BLOCKED") {
    lines.push(`Verdict: BLOCKED — session B was denied (${responseB.status}); authorization looks enforced here.`)
  } else if (comparison.verdict === "DIFF") {
    lines.push("Verdict: DIFF — responses differ. Compare the fields above before drawing a conclusion.")
  } else {
    lines.push("Verdict: ERROR — at least one request failed; check the URL, session, proxy and network.")
  }

  return {
    title: `auth_diff: ${comparison.verdict}`,
    metadata: {
      verdict: comparison.verdict,
      status_a: responseA.status,
      status_b: responseB.status,
      length_a: responseA.length,
      length_b: responseB.length,
      similarity: Number(comparison.similarity.toFixed(3)),
      ...(evidenceId ? { evidence_id: evidenceId } : {}),
    },
    output: lines.join("\n"),
  }
}
