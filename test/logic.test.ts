import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { Database } from "bun:sqlite"
import { bodySimilarity, checkScope, compareResponses, parseJsonc, runAuthDiff } from "../src/logic"

const root = fs.mkdtempSync(path.join(os.tmpdir(), "auth-diff-"))
const evidence = path.join(root, "evidence")
const dbFile = path.join(evidence, "evidence.db")

let server: ReturnType<typeof Bun.serve>
let crossHostCookie: string | null | undefined

function connect() {
  const db = new Database(dbFile)
  db.run("PRAGMA busy_timeout = 5000")
  return db
}

function findingCount(): number {
  const db = connect()
  try {
    return (db.query("SELECT COUNT(*) AS n FROM findings").get() as { n: number }).n
  } finally {
    db.close()
  }
}

beforeAll(() => {
  fs.mkdirSync(evidence, { recursive: true })
  server = Bun.serve({
    port: 0,
    hostname: "0.0.0.0",
    fetch(request) {
      const url = new URL(request.url)
      if (url.pathname === "/same") {
        return Response.json({ id: 1042, owner: "alice", total: 99 })
      }
      if (url.pathname === "/blocked") {
        return (request.headers.get("cookie") ?? "").includes("role=admin")
          ? Response.json({ id: 1042, owner: "alice" })
          : new Response("forbidden", { status: 403 })
      }
      if (url.pathname === "/redirect-in") {
        return new Response(null, { status: 302, headers: { location: "/same" } })
      }
      if (url.pathname === "/redirect-out") {
        return new Response(null, { status: 302, headers: { location: `http://localhost:${url.port}/same` } })
      }
      if (url.pathname === "/redirect-cross") {
        return new Response(null, { status: 302, headers: { location: `http://127.0.0.2:${url.port}/cross-target` } })
      }
      if (url.pathname === "/cross-target") {
        crossHostCookie = request.headers.get("cookie")
        return Response.json({ id: 1042, owner: "alice", total: 99 })
      }
      return new Response("not found", { status: 404 })
    },
  })
  const baseUrl = `http://127.0.0.1:${server.port}`
  fs.writeFileSync(
    path.join(root, "fuckcode.jsonc"),
    `{
      // project config for the test
      "pentest": {
        "enabled": true,
        "scope": { "domains": ["127.0.0.1"], "cidrs": ["127.0.0.0/8"] },
        "proxy": "",
        "evidenceDir": ${JSON.stringify(evidence)},
      },
    }`,
  )
  const db = connect()
  db.run("CREATE TABLE pentest_state (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL)")
  db.run(`CREATE TABLE audit_log (
    id TEXT PRIMARY KEY, tool_name TEXT NOT NULL, command TEXT NOT NULL, summary TEXT NOT NULL,
    raw_path TEXT NOT NULL, size INTEGER NOT NULL, created_at INTEGER NOT NULL, trace_id TEXT, scope TEXT
  )`)
  db.run(`CREATE TABLE findings (
    id TEXT PRIMARY KEY, audit_log_id TEXT NOT NULL, category TEXT NOT NULL, severity TEXT NOT NULL,
    description TEXT NOT NULL, evidence_ref TEXT, created_at INTEGER NOT NULL, host TEXT, port INTEGER,
    protocol TEXT, service TEXT, data TEXT, confidence TEXT, cwe TEXT, cvss_score REAL, cvss_vector TEXT
  )`)
  const insert = db.prepare("INSERT INTO pentest_state (key, value, updated_at) VALUES (?, ?, ?)")
  insert.run("session:admin", JSON.stringify({ name: "admin", baseUrl, cookies: "role=admin" }), Date.now())
  insert.run("session:user", JSON.stringify({ name: "user", baseUrl, cookies: "role=user" }), Date.now())
  db.close()
})

afterAll(() => {
  server.stop(true)
  fs.rmSync(root, { recursive: true, force: true })
})

describe("parseJsonc", () => {
  test("strips comments and trailing commas without touching strings", () => {
    const parsed = parseJsonc(`{
      // line comment
      "url": "http://x//y", /* block */
      "pattern": "a,}",
      "items": [1, 2,],
    }`) as Record<string, unknown>
    expect(parsed.url).toBe("http://x//y")
    expect(parsed.pattern).toBe("a,}")
    expect(parsed.items).toEqual([1, 2])
  })
})

describe("checkScope", () => {
  test("allows exact and wildcard domains", () => {
    const scope = { domains: ["example.com", "*.internal.test"], cidrs: [] }
    expect(checkScope(scope, new URL("https://example.com/x")).allowed).toBe(true)
    expect(checkScope(scope, new URL("https://api.internal.test/x")).allowed).toBe(true)
    expect(checkScope(scope, new URL("https://notexample.com/x")).allowed).toBe(false)
  })

  test("allows scoped cidrs and rejects other ips", () => {
    const scope = { domains: [], cidrs: ["10.0.0.0/24"] }
    expect(checkScope(scope, new URL("http://10.0.0.7:8080/x")).allowed).toBe(true)
    expect(checkScope(scope, new URL("http://10.0.1.7/x")).allowed).toBe(false)
  })

  test("empty scope blocks everything", () => {
    expect(checkScope({ domains: [], cidrs: [] }, new URL("https://example.com/")).allowed).toBe(false)
  })
})

describe("compareResponses", () => {
  const probe = (status: number, body: string) => ({
    status,
    body,
    length: Buffer.byteLength(body),
    headers: {},
    elapsed: 1,
  })

  test("identical successful bodies are a likely bypass", () => {
    const result = compareResponses(probe(200, '{"id":1,"owner":"a"}'), probe(200, '{"id":1,"owner":"a"}'))
    expect(result.verdict).toBe("LIKELY_BYPASS")
    expect(result.similarity).toBe(1)
  })

  test("403 for B is blocked", () => {
    expect(compareResponses(probe(200, '{"id":1}'), probe(403, "no")).verdict).toBe("BLOCKED")
  })

  test("different successful bodies are a diff", () => {
    const a = '{"id":1,"owner":"alice"}'
    const b = '{"error":"nope","detail":"totally different content here"}'
    expect(compareResponses(probe(200, a), probe(200, b)).verdict).toBe("DIFF")
  })

  test("text similarity ignores volatile markup but keeps different pages apart", () => {
    expect(bodySimilarity("<h1>Hi</h1><p>same</p>", "<h1>Hi</h1><p>same</p>")).toBe(1)
    expect(bodySimilarity("<h1>Hi</h1>", "<html>completely unrelated</html>")).toBeLessThan(0.85)
  })
})

describe("runAuthDiff", () => {
  test("flags the same response for two roles and records a tentative finding", async () => {
    const before = findingCount()
    const result = await runAuthDiff(
      { url: "/same", sessionA: "admin", sessionB: "user" },
      { directory: root },
    )
    expect(result.metadata.verdict).toBe("LIKELY_BYPASS")
    expect(result.output).toContain("LIKELY_BYPASS")
    expect(findingCount()).toBe(before + 1)
    const db = connect()
    const row = db.query("SELECT severity, confidence, cwe FROM findings ORDER BY created_at DESC LIMIT 1").get() as {
      severity: string
      confidence: string
      cwe: string
    }
    db.close()
    expect(row).toEqual({ severity: "medium", confidence: "tentative", cwe: "CWE-639" })
  })

  test("reports blocked access without adding a finding", async () => {
    const before = findingCount()
    const result = await runAuthDiff(
      { url: "/blocked", sessionA: "admin", sessionB: "user" },
      { directory: root },
    )
    expect(result.metadata.verdict).toBe("BLOCKED")
    expect(findingCount()).toBe(before)
  })

  test("anon can be used as session B", async () => {
    const result = await runAuthDiff(
      { url: `http://127.0.0.1:${server.port}/blocked`, sessionA: "admin", sessionB: "anon" },
      { directory: root },
    )
    expect(result.metadata.verdict).toBe("BLOCKED")
  })

  test("follows an in-scope redirect", async () => {
    const result = await runAuthDiff(
      { url: "/redirect-in", sessionA: "admin", sessionB: "user" },
      { directory: root },
    )
    expect(result.metadata.verdict).toBe("LIKELY_BYPASS")
    expect(result.output).toContain(`A final: http://127.0.0.1:${server.port}/same`)
    expect(result.output).toContain("same redirect target")
  })

  test("does not forward session cookies across hosts on redirect", async () => {
    crossHostCookie = undefined
    const result = await runAuthDiff(
      { url: "/redirect-cross", sessionA: "admin", sessionB: "user" },
      { directory: root },
    )
    expect(result.metadata.verdict).toBe("LIKELY_BYPASS")
    expect(crossHostCookie).toBeNull()
  })

  test("refuses an out-of-scope redirect without following it", async () => {
    const before = findingCount()
    const result = await runAuthDiff(
      { url: "/redirect-out", sessionA: "admin", sessionB: "user" },
      { directory: root },
    )
    expect(result.metadata.verdict).toBe("ERROR")
    expect(result.output).toContain("blocked by pentest scope")
    expect(findingCount()).toBe(before)
  })

  test("refuses targets outside the configured scope", async () => {
    const before = findingCount()
    const result = await runAuthDiff(
      { url: `http://localhost:${server.port}/same`, sessionA: "admin", sessionB: "user" },
      { directory: root },
    )
    expect(result.output).toContain("scope")
    expect(result.metadata.verdict).toBeUndefined()
    expect(findingCount()).toBe(before)
  })

  test("reports missing sessions with the available names", async () => {
    const result = await runAuthDiff(
      { url: "/same", sessionA: "admin", sessionB: "nobody" },
      { directory: root },
    )
    expect(result.output).toContain("admin")
    expect(result.output).toContain("user")
  })
})
