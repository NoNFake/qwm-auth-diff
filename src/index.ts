import { Effect, Schema } from "effect"
import { define } from "@opencode/plugin/effect/plugin"
import { runAuthDiff } from "./logic.js"

const DESCRIPTION =
  'When testing authenticated endpoints, authorization boundaries, or potential IDOR/privilege escalation, use auth_diff with two saved session names (e.g. "admin" vs "user", or "user" vs "anon") instead of running separate manual curl calls. Inspect status, body length, and JSON/text diff.'

const Input = Schema.Struct({
  url: Schema.String.annotate({
    description: "Absolute URL, or a path resolved against each session's baseUrl",
  }),
  method: Schema.optional(Schema.Literals(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])).annotate({
    description: "HTTP method (default GET)",
  }),
  body: Schema.optional(Schema.String).annotate({ description: "Request body sent to both sessions" }),
  headers: Schema.optional(Schema.Record(Schema.String, Schema.String)).annotate({
    description: "Extra request headers applied to both requests",
  }),
  sessionA: Schema.String.annotate({ description: "Saved session name for the reference identity, e.g. 'admin'" }),
  sessionB: Schema.String.annotate({
    description: "Saved session name to test, e.g. 'user'; use 'anon' to send the request without authentication",
  }),
  proxy: Schema.optional(Schema.String).annotate({
    description: "Override the proxy from pentest.proxy, e.g. http://127.0.0.1:8089 for Burp",
  }),
})

const HOOK =
  'When testing authenticated endpoints, authorization boundaries, or suspected IDOR/privilege escalation, call auth_diff with two saved session names (e.g. "admin" vs "user", or "user" vs "anon") before hand-rolling separate curl requests. It sends the same request as both sessions and reports status, body length and a JSON/text diff. LIKELY_BYPASS is a lead: verify it manually before reporting.'

export default define({
  id: "fuckcode.auth-diff",
  effect: (ctx) =>
    Effect.gen(function* () {
      yield* ctx.session.hook("context", (event) =>
        Effect.sync(() => {
          if (event.tools["auth_diff"]) event.system.push({ type: "text", text: HOOK })
        }),
      )
      yield* ctx.tool.transform((editor) =>
        editor.add({
          name: "auth_diff",
          options: { codemode: false },
          description: DESCRIPTION,
          input: Input,
          output: Schema.String,
          execute: (input) =>
            Effect.promise(() => runAuthDiff(input, { directory: ctx.location.directory })).pipe(
              Effect.map((result) => ({
                output: result.output,
                content: result.output,
                metadata: { ...result.metadata, title: result.title },
              })),
            ),
        }),
      )
    }),
})
