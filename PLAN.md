src/index.ts используется один и тот же каркас:

define({ id, effect: Effect.fn(...) }) из @opencode/plugin/effect/plugin
ctx.tool.transform((editor) => editor.add({ name, description, input, output, execute }))
ctx.session.hook("context", ...) — короткий системный промпт, когда и как вызывать тул.
Запись находок в ~/.fuckcode/pentest-evidence/evidence.db (таблица findings), чтобы всё сразу появлялось в /findings и report_gen.



auth-diff (IDOR / Broken Access Control)

Промпт:


  

  

When testing authenticated endpoints, authorization boundaries, or potential IDOR/privilege escalation, use auth_diff with two saved session names (e.g. "admin" vs "user", or "user" vs "anon") instead of running separate manual curl calls. Inspect status, body length, and JSON/text diff.


  

Что внутри:


  

  
Параметры: { url: string, method?: string, body?: string, headers?: Record<string, string>, sessionA: string, sessionB: string, proxy?: string }.

  
Чтение двух профилей сессий из SessionStore (того же формата, что уже использует session.ts: cookies, headers, baseUrl). Если sessionB === "anon", идёт запрос без авторизации.

  
Отправка 2 параллельных fetch(url, ...) через pentest.proxy (если задан в fuckcode.jsonc, с tls: { rejectUnauthorized: false } для Burp).

  
Нормализация и сравнение:
  
  

  
сравнивает statusA vs statusB, lengthA vs lengthB, и ключевые поля JSON (если application/json).

  
эвристика вердикта: LIKELY_BYPASS (если sessionB получил 2xx с тем же/похожим телом, что и sessionA), BLOCKED (401/403), DIFF (разные ответы).

  

  
При LIKELY_BYPASS пишет observation в evidence.db (severity: "medium", confidence: "tentative" — чтобы агент проверил руками и подтвердил).

  

Как работает на деле:


  

  
Ты сохраняешь две сессии (admin и userB, либо берёшь куки из Burp).

  
Агент находит endpoint вроде GET /api/invoices/1042 и вызывает auth_diff({ url: ".../1042", sessionA: "admin", sessionB: "userB" }).

  
Оба запроса летят через Burp (HTTP history их сразу показывает).

  
Тула за 1 вызов отвечает: admin: 200 (1,420B) | userB: 200 (1,418B) -> LIKELY_BYPASS + ключевые отличия тела. Агент сразу видит IDOR без лишних 10 шагов.
