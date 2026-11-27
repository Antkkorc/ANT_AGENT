---
name: web-dev
description: Build and test websites and web apps (HTML/CSS/JS, Node, APIs) with no build step unless the task asks for one.
when: website, web app, frontend, backend, API, HTML, CSS, JavaScript, React, Node, dashboard, landing page
---

# Web development

## Default stack
- Static page: `index.html` + `styles.css` + `app.js` in `workspace/scripts/<project>/`.
- Small server: Node `http`/`express` or Python `http.server`/`Flask` (pip-install).
- React/Vite only when the task names it; otherwise a no-build page is easier to verify.

## Build then verify
1. Write the files with `write_file` (one file per call; `append_file` for long ones).
2. Static page: open it with `browser_navigate({"url": "file:///C:/.../index.html"})`
   and read it with `browser_get_text`. Check the console with `browser_js`
   (`return document.title`) or a screenshot.
3. Server: start it with `python_run`/`powershell` only if it can run in the
   background; otherwise add a `--once` mode that serves one request and exits,
   or test the handler function directly with a unit test.
4. Node: `run_script({"path": "scripts/app.js"})`; install deps with
   `powershell({"script": "npm install"})` (or `python_run` + subprocess).
5. A page is "done" when the rendered text/screenshot shows the expected content,
   not when the HTML file exists.

## HTML/CSS basics that prevent broken pages
```html
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Page</title>
  <link rel="stylesheet" href="styles.css">
</head>
<body>
  <main class="wrap"><h1>Hello</h1></main>
  <script src="app.js"></script>
</body>
</html>
```
- Flex/grid for layout; avoid fixed pixel widths on mobile.
- Escape user text (`textContent`, not `innerHTML`) to prevent XSS.
- Never put API keys in frontend code.

## JavaScript / Node
- `fetch` with `await` and a timeout (`AbortController`).
- JSON: `JSON.parse` in `try/catch`; check `response.ok`.
- Node ESM: `"type": "module"` or `.mjs`; CommonJS: `require`.
- Server template:
```js
import http from "node:http";
const server = http.createServer((req, res) => {
  res.writeHead(200, {"content-type": "application/json"});
  res.end(JSON.stringify({ok: true, path: req.url}));
});
server.listen(3000, () => console.log("http://localhost:3000"));
```
Long-running servers block the agent tool; add a `--once`/health-check mode or
test the handler directly.

## API work
- Check the docs first (`web_fetch`) for auth header names and JSON shape.
- Send one real request and print the status + first 500 chars of the body.
- Handle non-2xx explicitly and report the body, not just "failed".
- Rate limits: backoff with a cap; no infinite retry loop.

## Common browser failures
| symptom | check |
|---|---|
| blank page | JS error — `browser_js` returns nothing? check console/screenshot |
| styles missing | wrong `href`, or file not saved in the same folder |
| fetch fails | CORS, wrong port, or server not running |
| form does nothing | missing `addEventListener`, or `preventDefault` not called |
| layout broken | missing viewport meta, fixed widths |
