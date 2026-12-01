# Playbook: rce — OS command & code injection

**Pre-scan rules:** `cmdi-shell-exec`, `code-eval`, `llm-output-executed` · **CWE:** 78, 88, 94, 95 · **OWASP:** A03
(Unsafe deserialization has its own playbook: `deserialization.md`; SSTI: `ssti.md`.)

## It is RCE when

- **Command injection:** user data reaches a shell (`sh -c`, `cmd /c`, `shell=True`,
  `exec()` in Node, backticks, `system`, `popen`).
- **Argument injection:** no shell, but the attacker controls an argument that the
  program interprets as an option: `git clone <url>` with `--upload-pack=`,
  `curl -o`, `tar --checkpoint-action`, `find -exec`, `ssh -oProxyCommand`,
  `ffmpeg`/`ImageMagick` URL/file handlers, `zip -TT`, `rsync -e`, `sendmail -X`.
- **Code injection:** data evaluated by the runtime: `eval`, `exec`, `Function`,
  `vm`, `setTimeout(string)`, Python `compile`, `__import__`/`importlib` with input,
  Ruby `send`/`public_send`/`constantize`/`instance_eval`, PHP `assert`,
  `create_function`, `preg_replace /e`, `include` of uploaded files, Java
  `ScriptEngine`, SpEL/OGNL/MVEL/EL expressions, Groovy shell.
- **Dynamic loading:** `require(userPath)`, `import(user)`, `Class.forName(user)`
  + `newInstance`, reflection with user-chosen method names.

## It is not when

- Arguments are passed as an array to the program **and** cannot start with `-`
  (or `--` separates them) **and** the program itself does not interpret them as code.
- `eval` operates only on hard-coded strings or build-time config.
- `ast.literal_eval`, `JSON.parse`, `json.loads` (data only).

## Stack reference

| Stack | ✗ | ✓ |
|---|---|---|
| Python | `os.system("ping " + h)`, `subprocess.run(cmd, shell=True)`, `eval(expr)` | `subprocess.run(["ping","-c","1","--",h])`, a parser/allow-list instead of eval |
| Node | `exec(`convert ${f}`)`, `execSync("git " + args)`, `spawn(cmd, {shell:true})`, `new Function(body)` | `execFile("convert", [f])`, `spawn("git", ["--", arg])` |
| PHP | `system("ping ".$h)`, `` `ls $dir` ``, `eval($code)` | `escapeshellarg` on every argument, avoid shell entirely |
| Ruby | `` `ls #{d}` ``, `system("ls #{d}")`, `%x{}`, `Open3.capture2("cmd #{x}")`, `obj.send(params[:m])` | `system("ls", d)`, allow-list of methods |
| Java | `Runtime.exec("sh -c " + x)`, `new ProcessBuilder("bash","-c",x)`, SpEL `parser.parseExpression(x)` | `ProcessBuilder(List.of("ls", x))`, `SimpleEvaluationContext` |
| Go | `exec.Command("sh","-c", x)` | `exec.Command("ls", "--", x)` |
| C# | `Process.Start("cmd.exe", "/c " + x)` | `ProcessStartInfo` with `ArgumentList` |

## Recon

Pre-scan hotspots first; then grep for the sinks above plus wrappers like
`runCommand(`, `shell(`, `execAsync`, `util.promisify(exec)`, `sh(`, `Shell.run`.
Also inspect: image/video/PDF processing, git operations, backups/exports, "ping/
traceroute/whois/DNS lookup" diagnostics, plugin systems, formula/rule engines,
admin "run script" features, and any place model output is executed.

**Gate:** no candidates → empty file, stop.

## Verify

- Trace each interpolated part to a source. Partial control is enough (a filename,
  a branch name, a URL, an email address, a header).
- Quoting: `"${x}"` inside a shell string is **not** safe (`$(...)`, backticks,
  `";`). `shlex.quote`/`escapeshellarg` are fine if applied to every part.
- For argument injection, check whether the value may begin with `-` and whether
  the program supports dangerous options.

## Dynamic test

Time-based and benign: `;sleep 5`, `$(sleep 5)`, `|| ping -c 5 127.0.0.1`; for
code injection `1+1` → `2`, `__import__('time').sleep(5)`.

## Severity

Unauthenticated → critical. Authenticated → critical/high (RCE is rarely below high).
Admin-only "feature" that is RCE by design → medium with a note.
