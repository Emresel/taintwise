# Playbook: path-traversal — Path traversal, LFI, zip slip

**Pre-scan rules:** `path-traversal-file-access` · **CWE:** 22, 23, 36, 73, 98 · **OWASP:** A01

## It is path traversal when

Attacker input becomes part of a filesystem path and can escape the intended base
directory via `../`, absolute paths, encoded variants (`%2e%2e%2f`, `..%c0%af`),
Windows separators (`..\`), or symlinks — to **read**, **write**, **delete** or
**include/execute** files. Includes:

- Download/preview/static-file endpoints, template/theme/language loaders.
- PHP `include`/`require` with input (LFI → RCE via log poisoning or uploads).
- **Zip slip:** archive entries named `../../x` written during extraction.
- Write paths: uploads saved with user-chosen names, export/backup destinations.

## It is not when

- The final, canonicalized path is checked to be inside the base directory:
  ✓ Python `Path(base, p).resolve()` + `is_relative_to(base.resolve())`;
  ✓ Node `const f = path.resolve(base, p); if (!f.startsWith(base + path.sep)) deny`;
  ✓ Java `base.resolve(p).normalize().startsWith(base)`;
  ✓ Go `filepath.Rel` / `securejoin`, or Go 1.24 `os.Root`.
- The input is an ID mapped to a server-side filename.
- `secure_filename`/`basename` is applied **and** only a filename (not a path) is needed.

✗ Not sufficient: `path.join` alone, `normalize` alone, `replace("../", "")` once,
checking for `..` before URL-decoding, `startsWith(base)` without a trailing separator
(`/srv/files-secret`), Express `res.sendFile(path)` without `root` option.

## Stack reference

| Stack | ✗ | ✓ |
|---|---|---|
| Flask | `send_file(os.path.join(DIR, name))`, `open(f"uploads/{name}")` | `send_from_directory(DIR, name)` (safe_join) |
| FastAPI | `FileResponse(f"files/{name}")` | resolve + containment check |
| Express | `res.sendFile(__dirname + "/files/" + req.params.f)`, `fs.readFile("./u/" + q)` | `res.sendFile(f, { root: DIR })` |
| PHP | `include("pages/" . $_GET['p'] . ".php")`, `readfile($_GET['f'])` | allow-list of pages; `basename` + check |
| Rails | `send_file Rails.root.join("files", params[:f])` | `ActiveStorage`, containment check |
| Spring | `new File(base, request.getParameter("f"))`, `Paths.get(base, f)` | `normalize().startsWith(base)` |
| Go | `http.ServeFile(w, r, "files/" + name)`, `os.Open(filepath.Join(d, name))` | `http.FileServer(http.Dir(d))`, `os.Root` |
| Archives | `zipfile.extractall` (old Python), `adm-zip.extractAllTo`, `ZipEntry.getName()` used for output path, `tar.extractall()` | validate each entry's resolved path; Python 3.12 `filter="data"` |

## Recon

Grep file APIs (open/read/write/unlink/sendFile/download/include/extract) whose path
contains a variable; list download/attachment/export/template/locale routes;
search archive extraction.

**Gate:** none → empty file, stop.

## Verify

Trace the path component to a source; check decoding order and containment checks;
for writes, determine whether an executable/served location is reachable.

## Dynamic test

`?file=../../../../etc/hostname`, `?file=..%2f..%2fetc%2fhostname`,
`?file=/etc/hostname`; for zip slip, an archive containing `../../tmp/tw-proof`.

## Severity

Arbitrary read of secrets/source → high. Arbitrary write / LFI → critical. Read
limited to non-sensitive dir → medium.
