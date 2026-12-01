# Playbook: files

**Hotspot categories:** `path-traversal`, `upload`, `xxe` · **CWEs:** 22, 23, 73, 434, 611, 776

Attacker influence over which file is read/written, what gets stored, or how
XML/archives are parsed.

## Path traversal

Sinks: `open`, `fs.*`, `send_file`, `res.sendFile`, `res.download`, `File`,
`Paths.get`, `include/require` (PHP LFI), `os.Open`, `ServeFile`, static file
middleware with custom roots, archive extraction (`zipfile`, `tarfile`, `adm-zip`,
`unzipper`) — zip slip via `../` entry names.

Neutralizers: resolve to an absolute canonical path (`realpath`, `path.resolve`,
`Path.resolve().is_relative_to(base)`, `filepath.Clean` + prefix check with a
trailing separator) **after** joining; ID → filename maps; `secure_filename`
(name only, not a directory check). `path.join(base, input)` alone is **not** safe;
`path.normalize` alone is not safe; stripping `../` once is not safe (`....//`).

## File upload

Check each upload handler for: client-controlled filename/extension used on disk;
storage under the web root or a static route; type checked only via
`Content-Type` or extension; missing size limits; SVG/HTML served inline from the
app origin (stored XSS); image processing libraries on untrusted input
(ImageMagick, Ghostscript); overwrite of existing files; uploads to object
storage with public ACLs or presigned URLs with user-chosen keys.

## XXE

Java `DocumentBuilderFactory`/`SAXParserFactory`/`XMLInputFactory`/`TransformerFactory`
without `disallow-doctype-decl` or equivalent features; .NET `XmlDocument` with a
resolver; PHP `LIBXML_NOENT`; Python `lxml` with `resolve_entities=True` or
`xml.dom.minidom`/`xml.sax` on untrusted input (prefer `defusedxml`); libxmljs
`noent: true`. Also SVG, DOCX/XLSX (zip of XML), SAML, SOAP and RSS parsers.

## Severity hints

Arbitrary file read of secrets/source → high. Arbitrary write / upload → RCE →
critical. XXE file read → high; billion-laughs only → medium.
