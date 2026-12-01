# Playbook: file-upload — Insecure file upload

**Pre-scan rules:** `file-upload-unrestricted` · **CWE:** 434, 646, 79, 400

## It is insecure upload when one of these holds

1. **Executable upload:** the file can land somewhere the server executes it
   (`.php`, `.jsp`, `.aspx`, `.phtml`, `.phar`, `.shtml`, `.htaccess`, `web.config`)
   or a template directory.
2. **Extension/type bypass:** checks rely on client `Content-Type`, a block-list,
   `endswith` on the wrong part (`shell.php.jpg` with Apache multi-extension,
   `shell.php%00.jpg`, `shell.pHp`, trailing dot/space on Windows), or magic bytes
   only (polyglots).
3. **Stored XSS via upload:** SVG/HTML/XML (or anything sniffed as HTML) served
   **inline from the app origin**.
4. **Path control:** user-chosen filename/path → traversal or overwrite of other
   users' files (see `path-traversal.md`).
5. **Dangerous processing:** ImageMagick/Ghostscript/ffmpeg/ExifTool/LibreOffice
   on untrusted files; XML-based formats → XXE; archives → zip slip / zip bombs.
6. **Resource abuse:** no size/count limits; uploads kept forever.
7. **Storage exposure:** object storage public ACLs; presigned URLs that let the
   client choose key/content-type; listing enabled.

## It is not when

Server-generated names, extension **allow-list** checked on the final name,
content validated (decode/re-encode images), stored outside web root or in object
storage, served with `Content-Disposition: attachment` and a safe `Content-Type`
(or from a separate sandbox domain), size limits set.

## Stack reference

| Stack | ✗ | ✓ |
|---|---|---|
| Flask | `f.save(os.path.join(UPLOAD, f.filename))` | `secure_filename` + uuid name + allow-list + `MAX_CONTENT_LENGTH` |
| Django | `FileField(upload_to="media/")` served by the web server with execution, no validators | `FileExtensionValidator`, serve media from a non-executing location |
| Multer | `multer({ dest: "public/uploads" })`, `filename: (r, f, cb) => cb(null, f.originalname)` | random names, `limits`, `fileFilter` with allow-list, store outside `public` |
| PHP | `move_uploaded_file($_FILES['f']['tmp_name'], "uploads/" . $_FILES['f']['name'])` | random name, allow-list, no execution in upload dir |
| Spring | `file.transferTo(new File(dir + file.getOriginalFilename()))` | `StringUtils.cleanPath`, random names, `spring.servlet.multipart.max-file-size` |
| Go | `os.Create("uploads/" + header.Filename)` | `filepath.Base`, random names, `http.MaxBytesReader` |
| Rails | `File.open(Rails.root.join("public", params[:file].original_filename), "wb")` | ActiveStorage with content-type validation |
| ASP.NET | `Path.Combine(root, file.FileName)` under `wwwroot` | `Path.GetRandomFileName()`, outside `wwwroot` |

## Recon

Find multipart handling: `multer`, `busboy`, `formidable`, `request.files`,
`UploadFile`, `MultipartFile`, `$_FILES`, `IFormFile`, `ActiveStorage`, presigned
URL generation (`getSignedUrl`, `generate_presigned_url`, `createPresignedPost`).
Then follow each file to storage and to the route that serves it.

**Gate:** no upload handling → empty file, stop.

## Dynamic test

Upload `tw.svg` containing `<svg xmlns="http://www.w3.org/2000/svg" onload="alert(document.domain)"/>`
and open it; upload `tw.php.jpg` / `tw.pHp`; send a file larger than expected.

## Severity

Web shell / RCE → critical. Stored XSS via SVG on app origin → high. Overwrite of
other users' files → high. Missing size limits → low/medium.
