# Playbook: xxe — XML external entities

**Pre-scan rules:** `xxe-parser` · **CWE:** 611, 776, 827 · **OWASP:** A05

## It is XXE when

An XML parser that processes DTDs/external entities parses attacker-supplied XML,
enabling local file read (`file:///etc/passwd`), SSRF (`http://internal/`),
out-of-band exfiltration (parameter entities), or entity-expansion DoS
("billion laughs").

Hidden XML inputs: SOAP/XML APIs, SAML responses, RSS/Atom imports, SVG uploads,
Office files (DOCX/XLSX/PPTX are zipped XML), XMP metadata, sitemap/OPML imports,
`Content-Type: application/xml` accepted by JSON endpoints (Spring, JAX-RS, ASP.NET
content negotiation).

## It is not when

- The parser disallows DOCTYPE or has external entities and DTD loading disabled.
- Safe-by-default parsers: Python `defusedxml`; Go `encoding/xml` (no external
  entities); .NET Core `XmlReader` defaults (`DtdProcessing.Prohibit`); libxml2 ≥ 2.9
  without `NOENT`/`DTDLOAD`; PHP ≥ 8.0 libxml defaults (unless `LIBXML_NOENT`).

## Stack reference

| Stack | ✗ | ✓ |
|---|---|---|
| Java DOM/SAX/StAX/Transformer/Validator/Unmarshaller | `DocumentBuilderFactory.newInstance()` used as-is | `setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`; StAX `SUPPORT_DTD=false`; `ACCESS_EXTERNAL_DTD=""` |
| dom4j / JDOM | `new SAXReader().read(in)`, `new SAXBuilder().build(in)` | set disallow-doctype feature |
| Python lxml | `etree.XMLParser(resolve_entities=True)`, `no_network=False`, `load_dtd=True` | `defusedxml.lxml` or `resolve_entities=False` |
| Python stdlib | `xml.dom.minidom`, `xml.sax`, `xml.etree` on untrusted input (expansion DoS) | `defusedxml` |
| PHP | `simplexml_load_string($x, ..., LIBXML_NOENT)`, `$dom->loadXML($x, LIBXML_NOENT \| LIBXML_DTDLOAD)` | no `NOENT`/`DTDLOAD` flags |
| .NET Framework | `XmlDocument` with `XmlResolver = new XmlUrlResolver()`, `XmlTextReader` defaults (< 4.5.2), `DtdProcessing.Parse` | `XmlResolver = null`, `DtdProcessing.Prohibit` |
| Node libxmljs | `libxmljs.parseXml(x, { noent: true })` | `noent: false` |
| Ruby Nokogiri | `Nokogiri::XML(x) { |c| c.noent }`, `Nokogiri::XML::ParseOptions::NOENT` | defaults (`NONET`) |

## Recon

Grep parser factories and calls above; find endpoints that accept XML or files that
contain XML; check content negotiation config.

**Gate:** none → empty file, stop.

## Dynamic test

```xml
<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/hostname">]><r>&x;</r>
```
Blind: parameter entity pointing to an out-of-band host.

## Severity

File read / SSRF → high. Blind OOB only → medium/high. Expansion DoS only → medium.
