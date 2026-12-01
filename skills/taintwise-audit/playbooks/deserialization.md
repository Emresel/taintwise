# Playbook: deserialization — Unsafe deserialization

**Pre-scan rules:** `deser-unsafe` · **CWE:** 502 · **OWASP:** A08

## It is unsafe deserialization when

Untrusted bytes are decoded by a format that can **name types or run code**, so a
crafted payload instantiates gadget classes or calls functions during loading.

## It is not when

- Data-only formats with no type information: JSON (`json.loads`, `JSON.parse`,
  Jackson without default typing), `yaml.safe_load`, protobuf, MessagePack (plain).
- The blob is authenticated with a secret-keyed MAC/signature that is verified
  **before** deserialization, and the key is not exposed.

## Stack reference

| Stack | ✗ | ✓ |
|---|---|---|
| Python | `pickle.loads`, `dill`, `joblib.load`, `torch.load(f)` (pre-`weights_only`), `numpy.load(allow_pickle=True)`, `yaml.load(x)` / `Loader=yaml.Loader`, `jsonpickle.decode`, `shelve` | `json`, `yaml.safe_load`, `torch.load(f, weights_only=True)`, safetensors |
| Java | `ObjectInputStream.readObject`, `XMLDecoder`, XStream without allow-list, Jackson `enableDefaultTyping`/`@JsonTypeInfo(use=CLASS)`, SnakeYAML `new Yaml().load` (<2.0), Kryo unregistered, Hessian/Burlap | `ObjectInputFilter` allow-list, plain Jackson DTOs, `SafeConstructor` |
| .NET | `BinaryFormatter`, `SoapFormatter`, `NetDataContractSerializer`, `LosFormatter`, `ObjectStateFormatter`, Json.NET `TypeNameHandling.All/Auto/Objects`, `JavaScriptSerializer` with `SimpleTypeResolver` | `System.Text.Json`, `TypeNameHandling.None`, `DataContractSerializer` with known types |
| PHP | `unserialize($_COOKIE[..])`, `phar://` paths reaching `file_exists`/`fopen` | `json_decode`, `unserialize($x, ['allowed_classes' => false])` |
| Ruby | `Marshal.load`, `YAML.load` (Psych <4) / `YAML.unsafe_load`, `Oj.load` object mode | `JSON.parse`, `YAML.safe_load(permitted_classes: [...])` |
| Node | `node-serialize.unserialize`, `funcster`, `serialize-javascript` output passed to `eval`, `vm` revivers | `JSON.parse` + schema validation |

## Recon

Grep the sinks above. Then look for where bytes come from: cookies, hidden fields,
`ViewState`, cache entries, queues (Celery with pickle serializer, RQ), session
stores using pickle (`PickleSerializer`), RMI/JMX/T3 endpoints, uploaded model
files (`.pkl`, `.pt`, `.joblib`), import/backup features.

**Gate:** no candidates → empty file, stop.

## Verify

- Can an attacker supply or modify the bytes? (Direct upload, cookie, writable
  cache/queue, SSRF to an internal queue, shared storage.)
- Is integrity checked first, and is the key strong and secret?
- Gadget availability: assume yes for Python pickle, PHP with common frameworks,
  Java with commons-collections/spring etc.; otherwise mark `likely`.

## Dynamic test

Python: pickle payload that calls `time.sleep(5)`; Java: `ysoserial URLDNS` (DNS-only,
harmless); PHP: `phpggc` chain with a DNS or sleep callback.

## Severity

Untrusted input → critical. Requires write access to an internal cache/queue → high.
