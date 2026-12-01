# Playbook: deserialization

**Hotspot categories:** `injection` (rule `deser-unsafe`) · **CWEs:** 502, 915

Turning untrusted bytes into live objects with a format that can name types or
run code.

## Discover sinks

- Python: `pickle`, `cPickle`, `dill`, `joblib.load`, `torch.load` (without
  `weights_only=True`), `numpy.load(allow_pickle=True)`, `yaml.load` without a safe
  loader, `jsonpickle`, `shelve`, `marshal`.
- Java/Kotlin: `ObjectInputStream.readObject`, `XMLDecoder`, XStream without allow-list,
  Jackson default typing / `@JsonTypeInfo(use = CLASS)`, SnakeYAML `new Yaml()` (< 2.0),
  Kryo without registration, Hessian, RMI/JMX endpoints.
- .NET: `BinaryFormatter`, `NetDataContractSerializer`, `LosFormatter`,
  `ObjectStateFormatter`, Json.NET `TypeNameHandling` other than `None`, ViewState
  without MAC.
- PHP: `unserialize` on input (also `phar://` wrappers reaching file functions).
- Ruby: `Marshal.load`, `YAML.load` (Psych < 4 / without `permitted_classes`), `Oj.load` in object mode.
- Node: `node-serialize`, `funcster`, `serialize-javascript` output passed to `eval`.

## Trace

Where do the bytes come from? Cookies, hidden form fields, cache entries (Redis,
memcached — can the attacker write them?), message queues, uploaded files
(including ML model files), signed blobs (is the signing key secret and verified
*before* deserializing?).

## Severity hints

Untrusted input to a gadget-capable deserializer → critical (assume a gadget chain
exists unless the classpath is clearly minimal; mark `likely` then). Input that is
HMAC-verified with a secret key first → reject or low.
