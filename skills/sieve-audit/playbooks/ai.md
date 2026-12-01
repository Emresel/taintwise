# Playbook: ai

**Hotspot categories:** `ai` · **CWEs:** 1427, 94, 79, 200, 862 · OWASP LLM Top 10

Applications that call language models. Treat **every model input the attacker
can influence** — user messages, retrieved documents, web pages, emails, file
contents, tool results — as able to rewrite the model's instructions. The question
is never "can the prompt be injected?" (assume yes) but "what can an injected
model *do*?".

## Discover

- LLM SDK calls: `anthropic`, `openai`, `@ai-sdk/*`, `langchain`, `llamaindex`,
  `generateText`, `messages.create`, `chat.completions.create`, Bedrock/Vertex clients.
- Tool/function definitions and their handlers; MCP servers; agent loops.
- RAG pipelines: what gets indexed, who can write to the index, and whether
  retrieval is filtered by the caller's permissions.

## Check

1. **Output to sinks** — model text passed to `eval`/shell/SQL/file paths/HTTP
   URLs/templates, or rendered as HTML/Markdown (script, or image links that
   exfiltrate data via query strings).
2. **Excessive agency** — tools that write, delete, send email, make payments,
   or call internal APIs, triggered without human confirmation and without
   server-side authorization of *the end user* (the model must not be the
   authorization layer).
3. **Confused deputy** — tools run with service credentials broader than the
   user's own permissions; RAG returns documents the user cannot normally see.
4. **Untrusted content in privileged position** — third-party text placed in the
   system prompt; no delimiting between instructions and data.
5. **Data exfiltration paths** — model can fetch arbitrary URLs, render remote
   images, or write to places other users read.
6. **Secrets in prompts** — API keys, other users' data, or internal URLs in
   system prompts (assume the prompt can be extracted).
7. **Cost/DoS** — unbounded `max_tokens`, recursion in agent loops, no per-user
   rate limit on expensive endpoints.

## Severity hints

Injection → tool with write/exfil capability on another user's data → high/critical.
Model output to code execution → critical. System-prompt disclosure without secrets → info.
