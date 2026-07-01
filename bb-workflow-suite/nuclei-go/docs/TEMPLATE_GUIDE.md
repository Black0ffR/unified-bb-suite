# nuclei-go Template Guide

Templates are YAML files compatible with the
[official nuclei template format](https://docs.projectdiscovery.io/templates/).
This guide covers every supported field with working examples.

---

## Minimal template

```yaml
id: example-001

info:
  name: Example Template
  author: yourname
  severity: info   # info | low | medium | high | critical
  tags: [example]

http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: status
        status: [200]
```

---

## Variables

Built-in variables available in all path, header, and body fields:

| Variable | Resolves to |
|---|---|
| `{{BaseURL}}` | Full target URL (e.g. `https://example.com:8443/app`) |
| `{{RootURL}}` | Scheme + host only (`https://example.com:8443`) |
| `{{Host}}` | Hostname only (`example.com`) |
| `{{Hostname}}` | Host + port (`example.com:8443`) |
| `{{Scheme}}` | `https` or `http` |
| `{{Port}}` | Port string (`8443`) |
| `{{Path}}` | URL path (`/app`) |
| `{{randstr}}` | 8-char random lowercase string |
| `{{randstr_upper}}` | 8-char random uppercase string |
| `{{randnum}}` | 4-digit random number |
| `{{unix_time}}` | Current Unix timestamp |

### Helper functions (usable inside `{{ }}`)

```yaml
body: '{"user":"{{base64 "admin:admin"}}"}'
headers:
  X-Token: "{{md5 "secret"}}"
  X-SHA: "{{sha256 "data"}}"
  X-Encoded: '{{url_encode "hello world"}}'
  X-Time: "{{unix_time}}"
```

---

## Template-level variables

```yaml
variables:
  redirect_host: "evil.com"
  test_payload: "<script>alert(1)</script>"

http:
  - method: GET
    path:
      - "{{BaseURL}}/redirect?url=https://{{redirect_host}}"
```

---

## Matchers

### Status code

```yaml
matchers:
  - type: status
    status: [200, 201, 204]
```

### Word (substring match)

```yaml
matchers:
  - type: word
    words:
      - "admin panel"
      - "dashboard"
    part: body      # body | header | all | status
    condition: and  # and (default) | or — how words combine
```

### Regex

```yaml
matchers:
  - type: regex
    regex:
      - "(?i)version\\s+[0-9]+"
      - "powered by \\w+"
    part: body
```

### DSL (expr-lang expressions)

```yaml
matchers:
  - type: dsl
    dsl:
      - "status_code == 200 && contains(body, \"admin\")"
      - "duration > 5.0"
      - "content_length > 1000 && regex(\"version\", body)"
```

Available DSL functions: `contains`, `startswith`, `endswith`, `regex`,
`to_lower`, `to_upper`, `trim`, `replace`, `split`, `len`, `count`,
`base64`, `base64_decode`, `url_encode`, `url_decode`,
`hex_encode`, `hex_decode`, `md5`, `sha256`, `line_startswith`, `concat`

### Size

```yaml
matchers:
  - type: size
    size: [0]   # matches empty body (exact byte count)
```

### Header

```yaml
matchers:
  - type: header
    words:
      - "X-Frame-Options: DENY"
    part: header
```

### Matcher condition (AND/OR between matchers)

```yaml
matchers-condition: and   # ALL matchers must pass (default)
# matchers-condition: or  # ANY matcher passing = match

matchers:
  - type: status
    status: [200]
  - type: word
    words: ["admin"]
    part: body
```

### Negative matcher

```yaml
matchers:
  - type: word
    words: ["Access Denied", "Forbidden"]
    negative: true   # matches when word is NOT present
    part: body
```

### Named matchers (for workflow branching)

```yaml
matchers:
  - name: apache
    type: regex
    regex: ["Server: Apache"]
    part: header
  - name: nginx
    type: regex
    regex: ["Server: nginx"]
    part: header
```

---

## Extractors

### Regex extractor

```yaml
extractors:
  - type: regex
    name: csrf_token
    regex:
      - 'csrfToken["\s:]+([a-f0-9]{64})'
    group: 1          # capture group index (0 = full match)
    part: body
    internal: true    # don't include in output (only for chaining)
```

### Key-value (header) extractor

```yaml
extractors:
  - type: kval
    name: server_header
    kval:
      - Server
      - X-Powered-By
```

### JSON dot-path extractor

```yaml
extractors:
  - type: json
    name: auth_token
    json:
      - "data.access_token"
      - "token"
      - "result.0.id"
    internal: true
```

---

## Multi-request chaining

Extractor values from one request flow automatically to the next:

```yaml
http:
  # Request 1: get CSRF token
  - method: GET
    path: ["{{BaseURL}}/login"]
    extractors:
      - type: regex
        name: csrf
        regex: ['name="csrf" value="([^"]+)"']
        group: 1
        internal: true

  # Request 2: use extracted token
  - method: POST
    path: ["{{BaseURL}}/login"]
    headers:
      Content-Type: application/x-www-form-urlencoded
    body: "username=admin&password=admin&csrf={{.csrf}}"
    matchers:
      - type: status
        status: [302]
```

> **Note:** Extracted variable names use `.name` syntax in subsequent
> requests (Go template format).

---

## Raw HTTP requests

```yaml
http:
  - raw:
      - |
        POST /api/graphql HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/json

        {"query":"{ __schema { types { name } } }"}
    matchers:
      - type: word
        words: ["__typename"]
        part: body
```

---

## Payloads (fuzzing)

### batteringram — same value in all positions

```yaml
http:
  - method: GET
    path: ["{{BaseURL}}/search?q={{word}}"]
    payloads:
      word:
        - "admin"
        - "test"
        - "' OR 1=1--"
    attack: batteringram
    matchers:
      - type: word
        words: ["SQL syntax"]
        part: body
```

### pitchfork — lockstep iteration

```yaml
payloads:
  username:
    - admin
    - root
    - user
  password:
    - password
    - toor
    - welcome1
attack: pitchfork
```

### clusterbomb — Cartesian product

```yaml
payloads:
  prefix:
    - "../../"
    - "../"
  file:
    - "etc/passwd"
    - "windows/win.ini"
attack: clusterbomb
```

### File-backed wordlists

```yaml
payloads:
  word: /path/to/wordlist.txt
```

---

## DNS templates

```yaml
dns:
  - name: "{{Host}}"
    type: A     # A | AAAA | CNAME | MX | TXT | NS | SOA | PTR

    matchers:
      - type: word
        words: ["192.168"]
        part: answer

    extractors:
      - type: regex
        name: resolved_ip
        regex: ["\\b(\\d{1,3}\\.){3}\\d{1,3}\\b"]
        group: 1
```

---

## Workflow templates

```yaml
id: example-workflow
info:
  name: Example Workflow
  severity: info

workflows:
  # Step 1: technology fingerprinting
  - template: technologies/tech-detect.yaml
    matchers:
      - name: apache
        subtemplates:
          - tags: [apache, cve]
      - name: php
        subtemplates:
          - template: exposures/php-info.yaml

  # Step 2: always run universal checks
  - template: exposures/generic-tokens.yaml
```

---

## Severity levels

| Level | CVSS range | Color |
|---|---|---|
| `info` | informational | white |
| `low` | 0.1–3.9 | cyan |
| `medium` | 4.0–6.9 | yellow |
| `high` | 7.0–8.9 | red |
| `critical` | 9.0–10.0 | bold red |

---

## Validation

```bash
nuclei-go validate -t mytemplate.yaml
nuclei-go validate -t templates/   # validate entire directory
```

Exit code 0 = all valid; 1 = at least one failure.
