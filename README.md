# wscheck

Audit WebSocket code for the shapes behind cross-site WebSocket hijacking
and related failures: accept-all `verifyClient`, wildcard origins, insecure
`ws://`, servers with no origin check at all, tokens in the URL query,
unguarded `JSON.parse` on message handlers, no `maxPayload` cap, and
self-declared examples.

## Run

Node 20+, no dependencies:

```sh
node bin/wscheck.js check <file>
node bin/wscheck.js check <file> --json --fail-on-high
node bin/wscheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| Q001 | high | `verifyClient: (...) => true` / `function(){return true}` |
| Q002 | high | `origin: "*"` / wildcard allowedOrigins |
| Q003 | high | `ws://` (non-localhost) URL |
| Q004 | high | WebSocket server constructed in a file with no `origin` check |
| Q005 | medium | `ws(s)://...?token=` / `?auth=` / `?key=` |
| Q006 | medium | `JSON.parse(` in a message handler with no try/catch |
| Q007 | low | WebSocket server with no `maxPayload` |
| Q008 | low | file declares itself an example |

`#`/`//`/`/*` comments and `wscheck:ignore` exempt line-scoped rules.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

```sh
$ node bin/wscheck.js check examples/sloppy.js
score=86 high=1 medium=0 low=2 pass=false
```

## Tests

```sh
npm test
```

15 tests cover each rule's firing and non-firing case (an origin-checked
server with maxPayload stays silent, commented lines stay silent),
multi-finding aggregation, scoring and formatting.

## Limits

- Reads text with line-scoped regexes — no socket is opened, no message
  is sent, nothing runs.
- Cannot track data flow across assignments, or what a gateway or
  reverse proxy already validates upstream.
- A clean report means no obvious WebSocket hazard, not "the firewall is
  safe".

## License

MIT
