# sricheck

Audit HTML for subresource integrity gaps before a compromised CDN owns your page.

SRI fails in boring, repeatable ways: an external `<script>` with no integrity
hash, the same for stylesheets, an `http:` source that downgrades on the wire,
inline event handlers that bypass the policy model, `javascript:` URLs, and
`target=_blank` without `rel=noopener` handing `window.opener` to the new page.

## Run

Node 20+, no dependencies:

```sh
node bin/sricheck.js check <page.html>
node bin/sricheck.js check <file> --json --fail-on-high
node bin/sricheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| I001 | high | external `<script src>` without `integrity` |
| I002 | high | external stylesheet without `integrity` |
| I003 | high | script or stylesheet loaded over `http:` |
| I004 | medium | inline event handler (`onclick`, …) |
| I005 | medium | `javascript:` URL |
| I006 | medium | `target=_blank` without `rel=noopener` |
| I007 | low | inline `<script>` block without `nonce` |
| I008 | low | a `<base>` tag is present |

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

```sh
$ node bin/sricheck.js check examples/clean.html
sricheck sricheck/report/v1 elements=6
score=100 high=0 medium=0 low=0 pass=true
no findings

$ node bin/sricheck.js check examples/sloppy.html
score=53 high=3 medium=3 low=1 pass=false
HIGH   I001 external script without integrity
HIGH   I002 external stylesheet without integrity
HIGH   I003 http: subresource
MEDIUM I004 <button> onclick
MEDIUM I005 javascript: URL
MEDIUM I006 target=_blank without noopener
LOW    I007 unnonced inline block
```

## Tests

```sh
npm test
```

15 tests cover tag extraction (comments stripped), each rule's firing and
non-firing case, the `ALLOW-FROM`-style exception (there is none — any
`target=_blank` without `noopener` fires), multi-finding aggregation, scoring
and formatting. One failed first and was the code, not the test: the tag regex
only matched six tag names, so `<button onclick>` was invisible — it now
matches any tag and the rules filter by name.

## Limits

- Reads text only; it does not fetch resources, verify hashes, or run the page.
- Comments are stripped before parsing, so a commented-out script is correctly
  ignored — but conditional comments and template syntax are not understood.
- `integrity` presence is checked, not hash correctness, algorithm strength, or
  whether `crossorigin` is set.
- I007 treats every unnonced inline block the same; a framework-injected
  snippet and a hand-written one look identical here.
- A clean report means the markup has no obvious gap, not that the page is safe.

## License

MIT
