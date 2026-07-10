# pagevalue

A cookieless, transparent, auditable web analytics beacon. **Counts heads, not
identities.** One Rust file you can read in one sitting.

Born for [arda.im](https://arda.im); shared because trust claims should
resolve to running code. Inspired by [Plausible's daily-salt
approach](https://plausible.io/data-policy) — they proved cookieless analytics
works as a product; pagevalue shrinks the idea to a reference implementation.

## What it does

- **Pageviews** via a 1×1 GIF at `/pixel.gif` — named exactly that, on
  purpose, so anyone who wants to block it can. No obfuscated paths, no
  first-party disguises.
- **Visitors without identity**: a visitor is
  `sha256(daily_salt + ip + user_agent)`, truncated. The salt is derived from
  the UTC date, so at midnight every visitor becomes unlinkable to their
  yesterday — by construction, not by promise. No cookies, no localStorage,
  no fingerprinting, no cross-day memory.
- **Read time** via a `sendBeacon` ping to `/hit` (seconds on page, anonymous).
- **Self-attributing short links**: `/go/ln/my-post` logs
  `{src: "ln", slug: "my-post"}` and temporary-redirects to the canonical
  URL — referrer-proof source attribution for links you place yourself.
- **Privacy signals honored**: `Sec-GPC: 1` or `DNT: 1` → no visitor hash is
  computed at all; the hit stays a pure anonymous count.
- **Bots flagged**, not hidden: a UA marker list sets `bot: true` so reports
  can exclude them while the raw data keeps the truth.
- **Storage is day-partitioned JSONL files.** No database. Read it with `jq`.

## What it refuses to do

No return-visitor tracking. No fingerprints. No third parties. No cookies —
and therefore no cookie banner. If a metric requires remembering who you are,
pagevalue does not have it.

## Run

```bash
PV_SEED="$(openssl rand -hex 32)"      # generate once, keep stable
PV_DATA_DIR=/var/lib/pagevalue \
PV_REDIRECT_BASE=https://example.com/blog \
PV_SOURCES=ln,yt,nl,x \
PV_PORT=8899 \
pagevalue
```

Put it behind your reverse proxy (Caddy/nginx) so `X-Forwarded-For` is set,
and route `/pixel.gif`, `/hit`, and `/go/*` to it.

Client snippet: see [pagevalue-js](https://github.com/arda-im/pagevalue-js) — a tiny TypeScript
client with an optional React adapter. Or roll your own: it's one image URL
and one `sendBeacon` call.

## How to block this

We mean it: add `/pixel.gif` and `/hit` on this host to your content
blocker, or enable Global Privacy Control — we honor it server-side. The
numbers we lose are numbers we weren't entitled to.

## Compliance note

pagevalue is designed for consent-exempt, non-identifying aggregate
analytics: no persistent identifiers, no cross-site tracking, no profiles.
Whether a given deployment needs a consent banner depends on your
jurisdiction and your purposes — audit it against your own rules; the whole
point is that you can.

## Maintenance posture

Built for arda.im, shared as a reference. Issues and patches welcome; the
roadmap is mine. — [Arda Tezjon](https://arda.im)

## License

Apache-2.0
