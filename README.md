# edge-cache-check

A small self-audit that measures whether the CDN in front of **your** site is
actually *absorbing* traffic, or quietly passing most of it through to your
origin. Builds to a single binary.

A CDN protects you from DDoS in more than one way (network absorption, edge
filtering, rate limiting), but one layer is quietly yours to get right: **cache
absorption**. A CDN (Cloudflare, CloudFront, Fastly, Akamai, a scrubbing centre)
serves what it can from its own cache, and those requests never reach your origin.
Every response it cannot cache is one your origin has to generate itself. So if
your responses are not cacheable, that whole slice of a flood is forwarded through,
and its caching does nothing to spare your origin.

A green availability dashboard will not show this gap - it reports uptime, not what
your edge is caching - which is exactly why it is worth measuring directly.

![Requests reaching your origin during a flood, by edge cache hit-ratio](assets/origin-load.png)

The arithmetic is unforgiving: at a 0% hit-ratio your origin sees the entire
flood; at 95% it sees a twentieth of it. This tool tells you which end of that
curve you are actually on.

## Usage

```bash
cargo run --release -- example.com
# or, after `cargo build --release`:
./target/release/edge-cache-check example.com
```

Rust 2021, stable toolchain. One dependency (`ureq`); no system libraries needed.

## What it does

1. Fetches your **landing page** and fingerprints the edge from its response
   headers (`cf-cache-status`, `x-cache`, `x-vercel-cache`, `via`, `server`, ...).
2. Reads the HTML and builds a **representative sample** of your own URLs: the
   static assets it references (CSS, JS, images, fonts) plus a few internal pages.
3. Requests each URL **twice** - the first request warms the edge, the second is
   the one it scores - and reads the cache headers on the warmed response.
4. **Classifies** every response as `EDGE` (served from cache, origin never saw
   it), `CACHE` (cacheable by its headers but observed a MISS), or `ORIGIN`
   (cannot be cached - every request reaches your server), with the reason.
5. Reports an **absorption score** for your static assets (the objects a flood
   overwhelmingly requests), whether your landing page is cached, and the top
   reasons anything falls through to origin.

It sends **no attack traffic**: a couple of ordinary GET requests per sampled URL.

## Reading the output

- `[EDGE ]` - the edge served it from cache. This traffic never touches origin.
- `[CACHE]` - cacheable, but this fetch missed (cold cache or a low hit-rate).
  It *can* be absorbed; it just was not on this run.
- `[ORIGIN]` - not cacheable (`no-store`, `private`, `max-age=0`, a `Set-Cookie`,
  a `DYNAMIC`/`BYPASS` verdict, or no edge at all). Every such request is origin load.

The run ends with a verdict: **STRONG** (the edge absorbs the bulk of repeat
traffic), **PARTIAL** (some absorbed, meaningful load still reaches origin), or
**WEAK / NO EDGE** (little or nothing absorbed).

## Scope / caveats

This measures **cache absorption**, which is one pillar of DDoS resilience, not a
whole posture. A few honest limits:

- **Dynamic HTML is often uncacheable, and that is normal.** A logged-in app page
  *should* be `private`. The tool weights your **static assets** as the headline
  because they are the repeats an edge can most readily absorb (a real attacker may
  instead target dynamic or cache-busting paths, which is why absorption is measured
  alongside rate-limiting and a WAF), and flags an uncacheable landing page as a note.
- It samples what the landing page links to; it is not a full crawl.
- A `MISS` on the warmed second fetch can be a genuinely cold object on a large
  multi-PoP edge. `CACHE` is reported separately from `ORIGIN` for that reason.
- Absorption is necessary but not sufficient: for the dynamic paths that cannot
  be cached, you still want edge rate-limiting and a WAF.

## Authorized use only

Run this only against domains and infrastructure you own or are explicitly
permitted to test. It consumes only your own public responses, but point it at
your own stuff. You are responsible for how you use it.

## Background

Written by [BlackNeuron](https://blackneuron.ai), Adaptive DDoS Testing & Cloud
Resilience Engineering. More on edge absorption and DDoS resilience on the
[BlackNeuron blog](https://blackneuron.ai/blog).

MIT License.
