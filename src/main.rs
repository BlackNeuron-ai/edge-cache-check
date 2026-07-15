//! edge-cache-check - a self-audit: is your CDN edge actually *absorbing* traffic,
//! or does every request punch straight through to your origin?
//!
//! A CDN in front of your site only protects you from a flood to the extent that
//! it answers requests from its own cache. Every response the edge cannot cache is
//! a response your origin has to generate itself - so under a flood of those, the
//! CDN is decoration and the origin takes the full load.
//!
//! This tool fetches a domain you own, discovers a representative sample of its
//! own URLs (the landing page, its static assets, a few internal pages), asks the
//! edge for each one twice, and reads the cache headers to measure what fraction
//! the edge serves without touching the origin. It sends no attack traffic: a
//! handful of ordinary GET requests.
//!
//! BlackNeuron (https://blackneuron.ai), MIT.

use std::collections::BTreeMap;
use std::time::Duration;

const UA: &str = "edge-cache-check/1.0 (+https://blackneuron.ai)";
const TIMEOUT: Duration = Duration::from_secs(8);
const MAX_ASSETS: usize = 18;
const MAX_PAGES: usize = 4;
const WARM_GAP: Duration = Duration::from_millis(400);

/// The subset of response headers that tell us who the edge is and whether the
/// response came from its cache. Copied out of the borrowed `ureq::Response`
/// immediately so the rest of the program owns plain strings.
#[derive(Default, Clone)]
struct Headers {
    cf_cache: Option<String>,      // Cloudflare: HIT / MISS / DYNAMIC / BYPASS ...
    x_cache: Option<String>,       // CloudFront / Fastly / Akamai: "Hit from ..."
    x_cache_status: Option<String>,// nginx proxy_cache: HIT / MISS
    x_vercel: Option<String>,      // Vercel: HIT / MISS / STALE
    age: Option<u64>,              // seconds the object has lived in cache (>0 == a hit)
    cache_control: Option<String>,
    set_cookie: bool,              // a Set-Cookie usually defeats shared caching
    server: Option<String>,
    via: Option<String>,
    x_served_by: Option<String>,   // Fastly
    cf_ray: bool,
    x_amz_cf: bool,                // CloudFront request id
    x_akamai: bool,
    x_varnish: bool,
    x_nf: bool,                    // Netlify request id
}

/// GET a URL, returning the response even on a 4xx/5xx so we can still read its
/// headers. `None` only for a transport-level failure (DNS, TLS, timeout).
fn call(url: &str) -> Option<ureq::Response> {
    match ureq::get(url).set("User-Agent", UA).timeout(TIMEOUT).call() {
        Ok(r) => Some(r),
        Err(ureq::Error::Status(_, r)) => Some(r),
        Err(_) => None,
    }
}

fn head_of(r: &ureq::Response) -> Headers {
    let s = |n: &str| r.header(n).map(|v| v.trim().to_string());
    Headers {
        cf_cache: s("cf-cache-status"),
        x_cache: s("x-cache"),
        x_cache_status: s("x-cache-status"),
        x_vercel: s("x-vercel-cache"),
        age: r.header("age").and_then(|v| v.trim().parse::<u64>().ok()),
        cache_control: s("cache-control"),
        set_cookie: r.header("set-cookie").is_some(),
        server: s("server"),
        via: s("via"),
        x_served_by: s("x-served-by"),
        cf_ray: r.header("cf-ray").is_some(),
        x_amz_cf: r.header("x-amz-cf-id").is_some(),
        x_akamai: r.header("x-akamai-transformed").is_some()
            || r.header("x-akamai-request-id").is_some(),
        x_varnish: r.header("x-varnish").is_some(),
        x_nf: r.header("x-nf-request-id").is_some(),
    }
}

/// Identify the edge in front of the response, if any. Order matters: the most
/// specific fingerprints are checked first.
fn vendor(h: &Headers) -> Option<&'static str> {
    let server = h.server.clone().unwrap_or_default().to_lowercase();
    let x_cache = h.x_cache.clone().unwrap_or_default().to_lowercase();
    let via = h.via.clone().unwrap_or_default().to_lowercase();
    if h.cf_cache.is_some() || h.cf_ray || server.contains("cloudflare") {
        return Some("Cloudflare");
    }
    if h.x_amz_cf || x_cache.contains("cloudfront") {
        return Some("CloudFront");
    }
    if h.x_vercel.is_some() || server.contains("vercel") {
        return Some("Vercel");
    }
    if h.x_nf || server.contains("netlify") {
        return Some("Netlify");
    }
    if h.x_akamai || server.contains("akamai") {
        return Some("Akamai");
    }
    if h.x_served_by.is_some() || h.x_varnish || via.contains("varnish") {
        return Some("Fastly/Varnish");
    }
    if h.x_cache_status.is_some() {
        return Some("nginx cache");
    }
    None
}

#[derive(Clone, Copy, PartialEq)]
enum Class {
    Absorbed, // served from the edge cache - origin never saw it
    Cacheable, // cacheable, but the origin was touched this fetch (a MISS, or a conditional revalidation)
    Origin,   // cannot be cached at the edge - every request reaches origin
}

/// Decide, from one response's headers, whether the edge served it from cache and
/// (if not) why not. This is where the tool earns its keep.
fn classify(h: &Headers, has_vendor: bool) -> (Class, String) {
    let cc = h.cache_control.clone().unwrap_or_default().to_lowercase();

    // REVALIDATED first: the viewer gets cached content, but the edge made a conditional
    // request to the origin to confirm it (a 304). That is a light origin touch, not
    // "origin never saw it", so it must not count as fully absorbed.
    if h.cf_cache.as_deref().map(|s| s.eq_ignore_ascii_case("revalidated")).unwrap_or(false) {
        return (Class::Cacheable, "revalidated: cache-backed, but the origin was contacted to confirm it".into());
    }

    let hit = h
        .cf_cache
        .as_deref()
        .map(|s| matches!(s.to_uppercase().as_str(), "HIT" | "UPDATING" | "STALE"))
        .unwrap_or(false)
        || h.x_cache.as_deref().map(|s| s.to_lowercase().contains("hit")).unwrap_or(false)
        || h.x_cache_status.as_deref().map(|s| s.eq_ignore_ascii_case("hit")).unwrap_or(false)
        || h.x_vercel
            .as_deref()
            .map(|s| { let u = s.to_uppercase(); u == "HIT" || u == "STALE" })
            .unwrap_or(false)
        || h.age.map(|a| a > 0).unwrap_or(false);
    if hit {
        return (Class::Absorbed, "served from edge cache".into());
    }

    if !has_vendor {
        return (Class::Origin, "no CDN edge detected - request reaches origin".into());
    }

    // Explicit "do not cache" directives - the honest, common reasons.
    if cc.contains("no-store") {
        return (Class::Origin, "Cache-Control: no-store".into());
    }
    if cc.contains("private") {
        return (Class::Origin, "Cache-Control: private".into());
    }
    if cc.contains("no-cache") {
        return (Class::Origin, "Cache-Control: no-cache (revalidate every time)".into());
    }
    if cc.contains("max-age=0") && !cc.contains("s-maxage") {
        return (Class::Origin, "Cache-Control: max-age=0".into());
    }
    if let Some(cf) = &h.cf_cache {
        match cf.to_uppercase().as_str() {
            "DYNAMIC" => return (Class::Origin, "Cloudflare marked it DYNAMIC (not cached)".into()),
            "BYPASS" => return (Class::Origin, "Cloudflare cache BYPASS".into()),
            _ => {}
        }
    }
    if h.set_cookie && !cc.contains("public") && !cc.contains("s-maxage") {
        return (Class::Origin, "Set-Cookie on the response defeats shared caching".into());
    }

    // Looks cacheable, but we observed a MISS even on the warmed second fetch.
    if cc.contains("s-maxage") || cc.contains("public") || cc.contains("max-age") {
        return (Class::Cacheable, "cacheable, but observed MISS (cold or low hit-rate)".into());
    }
    (Class::Cacheable, "no explicit cache directive - edge default decides".into())
}

/// Pull `src="..."` / `href="..."` values out of the landing HTML.
fn attr_values(html: &str, attr: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (idx, _) in html.match_indices(attr) {
        let rest = html[idx + attr.len()..].trim_start();
        let (q, rest) = match rest.chars().next() {
            Some('"') => ('"', &rest[1..]),
            Some('\'') => ('\'', &rest[1..]),
            _ => continue,
        };
        if let Some(end) = rest.find(q) {
            out.push(rest[..end].to_string());
        }
    }
    out
}

/// Normalise a raw attribute value to an absolute, same-site HTTPS URL, or drop it.
fn normalise(host: &str, domain: &str, raw: &str) -> Option<String> {
    let decoded = raw.replace("&amp;", "&"); // href/src values are HTML-escaped
    let v = decoded.trim();
    if v.is_empty()
        || v.starts_with('#')
        || v.starts_with("data:")
        || v.starts_with("mailto:")
        || v.starts_with("tel:")
        || v.starts_with("javascript:")
    {
        return None;
    }
    let url = if let Some(rest) = v.strip_prefix("https://") {
        format!("https://{rest}")
    } else if v.starts_with("http://") {
        return None; // skip insecure
    } else if let Some(rest) = v.strip_prefix("//") {
        format!("https://{rest}")
    } else if v.starts_with('/') {
        format!("https://{host}{v}")
    } else {
        return None; // relative path we won't try to resolve
    };
    let url = url.split('#').next().unwrap_or(&url).to_string();
    let h = url["https://".len()..]
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_lowercase();
    if h == host || h == domain || h.ends_with(&format!(".{domain}")) {
        Some(url)
    } else {
        None
    }
}

fn is_asset(url: &str) -> bool {
    let path = url.split('?').next().unwrap_or(url).to_lowercase();
    const EXT: &[&str] = &[
        ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".webp", ".avif", ".gif",
        ".svg", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".mp4", ".webm",
    ];
    EXT.iter().any(|e| path.ends_with(e))
}

fn pct(n: usize, d: usize) -> f64 {
    if d == 0 { 0.0 } else { 100.0 * n as f64 / d as f64 }
}

fn main() {
    let Some(arg) = std::env::args().nth(1) else {
        eprintln!("usage: edge-cache-check <domain>");
        eprintln!("example: edge-cache-check example.com");
        std::process::exit(2);
    };
    let domain = arg
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .trim_start_matches('.')
        .to_lowercase();
    let host = domain.clone();

    println!("# edge-cache-check for {domain}\n");

    // 1. Fetch the landing page and identify the edge.
    println!("[*] fetching the landing page through its edge ...");
    let Some(home) = call(&format!("https://{host}/")) else {
        eprintln!("    could not reach https://{host}/ - check the domain and try again.");
        std::process::exit(2);
    };
    let home_head = head_of(&home);
    let body = home.into_string().unwrap_or_default();
    let vend = vendor(&home_head);
    match vend {
        Some(v) => println!("    edge detected: {v}\n"),
        None => println!("    no CDN/edge fingerprint on the landing page\n"),
    }

    // 2. Build a representative URL sample: the landing page, its static assets,
    //    and a few internal pages.
    let mut assets: Vec<String> = Vec::new();
    let mut pages: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    seen.insert(format!("https://{host}/")); // don't re-sample the landing page as an internal page
    let mut raws = attr_values(&body, "src=");
    raws.extend(attr_values(&body, "href="));
    for raw in raws {
        if let Some(u) = normalise(&host, &domain, &raw) {
            if !seen.insert(u.clone()) {
                continue;
            }
            if is_asset(&u) {
                if assets.len() < MAX_ASSETS {
                    assets.push(u);
                }
            } else if pages.len() < MAX_PAGES {
                pages.push(u);
            }
        }
    }
    println!(
        "[*] sampling {} static asset(s) + landing page + {} internal page(s)\n",
        assets.len(),
        pages.len()
    );

    // 3. Probe each URL twice (the second, warmed, fetch is the one we score) and
    //    classify it.
    let mut asset_res: Vec<(String, Class, String)> = Vec::new();
    let mut page_res: Vec<(String, Class, String)> = Vec::new();
    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();

    let mut probe = |url: &str| -> (Class, String) {
        let _ = call(url); // warm
        std::thread::sleep(WARM_GAP);
        let (class, why) = match call(url) {
            Some(r) => classify(&head_of(&r), vend.is_some()),
            None => (Class::Origin, "request failed".into()),
        };
        if class != Class::Absorbed {
            *reasons.entry(why.clone()).or_default() += 1;
        }
        (class, why)
    };

    let landing = format!("https://{host}/");
    println!("[*] landing page");
    let (lc, lw) = probe(landing.as_str());
    println!("    {}  {}\n", tag(lc), lw);
    page_res.push((landing, lc, lw));

    if !assets.is_empty() {
        println!("[*] static assets (these should be cached - they carry the flood)");
        for u in &assets {
            let (c, w) = probe(u.as_str());
            println!("    {}  {}  {}", tag(c), short(u, &host), w);
            asset_res.push((u.clone(), c, w));
        }
        println!();
    }
    if !pages.is_empty() {
        println!("[*] internal pages");
        for u in &pages {
            let (c, w) = probe(u.as_str());
            println!("    {}  {}  {}", tag(c), short(u, &host), w);
            page_res.push((u.clone(), c, w));
        }
        println!();
    }

    // 4. Score. Assets are weighted as the headline because a flood is overwhelmingly
    //    requests for the same static objects; if those are cached, the edge absorbs it.
    let a_abs = asset_res.iter().filter(|r| r.1 == Class::Absorbed).count();
    let a_cache = asset_res.iter().filter(|r| r.1 == Class::Cacheable).count();
    let a_tot = asset_res.len();
    let landing_cached = page_res
        .first()
        .map(|r| r.1 == Class::Absorbed || r.1 == Class::Cacheable)
        .unwrap_or(false);

    println!("-- summary ----------------------------------------------");
    if vend.is_none() {
        println!("[!] NO EDGE: nothing is caching in front of {domain}.");
        println!("    Every request - including a flood - is served by your origin directly.");
        println!("    A CDN/WAF only helps traffic that passes through it; right now none does.");
        print_fix(vend);
        std::process::exit(2);
    }

    let absorbed_pct = pct(a_abs, a_tot);
    let coverable_pct = pct(a_abs + a_cache, a_tot);
    println!("    edge:            {}", vend.unwrap());
    if a_tot > 0 {
        println!(
            "    static assets:   {a_abs}/{a_tot} served from edge ({absorbed_pct:.0}%), \
             {:.0}% cacheable in total",
            coverable_pct
        );
    } else {
        println!("    static assets:   none discovered on the landing page");
    }
    println!(
        "    landing page:    {}",
        if landing_cached { "cacheable / cached at the edge" } else { "NOT cached - every hit reaches origin" }
    );
    if !reasons.is_empty() {
        println!("    why not cached:");
        let mut rs: Vec<_> = reasons.iter().collect();
        rs.sort_by(|a, b| b.1.cmp(a.1));
        for (why, n) in rs.iter().take(5) {
            println!("      {n:>2}x  {why}");
        }
    }

    // Verdict bands.
    println!();
    let strong = a_tot > 0 && absorbed_pct >= 80.0 && landing_cached;
    let partial = coverable_pct >= 50.0;
    if strong {
        println!("[+] STRONG: your edge absorbs the bulk of repeat traffic. A flood mostly dies at the edge.");
        print_fix(vend);
    } else if partial {
        println!("[~] PARTIAL: the edge caches some of your surface, but meaningful traffic still");
        println!("    reaches origin. Under a flood, that share is unfiltered load on your server.");
        print_fix(vend);
        std::process::exit(2);
    } else {
        println!("[!] WEAK: an edge is present but is absorbing very little. Most requests fall");
        println!("    through to your origin, so the CDN gives you little DDoS headroom.");
        print_fix(vend);
        std::process::exit(2);
    }
}

fn tag(c: Class) -> &'static str {
    match c {
        Class::Absorbed => "[EDGE ]",
        Class::Cacheable => "[CACHE]",
        Class::Origin => "[ORIGIN]",
    }
}

fn short(url: &str, host: &str) -> String {
    let p = url
        .strip_prefix("https://")
        .and_then(|u| u.strip_prefix(host))
        .unwrap_or(url);
    let p = if p.is_empty() { "/" } else { p };
    if p.len() > 48 { format!("{}...", &p[..45]) } else { p.to_string() }
}

fn print_fix(vend: Option<&str>) {
    println!();
    println!("    Fix: make your static assets cacheable at the edge (long max-age +");
    println!("    immutable, no Set-Cookie on asset responses), and put a cache/edge rule on");
    println!("    the paths that can tolerate it. For genuinely dynamic pages that cannot be");
    println!("    cached, lean on edge rate-limiting and a WAF so the origin is not the only");
    println!("    thing standing between a flood and your app.");
    if let Some(v) = vend {
        let hint = match v {
            "Cloudflare" => "Cloudflare: Cache Rules / \"Cache Everything\" on asset paths; check cf-cache-status.",
            "CloudFront" => "CloudFront: a cache policy with a sensible TTL and no forwarded cookies on assets.",
            "Fastly/Varnish" => "Fastly: set Surrogate-Control / beresp.ttl on cacheable objects in VCL.",
            _ => "Set a cache policy with a real TTL on your static paths.",
        };
        println!("    {v} - {hint}");
    }
}
