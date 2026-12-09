# nunc

![nunc](nunc.webp)

> *nunc* — Latin. "now, at this moment, at the present time."

Trustworthy wall-clock time via multi-source network consensus.

Every other Rust time crate assumes the system clock is ground truth.
`nunc` is what you call before you trust the system clock — or when you can't.

---

## The problem

`std::time::SystemTime::now()` reads the system clock. The system clock can be wrong. It can be wrong accidentally (fresh embedded system, drifting RTC, VM clock skew) or deliberately (adversarial environment, NTP poisoning, replay attack). Every time-dependent security property — token expiry, certificate validity, replay window — rests on an assumption that is never checked.

The standard answer is NTP, but NTP is unauthenticated by default. It tells you what a server *claims* the time is with no way to verify it wasn't intercepted, replayed, or simply lying.

## The approach

The internet is full of servers that publicly broadcast their idea of the current time — in `Date:` response headers, NTP packets, SMTP banners. Each one is an independent witness. They don't coordinate. For any adversary to fool you they must compromise all the sources you query, simultaneously, in a way that produces a coherent false consensus, without leaving signed evidence of the lie.

`nunc` queries a large, randomly-selected diverse pool of these sources in parallel, computes the consensus interval, and returns a timestamp with an explicit confidence bound.

## Why random selection matters

Server selection is shuffled by a CSPRNG seeded from OS entropy inside the process; the draw is never written to the wire, returned to the caller or reused, so no server you query can reconstruct which others were queried alongside it (the HTTPS cache-buster header is a separate throwaway value). The kept responders are further capped per ASN and per country at an eighth of the target, so a few fast servers under one operator cannot fill the set by answering first. Pre-positioning replayed responses across an unpredictable subset of a large diverse pool is not a practical attack.

## Why this works: the informal proof

Let *S* be the set of servers queried (selected randomly from pool *P*, |*P*| >> |*S*|).
Let *t* be the true time.
Each honest server *i* returns interval [*tᵢ* - *rttᵢ*/2, *tᵢ* + *rttᵢ*/2] containing *t*.
The intersection of all honest intervals therefore contains *t*.

For a lying server to shift the consensus it must push its reported interval outside the honest intersection *and* there must be enough lying servers to constitute a majority. Since selection is cryptographically random from a large pool, the probability of an adversary controlling a majority of the selected set without controlling the network paths to all of them simultaneously is negligible for any realistic threat model below nation-state.

The consensus interval shrinks as sources are added. The outlier rejection pass removes sources whose intervals don't overlap the median — these are either lying, stale (CDN cache hit), or simply slow.

In the code each observation is an offset, the source's time minus the local clock read when its reply arrived, corrected by `rtt/2`. Sources answer at different instants across a query that runs for seconds, and an offset stays comparable whenever it was measured. A source whose offset differs from the median offset by more than `rejection_threshold_ms` is an outlier. The answer is then the region covered by the most of the remaining intervals (Marzullo's algorithm), so one interval that misses the rest cannot empty the result. An HTTPS `Date:` header is truncated to the whole second, so when three or more sources of any other protocol are in the consensus they alone set the midpoint and the confidence, and the HTTPS sources still count for outlier rejection and the distribution test. With fewer than three, every source sets the answer and the confidence is never reported below 500 ms.

## Usage

The package is `nunc-time`; the library it builds is `nunc`.

```toml
[dependencies]
nunc-time = "0.0.1"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

```rust
use nunc::{query, Mode};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let t = query(Mode::Fast).await?;
    println!("time:       {}", t.timestamp());
    println!("confidence: ±{}ms", t.confidence().as_millis());
    println!("sources:    {}/{}", t.sources_used, t.sources_queried);
    Ok(())
}
```

Times are kept in Eagle Time: `i64` counts of the 21 cm hydrogen line (`nunc::OPS` per second) since the Apollo 11 landing, 1969-07-20 20:17:40 UTC. `timestamp()` and `confidence()` convert to `std` types.

The result also carries the consensus as an offset: `offset_et` is true time minus the local clock, and `local_et` is the local clock reading it is anchored to, so `timestamp_et == local_et + offset_et`. `t.offset()` returns it as `(ahead, Duration)`, where `ahead` is true when the local clock is behind. To correct a clock, use the offset and its anchor, not the absolute timestamp: a query runs for seconds, and a timestamp alone does not say when it was true.

`outliers` lists the rejected sources, `ks_p_value` is a Kolmogorov-Smirnov test of the HTTPS inliers against a calibrated Laplace reference (near 0 is a sign of manipulation), and `raw` holds every observation when `Config::instrument` is set.

### Command line

`cargo install nunc-time` installs the `nunc` binary, which prints one fix.

```
nunc                 fast fix (42 sources)
nunc -v              per-source breakdown
nunc -t              thorough, 64 sources
nunc -p              paranoid, 128 sources
```

## Modes

All modes query every protocol enabled at compile time — more precise sources are never excluded.
Modes differ only in how many sources are queried.

| Mode        | Sources | Notes                                              |
|-------------|---------|----------------------------------------------------|
| `Fast`      | 42      | ~1s wall clock. Good enough for almost everything. |
| `Thorough`  | 64      | More diversity, tighter consensus.                 |
| `Paranoid`  | 128     | For when you really mean it.                       |
| `Custom(_)` | yours   | Full control over every parameter.                 |

## Sources

The default features are `https`, `ntp`, `nts` and `roughtime`. `smtp`, `ftp`, `time` and `daytime` are opt-in, and `full` enables all eight.

### HTTPS `Date:` headers *(default)*
Every HTTPS server returns a `Date:` header. The pool spans major CDNs, government sites, national broadcasters, universities, and central banks across dozens of countries and ASNs. Cache-busting headers are sent on every request to discourage stale CDN responses. Stale responses (where `Date` predates the measured RTT) are flagged as outliers by the consensus algorithm.

### NTP / SNTP *(feature = "ntp", default)*
Standard UDP time protocol. Unauthenticated, but included for volume and diversity. ~960 servers from the NTP Pool Project. Outlier rejection treats every protocol alike; the midpoint comes from the sources that are not HTTPS once three of them are in the consensus, since a `Date:` header carries whole seconds only.

### NTS *(feature = "nts", default)*, RFC 8915
Network Time Security. Full TLS 1.3 key exchange (port 4460) followed by AEAD-authenticated NTP over UDP (port 123). Uses `AEAD_AES_SIV_CMAC_256`, misuse-resistant and nonce-reuse safe. A valid NTS response proves the server holds keys derived from the TLS session, and it must echo the Unique Identifier and the transmit timestamp of the request it answers; a MITM on the UDP path cannot forge or replay it. Twelve servers in the bundled pool. Enabling `nts` enables `https`.

### SMTP banners *(feature = "smtp")*
SMTP servers emit a timestamped greeting before the client sends anything. The timestamp is fresh by definition — not a cached response. Port 25 is blocked by most consumer ISPs outbound; useful in datacenter environments.

### Roughtime *(feature = "roughtime", default)*, IETF draft
Cryptographic nonce binding, signed responses, built-in malfeasance proof. Three public servers included, each pinned by its Ed25519 public key. A reply is accepted only if the pinned key signs the delegation, the delegated key signs the response, the Merkle path proves the response commits to the nonce that was sent, and the timestamp lies inside the delegation's validity window.

### FTP banners, TIME and DAYTIME *(features = "ftp", "time", "daytime")*
Plain TCP, unauthenticated, no extra dependencies. `ftp` reads the date many servers put in their 220 greeting (221 servers in the bundled pool). `time` is RFC 868 on port 37 (5 servers). `daytime` is RFC 867 on port 13; the bundled pool has no DAYTIME servers, so it contributes only with a pool of your own in `Config::pool`.

## Instrumentation and threshold tuning

The consensus rejection threshold (`rejection_threshold_ms`) is set conservatively by default. The right value depends on your pool composition, network topology, and threat model. The distribution of raw timestamps across sources is expected to look roughly like a discrete Laplace — tight peak from well-behaved sources, long right tail from stale CDN responses and high-latency paths.

**Tune it empirically:**

```
cargo run --release --features "https,ntp,nts" --example instrument > observations.bin
```

The binary format is: per observation, `[i32 le delta_ms][hostname as ASCII][0x0A]`. Decode with the included `dump` example:

```
cargo run --example dump -- observations.bin
```

## Known limitations

- **RTT asymmetry**: the `rtt/2` correction assumes the packet took equal time in each direction. It didn't — the internet routes outbound and inbound paths independently, and the speed of light doesn't care about your topology. On asymmetric links (common on consumer broadband, worse on satellite) the true one-way delay is unknowable without a shared clock, which is exactly what we're trying to establish. The error is bounded by the path asymmetry and absorbed into the confidence interval; across many diverse sources it largely cancels.
- **Leap seconds**: servers handle leap seconds differently (step vs. 24h smear). During a leap second the consensus will show artificial spread of up to 1 second. Detect; do not attempt to correct.
- **CDN staleness**: some edge nodes serve cached responses with stale `Date:` headers. Detection is built in (timestamp predating RTT flags as outlier), but a sufficiently fresh stale response may pass. The consensus of many sources makes a single stale response statistically irrelevant.
- **UDP/123 filtering**: some ISPs and home routers intercept or filter UDP port 123. NTS-KE (TCP/4460) is unaffected; only the NTP exchange phase fails. On filtered networks NTS sources fall back to timeout and are excluded from consensus; HTTPS sources cover the gap.
- **System clock as fallback**: `nunc` does not discipline the system clock. It returns a timestamp you can compare against `SystemTime::now()` and act on the delta however you choose.

## License

MIT OR Apache-2.0
