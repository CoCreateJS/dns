# CoCreate DNS benchmark notes

This document preserves the detailed historical layout comparisons and records the current matched hierarchy benchmark. Results are local comparative measurements, not production capacity guarantees. They depend on Node.js, operating system, machine load, fixture size, and persistence mode.

### Current hierarchy comparison (two matched runs)

On Node 24.18.0, the harness used 100 zones, 16 address owners per zone,
300 requests per transport at concurrency 1 and 16, geographic metadata, and
fresh in-memory CoCreateDB fixtures. Each layout ran in a separate process;
layout order rotated between runs. The table reports medians. The same dataset
included A and AAAA destinations, with positive A/AAAA, HTTPS NODATA, NXDOMAIN,
and REFUSED queries. This is a local comparison, not a production capacity
claim.

| Layout | UDP QPS (16) | UDP p95 ms | TCP QPS (16) | TCP p95 ms | DB calls/query | Heap MiB | Trees |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy zone records | 1,112 | 20.0 | 786 | 27.8 | 2.39 | 22.8 | 202 |
| Legacy hostname/type arrays | 1,291 | 18.8 | 712 | 44.1 | 4.13 | 133.5 | 5,102 |
| Standard owner arrays, scalar | 1,054 | 34.6 | 701 | 39.4 | 4.34 | 82.2 | 1,802 |
| Standard owner arrays, combined A/AAAA | 1,055 | 32.4 | 704 | 38.7 | 4.34 | 85.8 | 1,802 |

The standard owner-array layouts used less heap and fewer Trees than the
legacy hostname/type layout in this fixture. Compared with legacy zone
records, scalar owner arrays had 5% lower UDP and 11% lower TCP throughput at
concurrency 16, with materially higher p95 latency and more DB calls. The
combined A/AAAA variant measured similarly. These results do not establish
that extraction introduces no performance regression; they show a measurable
latency and throughput cost for the new hierarchy in this workload.

Run `DNS_COMPARE_RUNS=3 npm run benchmark:hierarchy`. `DNS_COMPARE_SAMPLES`,
`DNS_COMPARE_ZONES`, and `DNS_COMPARE_OWNERS` set the matched workload size.
The separate child processes use the same Node executable, record metadata,
concurrency, and in-memory persistence; raw output includes per-run results
and update response metrics. Use `DNS_LOAD_PERSISTENCE=local` with
`test/dns/load.js` to measure disk writes for an individual layout.

### Historical mixed query load: legacy layouts

The load benchmark seeds 250 zones with 24 address owners per zone. Each phase
runs 600 queries on loopback with fresh client sockets. The mix is 70% positive
answers, 15% existing owners without the requested type, 10% missing owners,
and 5% unhosted names. A new query is sent when the prior one finishes, up to
the configured concurrency. The runner checks every response code, transaction
ID, and answer and authority counts. It reports p50, p95, and p99 plus p95
by response class.

Two runs on Node 24.18.0 completed all 9,600 requests with zero timeouts or
unexpected responses. Each cell shows the observed range across the two runs.

| In flight | UDP queries/s | UDP p95 (ms) | TCP queries/s | TCP p95 (ms) |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 625–705 | 2.7–3.0 | 457–575 | 2.6–3.5 |
| 4 | 698–748 | 9.7–10.6 | 546–588 | 9.2–13.5 |
| 16 | 851–875 | 25.7–27.5 | 556–580 | 43.6–48.2 |
| 64 | 769–993 | 89.4–140.4 | 614–644 | 117.6–130.3 |

Set `DNS_LOAD_ZONES`, `DNS_LOAD_OWNERS`, `DNS_LOAD_SAMPLES`, and
`DNS_LOAD_CONCURRENCY` (a comma-separated list) to rerun with a different
load. These are loopback measurements. The TCP results include opening a
connection for each query.

Set `DNS_LOAD_LAYOUT=hostname` to benchmark hostname databases and type
arrays against the same optimized CoCreateDB. `DNS_LOAD_PROFILE=routing`
adds a CNAME and delegation workload, with each case making up 5% of
requests and positive A requests making up 60%. Set
`DNS_LOAD_PROFILE=positive` to measure exact A hits by themselves or
`DNS_LOAD_PROFILE=nxdomain` to measure missing names in a hosted zone.

The comparison used 250 zones, 24 address owners per zone, and 16
requests in flight. Two runs per layout measured 4,000 UDP and 4,000 TCP
requests each. Every reply passed validation.

| Routing workload | Zone database and `records` | Hostname database and type array |
| --- | ---: | ---: |
| UDP queries/s | 1,197–1,209 | 327–332 |
| UDP p95 | 21.2–21.5 ms | 63.4–65.1 ms |
| TCP queries/s | 780–835 | 274–281 |
| TCP p95 | 29.9–30.3 ms | 75.3–76.8 ms |

With exact A hits alone, one run per layout measured 1,396 UDP queries/s
for the zone layout and 1,350 for the hostname layout. TCP measured
922 and 765 queries/s respectively.

With missing names alone, a 1,200-query phase at the same concurrency
measured 647 UDP queries/s at 37.6 ms p95 for the zone layout and 50
UDP queries/s at 339.1 ms p95 for the hostname layout. TCP measured
519 and 48 queries/s respectively. Both layouts returned the expected
`NXDOMAIN` responses throughout.

The hostname layout removes the owner and type filter from the RRset read.
It still reads the array catalogs to locate the apex SOA and check for
delegation. A typical exact hit takes four CoCreateDB calls in that layout
and two in the zone layout. Checking for an empty non-terminal can also
scan the shared database-name catalog, whereas the zone layout confines
that check to a single zone's records.

### Historical grouped RRset comparison

The primary comparison alternated two runs per layout against the optimized
CoCreateDB. Each run timed 8,000 UDP and 8,000 TCP queries on one process,
with 250 zones, 24 address owners per zone, one address per RRset, and 16
requests in flight. The query mix matched the previous speed test and TCP
opened a new connection per query. All 64,000 replies passed. The previous
1,375 UDP and 836 TCP queries/s reference is close to the repeated baseline.

| Transport and layout | Queries/s | p50 (ms) | p95 (ms) | p99 (ms) |
| --- | ---: | ---: | ---: | ---: |
| UDP, zone | 1,362–1,369 | 10.3–10.5 | 19.1–19.3 | 23.4–29.2 |
| UDP, grouped RRset | 1,257–1,353 | 10.8–10.9 | 19.9–21.9 | 24.4–44.3 |
| TCP, zone | 857–895 | 16.4–17.3 | 27.5–28.2 | 34.0–35.3 |
| TCP, grouped RRset | 813–875 | 16.9–17.9 | 29.4–30.3 | 33.2–38.6 |

The grouped layout used **3.60 DB calls per query** versus **2.65**. It
checks separate owner arrays for records and delegation boundaries. After
loading and indexing, zone versus grouped measured **33.2 versus 132.5 MiB**
of V8 heap, **502 versus 6,502** resident Trees, and **4,255 versus 39,755**
index roots. Summing catalog counts gave **46,752 versus 58,502** index
entries. RSS was about **156–157 versus 333–334 MiB**.

Each cell below lists zone / grouped results. These are single paired runs
of the same mixed workload, with 1,000–2,000 queries per transport.

| Zones × address owners × addresses | UDP queries/s | TCP queries/s | UDP p95 (ms) |
| --- | ---: | ---: | ---: |
| 25 × 8 × 1 | 1,093 / 1,035 | 763 / 647 | 26.3 / 23.5 |
| 25 × 96 × 1 | 1,125 / 1,114 | 711 / 693 | 21.5 / 21.1 |
| 25 × 24 × 8 | 955 / 1,057 | 664 / 679 | 23.4 / 23.8 |
| 12 × 16 × 64 | 338 / 702 | 288 / 540 | 65.7 / 35.2 |
| 12 × 12 × 16, local persistence | 740 / 913 | 541 / 632 | 30.9 / 24.7 |

At 64 addresses, grouping reduced index entries from **86,246 to 14,042**
and resident heap from **33.6 to 29.6 MiB**, while increasing index roots
from **209 to 13,433**. In the local persistence trial, loading the dataset
produced **2,585 writes / 1,219,172 bytes** for the zone layout and
**3,721 writes / 1,420,422 bytes** for the grouped layout. Updating one
address after indexing produced three writes in both cases, with
**9,324 versus 3,746 bytes** written. The corresponding JSON CRUD response
was **586 versus 907 bytes**, including a **109 versus 119 byte** mutation
section. At 64 addresses, the grouped response reached **1,963 bytes**.
These response sizes estimate payload cost. Peer transport, fan-out,
and remote application were outside the fixture.

Adding coordinates and server IDs with `DNS_LOAD_GEO=1` to an
eight-address workload with aliases and referrals gave **898 versus 959
UDP queries/s** and **647 versus 599 TCP queries/s**. The grouped version
used **55.6 MiB** of heap versus **21.6 MiB** for the zone layout.
Updating one address returned **1,348 versus 659 JSON bytes** in the
grouped and zone layouts respectively. This trial measured serving
metadata-bearing records. The tests exercise the selection hook separately.

The worker trial used 100 zones per independent process, 24 address
owners per zone, one address per RRset, and 16 requests in flight per
process. The two workers started their phases together and each used its
own DNS listener and in-memory CoCreateDB.

| Workers | UDP queries/s, zone / grouped | TCP queries/s, zone / grouped |
| ---: | ---: | ---: |
| 1 | 1,207 / 1,222 | 823 / 706 |
| 2 | 1,439 / 1,454 | 1,032 / 1,026 |

Reproduce with `DNS_LOAD_LAYOUT=zone` or `rrset`. Change the value count
with `DNS_LOAD_RRSET_SIZE`, use `DNS_LOAD_PERSISTENCE=local` for a
temporary filesystem fixture, and run `node --expose-gc test/dns/load.js`
to compare resident memory after garbage collection. Use
`DNS_LOAD_WORKERS=2 node test/dns/workers.js` for synchronized workers.

These measurements record historical behavior of the pre-standard hierarchy.
They are context only; use the matched hierarchy benchmark below to compare
the current default against legacy layouts.

### Historical relative hostname and type array comparison

Run the exact hierarchy against the existing layout with the same
optimized CoCreateDB:

```sh
DNS_LOAD_LAYOUT=zone DNS_LOAD_SAMPLES=8000 DNS_LOAD_CONCURRENCY=16 node --expose-gc test/dns/load.js
DNS_LOAD_LAYOUT=hostname-type DNS_LOAD_SAMPLES=8000 DNS_LOAD_CONCURRENCY=16 node --expose-gc test/dns/load.js
```

The comparison alternated two runs per layout on one Node.js process with
250 zones, 24 address owners per zone, and one address per RRset. Each run
measured 8,000 UDP and 8,000 TCP queries using the original mixed workload.
Each layout returned all 32,000 expected replies.

| Transport and layout | Queries/s | p50 (ms) | p95 (ms) | p99 (ms) |
| --- | ---: | ---: | ---: | ---: |
| UDP, zone | 1,328–1,369 | 10.5–10.7 | 19.5–20.0 | 24.5–27.8 |
| UDP, hostname and type | 1,219–1,225 | 11.8–12.1 | 21.5–21.9 | 28.0–28.3 |
| TCP, zone | 834–876 | 16.8–17.6 | 28.2–29.0 | 33.2–34.8 |
| TCP, hostname and type | 773–784 | 18.7–18.9 | 31.5–31.8 | 39.3–40.0 |

The nested layout used **4.20 DB calls per query** versus **2.65** in
the zone layout. A representative positive request uses one metadata read
for zones, two array catalog reads for the apex and requested hostname,
and one direct read of the type array. The additional catalogs and Trees
cost more than the field predicates did in the zone layout.

After seeding and indexing, the zone and nested layouts used **33.1
versus 206 MiB** of V8 heap, **502 versus 12,752** resident Trees,
**4,255 versus 52,255** index roots, and **46,752 versus 71,002** index
entries. V8 heap was measured after an explicit garbage collection.

The exact A hit profile at the same zone density measured **1,408 versus
1,206 UDP queries/s** and **817 versus 721 TCP queries/s**, comparing zone
with nested hostname and type. Each exact hit used two or four DB calls
respectively. UDP p95 was **17.2 versus 24.0 ms**.

With eight addresses per RRset, 25 zones, 24 address owners per zone,
and a routing mix that included aliases and referrals, one paired trial
showed a different result:

| Layout | UDP queries/s | TCP queries/s | UDP p95 (ms) | DB calls/query |
| --- | ---: | ---: | ---: | ---: |
| Zone and records | 932 | 586 | 26.5 | 2.80 |
| Grouped RRset | 976 | 652 | 27.5 | 3.85 |
| Relative hostname and type | 1,017 | 714 | 23.5 | 4.50 |

The local persistence trial used 12 zones, 12 address owners per zone,
and 16 addresses per RRset. The zone and nested layouts made **2,585
versus 4,349** filesystem writes during seeding and wrote **1,219,172
versus 1,551,851 bytes**. Updating one address wrote **9,324 versus 2,023
bytes**, with three writes in both layouts. The response still contained
one record in both layouts, with the same **109-byte** JSON mutation
section.


## Distributed architecture and geographic selection

CoCreate DNS is initialized once in the CoCreate Server primary process. It uses that server's shared database and configuration interfaces. CoCreate Cluster continues to own worker and mesh orchestration; DNS does not create another mesh or duplicate CoCreateDB. Deployments that run multiple independent server primaries can use the same persisted zone data and configuration, while the existing CoCreate deployment and network layer determines where queries reach a DNS listener.

For dynamic A/AAAA selection, attach `server.selectDnsRecords({ request, client, records })` before DNS initialization. Return a nonempty subset of the supplied answer records to choose addresses by resolver IP, EDNS Client Subnet, geographic metadata, health, or application policy. Return `undefined` to retain the entire RRset. The callback cannot introduce records that were not in the authoritative RRset, and DNSSEC-OK queries bypass it. EDNS Client Subnet is parsed and echoed with scope information when used by the selector.

The selector is an extension point; CoCreate DNS does not fetch geolocation databases or infer coordinates by itself. Keep routing inputs and policy in the shared server context or application services.

## Performance and benchmarks

DNS includes a focused microbenchmark (`node test/dns/benchmark.js`), a configurable end-to-end load harness (`node test/dns/load.js`), and a synchronized multi-process harness (`node test/dns/workers.js`). These use loopback sockets and an isolated CoCreateDB fixture. They measure local encode/decode, resolution, UDP/TCP, database layouts, RRset sizes, routing callbacks, persistence modes, and concurrency. Results depend on Node.js, operating system, storage mode, and machine load; these harnesses are comparative local measurements, not production capacity guarantees.

Defaults include 250 zones, 24 owners per zone, 600 requests per concurrency level, and concurrency levels 1, 4, 16, and 64. The hierarchy comparison runs matched fresh in-memory fixtures for zone, hostname/type, scalar hostname records, and combined A/AAAA records; it reports median throughput, latency percentiles, DB calls, resident indexes and Trees, update response size, and persistence write metrics where enabled by the load harness. Historical tables above describe older implementations. Results depend on Node.js, operating system, storage mode, and machine load; these harnesses compare local configurations and do not establish production capacity.
