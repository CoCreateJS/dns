import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const positive = (name, fallback) => {
    const value = Number(process.env[name] ?? fallback);
    if (!Number.isSafeInteger(value) || value < 1) throw Error(`${name} must be a positive integer`);
    return value;
};

// Each child gets a fresh DB runtime. Layout order rotates each run to reduce
// warm-up and machine-load bias while keeping seed/workload settings identical.
const runs = positive('DNS_COMPARE_RUNS', 3);
const samples = positive('DNS_COMPARE_SAMPLES', 300);
const zones = positive('DNS_COMPARE_ZONES', 100);
const owners = positive('DNS_COMPARE_OWNERS', 16);
const concurrent = Math.min(16, samples);
const concurrency = [...new Set([1, concurrent])];
const layouts = ['zone', 'hostname-type', 'hostname-records', 'hostname-records-combined'];
const results = Object.fromEntries(layouts.map(layout => [layout, []]));
const script = fileURLToPath(new URL('./load.js', import.meta.url));

for (let run = 0; run < runs; run++) {
    for (let offset = 0; offset < layouts.length; offset++) {
        const layout = layouts[(offset + run) % layouts.length];
        const output = execFileSync(process.execPath, [script], {
            encoding: 'utf8',
            env: { ...process.env, DNS_LOAD_LAYOUT: layout, DNS_LOAD_PROFILE: 'mixed',
                DNS_LOAD_ZONES: String(zones), DNS_LOAD_OWNERS: String(owners),
                DNS_LOAD_SAMPLES: String(samples), DNS_LOAD_CONCURRENCY: concurrency.join(','),
                DNS_LOAD_PERSISTENCE: 'memory', DNS_LOAD_GEO: '1' },
            maxBuffer: 16 * 1024 * 1024
        });
        results[layout].push(JSON.parse(output));
    }
}

const median = numbers => {
    const sorted = numbers.slice().sort((a, b) => a - b);
    const middle = Math.floor(sorted.length / 2);
    return sorted.length % 2 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2;
};
const summary = Object.fromEntries(Object.entries(results).map(([layout, rows]) => [layout, {
    runs,
    resident: Object.fromEntries(['rssBytes', 'heapUsedBytes', 'trees', 'indexRoots', 'indexEntries']
        .map(field => [field, median(rows.map(row => row.resident[field]))])),
    seedWrites: Object.fromEntries(['count', 'bytes'].map(field => [field, median(rows.map(row => row.seedWrites[field]))])),
    update: Object.fromEntries(['fileWrites', 'bytesWritten', 'responseBytes']
        .map(field => [field, median(rows.map(row => row.update[field]))])),
    transports: Object.fromEntries(['udp', 'tcp'].map(transport => [transport,
        Object.fromEntries(concurrency.map(concurrency => {
            const phases = rows.flatMap(row => row.results.filter(result => result.transport === transport
                && result.concurrency === concurrency));
            return [String(concurrency), {
                queriesPerSecond: median(phases.map(phase => phase.queriesPerSecond)),
                p50ms: median(phases.map(phase => phase.p50ms)),
                p95ms: median(phases.map(phase => phase.p95ms)),
                p99ms: median(phases.map(phase => phase.p99ms)),
                dbCallsPerQuery: Number(median(phases.map(phase => phase.dbCalls / phase.completed)).toFixed(3))
            }];
        }))]))
    }
]));

console.log(JSON.stringify({ node: process.version, method: 'matched fresh in-memory CoCreateDB; median of repeated runs',
    zones, addressOwnersPerZone: owners, samplesPerTransportAndConcurrency: samples,
    concurrency, geographicMetadata: true, persistence: 'memory', summary, raw: results }, null, 2));
