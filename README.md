# CoCreate DNS

CoCreate DNS is a **distributed, database-driven authoritative DNS engine and DNS-stage application traffic placement layer**. Use it directly with a database adapter, or deploy it through CoCreate Server and Cluster as DNS-serving infrastructure that can scale with CoCreate Autoscaler. A cluster can be dedicated to DNS, combine DNS and application workloads, or run a broader set of services.

Traditional authoritative DNS answers from zone data. CoCreate DNS also supports choosing which eligible destinations to return. A DNS node may return its own address, another node's address, or multiple addresses. The client then connects directly to the selected application node. The destination may be part of the same CoCreate cluster or any other infrastructure.

## Key capabilities

- **Distributed authoritative DNS:** deploy one DNS node or a CoCreate Cluster of DNS-serving nodes backed by CoCreateDB's distributed data capabilities.
- **Horizontal, automatic scaling:** use CoCreate Server, Cluster, and Autoscaler to deploy and scale DNS-serving nodes. Those nodes may be dedicated to DNS or also serve applications, databases, and other services.
- **GeoDNS inputs:** the selection hook receives the client address and decoded EDNS Client Subnet information, and records can carry geographic metadata.
- **Application traffic placement:** choose among addresses already present in the authoritative A or AAAA answer.
- **Dynamic routing policy:** select destinations using location, health, capacity, eligibility, or custom metadata made available to the hook.
- **Direct client connectivity:** DNS returns one or more application IP addresses; the client opens its application connection to a returned address.
- **Database-driven records:** zones and records are ordinary CoCreateDB data, managed with standard CRUD operations.
- **UDP and TCP authoritative service:** supports DNS message handling, EDNS, truncation, TCP fallback, referrals, glue, negative answers, and common record types.

CoCreate DNS is the authoritative DNS and destination-selection part of this system. CoCreateDB supplies distributed record storage; CoCreate Server and Cluster provide the server and cluster runtime; Autoscaler manages infrastructure scaling. Together, these modules can form an automatically scaling DNS cluster, whether DNS is the cluster's sole workload or shares each node with applications and other services. Routing policy can use the records and infrastructure information available to the deployment. See [Infrastructure integration](#infrastructure-integration) and [Routing and GeoDNS](#routing-and-geodns).

## Distributed DNS architecture

Each CoCreate Server worker initializes DNS and starts the shared UDP and TCP listeners, so queries can be resolved by any worker. In single-process mode, the primary also serves as the worker and starts DNS itself. CoCreateDB provides distributed storage and data synchronization; CoCreate Cluster supplies the clustered server runtime and CoCreate Socket networking used by the wider CoCreate deployment. Multiple DNS nodes can therefore answer from the distributed DNS data. CoCreate DNS does not need to forward each query through a central resolver node.

```text
                         ┌──────────────────────────┐
Client ── DNS query ───► │ CoCreate DNS node A      │
                         │ authoritative resolution │
                         └────────────┬─────────────┘
                                      │ CoCreateDB read
                         ┌────────────▼─────────────┐
                         │ storage=dns, zone data   │
                         └──────────────────────────┘

       CoCreateDB distributes zone data to DNS-serving nodes.
```

A CoCreate deployment can distribute nodes across geographic regions, availability zones, cloud providers, dedicated servers, and independently managed infrastructure. Scale DNS capacity by adding DNS-serving nodes. Scale application capacity by adding application destinations. A cluster may do both with the same nodes or use dedicated DNS nodes to direct traffic to a separate application fleet.

### Choose the role of each node

The CoCreate Server and Cluster primitives stay the same; deployment configuration and enabled services determine what a cluster does:

| Deployment | Node behavior |
| --- | --- |
| DNS cluster | Nodes run authoritative DNS and the supporting database, cluster, scaling, monitoring, and operational services needed for the deployment. DNS can be the cluster's sole application workload. |
| DNS and application cluster | Each node can answer DNS and serve application requests. When eligible, the DNS policy can return that node's IP address. |
| DNS routing cluster | DNS nodes answer queries and select destinations on other nodes, without carrying the clients' application traffic. |
| Full service node | A node can combine DNS, application services, a database, and other enabled CoCreate services. |

These roles can be combined or changed as the deployment evolves. A DNS cluster does not have to serve applications, and a CoCreate Server used for DNS does not become a different kind of server.

## DNS-based application load balancing

DNS-based placement happens while the client resolves a hostname, before it establishes an application connection. For a positive A or AAAA response, `server.selectDnsRecords` may choose a nonempty subset of the address records already found in CoCreateDB. It can retain this DNS node's address when it is also an eligible application destination, choose another node's address, or return multiple eligible addresses. CoCreate DNS does not add addresses that are absent from the authoritative answer.

```text
                 DNS Query
Client ─────────────────────────► CoCreate DNS Node
                                           │
                                  Destination Selection
                                           │
Client ◄──────────────────────── Selected IP address(es)
  │
  │       Direct application connection
  └─────────────────────────────► Selected Application Node(s)
```

A DNS node can return its own IP when that node also serves the application and is eligible, another node's IP when policy prefers that destination, or several records when multiple choices are appropriate. The client uses DNS results to connect directly to the selected application destination; application traffic is not proxied through the DNS node. A cluster dedicated to DNS can use this pattern to provide DNS and traffic placement without hosting the destination applications itself.

This placement can reduce intermediary bandwidth, CPU, memory, infrastructure cost, and network hops when it replaces application-level proxying. Each DNS-serving node can make the selection decision, using the distributed DNS records and infrastructure information available to the deployment. DNS caching means a decision is not reconsidered for every application request: clients and recursive resolvers may reuse an answer until its TTL expires, and some clients may cache longer. Choose TTLs and destination eligibility policies with that behavior in mind. DNS answers are not a substitute for application health checks or connection retry handling.

`server.isDNS` and `server.isProxy` are optional feature configuration: each is enabled unless explicitly `false`. DNS reads `isDNS` from shared configuration during initialization when `server.isDNS` was not set by the host; TCP does the same for `isProxy`. `server.isDNS = false` disables DNS listeners on that process. `server.isProxy = false` disables TCP proxy behavior and its telemetry policy. These settings are separate from the dynamic `server.state.isDNS` and `server.state.isProxy` flags. State can change them with `await server.state.dns(true)` and `await server.state.proxy(true)`. When dynamic state marks a node DNS-only or actively proxying, CoCreate DNS removes that node's own IP from A and AAAA application answers, then applies any `server.selectDnsRecords` hook to the remaining records. The primary publishes configured properties and dynamic State separately so TCP forwarding can avoid DNS-only destinations and proxy-to-proxy loops.

```js
server.isDNS = false;
server.isProxy = false;

// Dynamic state may be changed by Cluster State or operational controls.
server.state.isDNS = false;
server.state.isProxy = false;
```

### Routing and GeoDNS

Install a selector on the shared CoCreate Server context. The hook receives the DNS `request`, resolver `client`, and authoritative `records`. In a CoCreate Server deployment, the selector can use the services and distributed data available to that node:

```js
server.selectDnsRecords = ({ request, client, records }) => {
    const clientLocation = lookupClientLocation({
        address: client?.address,
        subnet: request.clientSubnet
    });
    const selected = rankEligibleDestinations(records, {
        clientLocation,
        serverInventory,
        capacityMetrics
    });
    return selected.length ? selected : undefined;
};
```

`lookupClientLocation` and `rankEligibleDestinations` above represent the deployment's routing policy. The policy may use geographic proximity, availability, capacity, server eligibility, region, provider, or custom record metadata, including inventory or telemetry exposed by CoCreate services. If it returns `undefined`, DNS keeps the full answer. A selector must return a nonempty subset of the supplied records; returning an empty list or adding another record produces `SERVFAIL`. Selection applies to positive A and AAAA responses and is bypassed for DNSSEC-OK requests.

CoCreate DNS parses EDNS Client Subnet and passes it to the selector. Routing policy can draw on geographic data, server inventory, and telemetry available in the deployed stack. Coordinates and other routing fields can also be stored on DNS record objects. The same selection mechanism works whether the DNS node also serves applications or only directs clients to other nodes.

## Infrastructure integration

- **CoCreate DNS** handles authoritative UDP/TCP queries, reads zone records, and applies the configured A/AAAA selection policy.
- **CoCreateDB** stores and distributes authoritative zone data as ordinary records in the `dns` storage. DNS uses standard reads; record changes use standard database operations.
- **CoCreate Cluster** provides the server/worker lifecycle, cluster orchestration, and CoCreate Socket mesh communication used by the deployment. A managed cluster can be dedicated to DNS, run DNS and applications together, or include additional services.
- **CoCreate Server** composes CoCreateDB, Cluster, DNS, Autoscaler, and the other enabled services. Worker processes initialize DNS, and Node's shared cluster handles distribute queries across workers. In single-process mode, the primary owns that worker role.
- **CoCreate Autoscaler** uses cluster configuration, server inventory, telemetry, capacity thresholds, and geographic/provider information to scale the managed infrastructure. DNS-serving nodes can therefore scale as part of the cluster. Routing decisions use the DNS records and selection policy available to those nodes; update records or routing inputs as required by the deployment's lifecycle.

Together these modules support a distributed, auto-scaling DNS deployment. You can dedicate a cluster to DNS or combine DNS with application, database, notification, user, cron, and other workloads as needed. The DNS role and the application role are deployment choices on the same server infrastructure, not separate product boundaries.

## Database-driven DNS

The default schema uses standard CoCreateDB roots with one database per zone and one array per relative owner name. Each record is a regular database object.

```text
dns
└── cocreate.io                 database (zone)
    ├── @                       array (zone apex)
    │   ├── SOA
    │   ├── NS
    │   └── A
    ├── app                     array (app.cocreate.io)
    │   ├── A
    │   ├── AAAA
    │   └── HTTPS
    └── www                     array (www.cocreate.io)
        └── CNAME
```

Use lowercase zone and owner names without trailing dots. Store the apex in `@`, wildcard owners as `*` or `*.api`, and nested owners as relative names such as `dev.api`. Store internationalized names in ASCII IDNA form. Each zone should include an apex SOA and NS set. The resolver selects the most specific authoritative zone and scopes owner and empty-nonterminal checks to that zone.

A single A record is a normal object:

```json
{ "type": "A", "ttl": 60, "data": "192.0.2.10", "serverId": "region-east-1" }
```

A combined A/AAAA object can keep shared destination metadata while storing each family and TTL independently:

```json
{
  "type": ["A", "AAAA"],
  "ttl": { "A": 30, "AAAA": 30 },
  "data": { "A": "192.0.2.10", "AAAA": "2001:db8::10" },
  "serverId": "region-east-1",
  "region": "us-east"
}
```

The `type` membership query can match either a scalar type or an array-valued type. DNS separates combined records into individual resource records before applying the selector and encoding the answer. Standard CRUD operations can create, query, update, and delete records:

```js
const owner = {
    organizationId,
    storage: 'dns',
    database: 'cocreate.io',
    array: 'app'
};

await server.db.execute({
    ...owner,
    execute: 'db.object.create',
    object: {
        type: ['A', 'AAAA'],
        ttl: { A: 30, AAAA: 30 },
        data: { A: '192.0.2.10', AAAA: '2001:db8::10' },
        serverId: 'region-east-1',
        region: 'us-east'
    }
});

const result = await server.db.execute({
    ...owner,
    execute: 'db.object.read',
    filter: { query: { type: { $in: ['A', 'AAAA'] } } }
});
```

Records can be changed independently with `db.object.update` and removed with `db.object.delete`. Changes are visible according to CoCreateDB's persistence and synchronization behavior; DNS itself does not propagate updates between independent databases.

## DNS record support

The query type determines which type values DNS filters for in the owner array. Mnemonic names, decimal strings, numeric codes, and `TYPE<number>` identifiers are accepted. Common records include A, AAAA, CNAME, DNAME, NS, PTR, SOA, MX, TXT, SRV, CAA, URI, and NAPTR. HTTPS and SVCB records are supported, along with DNSSEC records such as DS, DNSKEY, RRSIG, NSEC, NSEC3, and their related types.

Structured codecs cover these common formats. Other ordinary resource record types can be stored with the numeric code or `TYPE<number>` and complete RFC 3597 wire data in `rdataHex`. This allows unknown and future record types to be returned without adding a dedicated structured codec. Embedded domain names in raw RDATA must use uncompressed wire names.

`ANY` returns a matching RRset. AXFR and IXFR are refused. The service can serve stored DNSSEC records; it does not sign zones or generate DNSSEC proofs. See [record data formats](docs/record-types.md) for codec-specific fields.

## Installation and initialization

CoCreate DNS can be used as a module with a database adapter, or as part of the integrated CoCreate Server and Cluster stack. Install the package in a CoCreate Server project:

```sh
npm install @cocreate/dns @cocreate/tcp @cocreate/udp
```

CoCreate Server initializes the package wherever `server.isWorker` is true, after `server.db`, `server.config`, `server.tcp`, `server.udp`, and `server.organizationId` are ready. DNS registers its own TCP and UDP listeners through those transports. In zero-worker mode, the primary is also the worker. For a custom bootstrap, use the same shared server context:

```js
server.dns = await (await import('@cocreate/dns')).default.init(server);
```

DNS is enabled by default; set `server.isDNS = false` or `dns.enabled = false` to disable the listener. Example CoCreate Config:

```js
{
  dns: {
    enabled: true,
    addresses: ['0.0.0.0', '::'],
    port: 53,
    platformOrganizationId: 'platform-organization-id',
    defaultTTL: 60,
    maxUdpSize: 1232
  }
}
```

`addresses` accepts one IP address or a list; `address` is accepted as an alias. Dual-stack address lists use a dual-stack wildcard listener. `platformOrganizationId` selects the organization that owns DNS data and defaults to the server organization. Local DNS config is merged with `server.config.query('dns')`, whose returned values take precedence. `defaultTTL` is used only when a record has no TTL; an explicit value of zero is retained. `maxUdpSize` controls the advertised UDP response size and must be from 512 through 65507 bytes.

### Record-level upstream forwarding

DNS records may declare an upstream UDP destination. The record's `domain` can name an exact owner or a wildcard owner such as `*.example.com`. The wildcard `type: '*'` is an internal matching rule and is never emitted as a DNS protocol type.

```js
[
  { domain: 'example.com', type: 'A', value: '192.0.2.10' },
  { domain: 'example.com', type: 'MX', udp: { host: '192.0.2.20', port: 53 } },
  { domain: 'example.com', type: '*', udp: { host: '192.0.2.30', port: 53 } }
]
```

For the same matched domain, an exact type record takes precedence over `'*'`. An exact local record without `udp` therefore continues through local resolution; an exact upstream record forwards that type; and `'*'` forwards types with no exact record. DNS checks more specific exact or wildcard owners before parent domains. Records without `udp` stay on the existing authoritative resolver path.

A record can provide an ordered list of UDP destinations to support fallback between upstreams:

```js
{ domain: 'external.test', type: '*', udp: [
  { host: '192.0.2.53', port: 53 },
  { host: '192.0.2.54', port: 53, timeout: 2000 }
] }
```

DNS sends the original query datagram through `server.udp.send()`, validates the transaction ID and question, and retries truncated upstream replies over TCP. It returns a fitting UDP reply unchanged and applies DNS truncation rules when the response exceeds the request's size limit.

### Use CoCreate DNS with another database

The initializer depends on the `server.db.execute` interface, not on a concrete database class. To use another database, provide an adapter that translates DNS's read envelopes into that database's queries and maps its results into the expected response shape. With the default `hostname-records` layout, the adapter handles `db.database.read` responses as `{ success, database }`, `db.object.read` as `{ success, object }`, and `db.array.read` as `{ success, array }`. Keep the ordinary CoCreateDB hierarchy and query semantics, or provide a compatible mapping for them.

```js
import { DNS } from '@cocreate/dns';

const serverContext = {
    organizationId: 'dns-service',
    db: {
        execute: request => myDatabaseAdapter.execute(request)
    },
    config: {
        get: async key => key === 'dns' ? {
            enabled: true,
            addresses: ['0.0.0.0', '::'],
            port: 53
        } : undefined
    }
};

const dns = await DNS(serverContext);
await dns.start();
```

The adapter can connect to a single database or a distributed database deployment. DNS uses the same query interface in either case; the underlying database and server deployment determine how records are stored, distributed, and made available to DNS nodes.

## Usage examples

### Resolve a query in-process

```js
import { DNS, decode } from '@cocreate/dns';

const dns = await DNS(server);
const question = decode(queryPacket);
const result = await dns.resolve(question, { address: '203.0.113.25' });
```

### Run listeners

Initializing CoCreate DNS opens UDP and TCP listeners on the configured addresses and port unless `server.isDNS` or `dns.enabled` is explicitly `false`. TCP uses DNS two-byte message framing and supports pipelined requests. Listeners start during initialization; a separate `start()` call is unnecessary. `stop()` closes listeners and active connections and can be called repeatedly. The module registers its own shutdown cleanup.

For address selection, set `server.selectDnsRecords` on the shared server context. A policy should return only currently eligible records already in `records`; return `undefined` when it has no preference and the full RRset is safe to return.

## API reference

The package root exports the default initializer `{ init }` and the named `DNS`, `decode`, `decodeMessage`, and `encode` utilities. DNS listeners start automatically during initialization; a separate `start()` call is unnecessary.

| API | Purpose |
| --- | --- |
| `DNS(server)` | Named initializer: attach the shared CoCreate Server context and return the service API. |
| `default.init(server)` | Default export initializer with the same behavior as `DNS(server)`. |
| `dns.start()` | Bind enabled UDP and TCP listeners; safe to call repeatedly. |
| `dns.stop()` | Close listeners and active TCP connections. |
| `dns.resolve(request, client)` | Resolve a decoded request; returns `rcode`, `aa`, and applicable answer, authority, and additional sections. |
| `decode(buffer)` | Decode one DNS query, including EDNS and Client Subnet information. |
| `decodeMessage(buffer)` | Decode a complete DNS message and its answer sections; unknown RDATA is exposed as hex. |
| `encode(question, result)` | Encode a DNS response. Pass `transport: 'tcp'` for the TCP size limit; the TCP listener adds the frame. |

The error event `dnsError` is emitted on the server context when a query fails during resolution, encoding, or transport handling.

## Performance

The verified hierarchy comparison ran on Node 24.18.0 with 100 zones, 16 address owners per zone, 300 queries per transport/concurrency, mixed A/AAAA, NODATA, NXDOMAIN, and REFUSED traffic, and in-memory CoCreateDB. Across two matched runs at concurrency 16, the standard owner-array layout measured about **1,055 UDP queries/s** (p95 **32–35 ms**) and **704 TCP queries/s** (p95 **39 ms**). A positive mixed-workload request used about **4.34 CoCreateDB calls/query**. These results demonstrate local resolution and indexed filtering at this fixture size; they do not predict production capacity or establish parity with the legacy zone layout.

Detailed methodology, historical comparisons, memory/tree counts, persistence trials, and reproduction commands are in [benchmark notes](docs/benchmarks.md). DNS nodes can scale independently, and lightweight DNS-stage placement avoids proxying application payloads through those nodes. Actual capacity depends on CoCreateDB, hardware, network, record count, and workload.

## Testing and development

From the CoCreateJS workspace with `modules/db` and `modules/dns` checked out:

```sh
npm test
npm run benchmark
npm run benchmark:load
DNS_COMPARE_RUNS=3 npm run benchmark:hierarchy
DNS_LOAD_WORKERS=2 npm run benchmark:workers
```

The tests use an isolated CoCreateDB runtime and loopback IPv4/IPv6 UDP and TCP sockets. They cover the supported storage layouts, combined/scalar/numeric types, structured and raw RDATA, zone delegation, CNAME/DNAME, wildcard names and record types, selective upstream forwarding, EDNS, truncation, listener lifecycle, and `dig` interoperability when available. The benchmark runners are comparative local tools; the worker harness starts independent DNS processes and databases and does not measure shared-database replication.

## License

CoCreate DNS is distributed under the GNU Affero General Public License v3. See [LICENSE](LICENSE).
