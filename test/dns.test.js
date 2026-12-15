import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import dgram from 'node:dgram';
import { once } from 'node:events';
import { promisify } from 'node:util';
import test from 'node:test';
import { decode, decodeMessage, encode } from '../src/index.js';
import { fixture, query, scope, soa, tcp, udp, zone } from './dns/fixture.js';

const run = promisify(execFile);
const flags = packet => packet.readUInt16BE(2);
const rr = (name, type, data, ttl = 90) => ({ name, type, data, ttl });
const hasDig = await run('dig', ['-v']).then(() => true, () => false);
const records = [
    rr(zone, 'SOA', soa), rr(zone, 'NS', 'ns.example.test'),
    rr('www.example.test', 'A', '192.0.2.10'), rr('www.example.test', 'A', '192.0.2.11'),
    rr('www.example.test', 'AAAA', '2001:db8::10'), rr('txt.example.test', 'TXT', ['hello', 'world']),
    rr('one.example.test', 'CNAME', 'two.example.test'),
    rr('two.example.test', 'CNAME', 'www.example.test'),
    rr('external.example.test', 'CNAME', 'www.other.test'),
    rr('loop.example.test', 'CNAME', 'loop.example.test'),
    rr('*.example.test', 'A', '192.0.2.55'),
    rr('*.alias.example.test', 'CNAME', 'www.example.test'),
    rr('leaf.block.example.test', 'TXT', 'known descendant'),
    rr('branch.example.test', 'NS', 'ns.branch.example.test'),
    rr('branch.example.test', 'NS', 'ns.outside.test'),
    rr('ns.branch.example.test', 'A', '192.0.2.53'),
    rr('ns.outside.test', 'A', '192.0.2.66'),
    { ...rr('child.example.test', 'NS', 'ns.parent.test'), zone },
    { ...rr('child.example.test', 'DS', { keyTag: 123, algorithm: 13, digestType: 2, digest: 'ab'.repeat(32) }), zone },
    rr('rewritten.example.test', 'DNAME', 'other.test'),
    rr('mx.example.test', 'MX', { preference: 10, exchange: 'www.example.test' }),
    rr('ptr.example.test', 'PTR', 'www.example.test'),
    rr('_service._tcp.example.test', 'SRV', { priority: 1, weight: 2, port: 443, target: 'www.example.test' }),
    rr('caa.example.test', 'CAA', { flags: 0, tag: 'issue', value: 'ca.example' }),
    rr('svcb.example.test', 'SVCB', { priority: 1, target: '.', params: { ipv6hint: ['2001:db8::1'], port: 443, alpn: ['h2', 'h3'], ipv4hint: ['192.0.2.1'], mandatory: ['port', 'alpn'] } }),
    rr('https.example.test', 'HTTPS', { priority: 1, target: '.', params: { alpn: ['h3'] } }),
    rr('ds.example.test', 'DS', { keyTag: 123, algorithm: 13, digestType: 2, digest: 'ab'.repeat(32) }),
    rr('key.example.test', 'DNSKEY', { flags: 257, algorithm: 13, publicKey: Buffer.alloc(64, 1).toString('base64') }),
    rr('ssh.example.test', 'SSHFP', { algorithm: 4, fingerprintType: 2, fingerprint: 'ab'.repeat(32) }),
    rr('tlsa.example.test', 'TLSA', { usage: 3, selector: 1, matchingType: 1, associationData: 'ab'.repeat(32) }),
    rr('naptr.example.test', 'NAPTR', { order: 1, preference: 2, flags: 'S', services: 'SIP+D2U', regexp: '', replacement: 'www.example.test' }),
    rr('uri.example.test', 'URI', { priority: 1, weight: 2, target: 'https://www.example.test' }),
    rr('hinfo.example.test', 'HINFO', { cpu: 'x86_64', os: 'Linux' }),
    rr('rp.example.test', 'RP', { mbox: 'hostmaster.example.test', txt: 'info.example.test' }),
    rr('cert.example.test', 'CERT', { certType: 1, keyTag: 123, algorithm: 13, certificate: 'AQID' }),
    rr('sig.example.test', 'RRSIG', { typeCovered: 'A', algorithm: 13, labels: 2, originalTTL: 60,
        expiration: 2000000000, inception: 1900000000, keyTag: 123, signerName: zone, signature: 'AQID' }),
    rr('nsec.example.test', 'NSEC', { nextDomain: 'next.example.test', types: ['A', 'AAAA', 'RRSIG', 65000] }),
    rr('nsec3.example.test', 'NSEC3', { hashAlgorithm: 1, flags: 0, iterations: 2, salt: 'abcd',
        nextHashedOwnerName: '0123456789abcdefghijklmnopqrstuv', types: ['A', 'NS'] }),
    rr('nsec3param.example.test', 'NSEC3PARAM', { hashAlgorithm: 1, flags: 0, iterations: 2, salt: 'abcd' }),
    rr('cds.example.test', 'CDS', { keyTag: 123, algorithm: 13, digestType: 2, digest: 'ab'.repeat(32) }),
    rr('cdnskey.example.test', 'CDNSKEY', { flags: 257, protocol: 3, algorithm: 13, publicKey: Buffer.alloc(64, 1).toString('base64') }),
    rr('smimea.example.test', 'SMIMEA', { usage: 3, selector: 1, matchingType: 1, associationData: 'ab'.repeat(32) }),
    rr('openpgp.example.test', 'OPENPGPKEY', 'AQID'),
    { name: 'raw.example.test', type: 'TYPE65280', ttl: 90, rdataHex: '0102aabb' },
    ...Array.from({ length: 16 }, (_, i) => rr('large.example.test', 'TXT', String(i).padStart(2, '0') + 'x'.repeat(240)))
];

for (const layout of ['zone', 'hostname', 'rrset', 'hostname-type', 'hostname-records'])
test(`authoritative DNS over UDP, IPv6 and fragmented/pipelined TCP with real ServerDB (${layout})`, async t => {
    const env = await fixture(undefined, layout);
    t.after(env.close);
    await env.put(zone, records);
    await env.put('other.test', [rr('other.test', 'SOA', soa), rr('www.other.test', 'A', '192.0.2.20')]);
    await env.put('child.example.test', [
        rr('child.example.test', 'SOA', soa),
        { ...rr('child.example.test', 'NS', 'ns.child.example.test'), zone: 'child.example.test' },
        rr('www.child.example.test', 'A', '192.0.2.30')
    ]);
    await env.ready();
    const lookup = (name, type = 1) => env.dns.resolve(decode(query(name, type)));
    const requests = [];
    const executeRead = env.server.db.execute;
    env.server.db.execute = request => { requests.push(request); return executeRead(request); };
    const answer = await lookup('WWW.Example.Test.');
    env.server.db.execute = executeRead;
    assert.deepEqual(answer.answers.map(x => x.data).sort(), ['192.0.2.10', '192.0.2.11']);
    if (layout === 'zone') assert.deepEqual(env.calls, ['db.database.read', 'db.object.read']);
    else if (layout === 'hostname') {
        assert.deepEqual(env.calls, ['db.database.read', 'db.array.read', 'db.array.read', 'db.object.read']);
        const { database, array, filter } = requests.at(-1);
        assert.deepEqual({ database, array, filter }, { database: 'www.example.test', array: 'A', filter: { limit: 0 } });
    } else if (layout === 'rrset') {
        assert.deepEqual(env.calls, ['db.database.read', 'db.object.read', 'db.object.read']);
        assert.deepEqual(requests.filter(request => request.execute === 'db.object.read').map(request => request.array), ['@', 'www']);
    } else if (layout === 'hostname-type') {
        assert.deepEqual(env.calls, ['db.database.read', 'db.array.read', 'db.array.read', 'db.object.read']);
        const { database, hostname, array, filter } = requests.at(-1);
        assert.deepEqual({ database, hostname, array, filter },
            { database: zone, hostname: 'www', array: 'A', filter: { limit: 0 } });
    } else {
        assert.ok(requests.some(request => request.execute === 'db.object.read' && request.database === zone && request.array === 'www'));
        const typed = requests.find(request => request.execute === 'db.object.read' && request.array === 'www');
        assert.deepEqual(typed.filter.query.type, { $in: ['A', 'TYPE1', 1, '1', 'CNAME', 'TYPE5', 5, '5'] });
    }
    env.calls.length = 0;
    assert.equal((await lookup('www.child.example.test')).answers[0].data, '192.0.2.30');
    assert.deepEqual((await lookup('child.example.test', 2)).answers.map(row => row.data), ['ns.child.example.test']);
    assert.equal((await lookup('child.example.test', 43)).answers[0].data.keyTag, 123);
    assert.deepEqual((await lookup('one.example.test')).answers.map(x => x.type), ['CNAME', 'CNAME', 'A', 'A']);
    assert.equal((await lookup('external.example.test')).answers.at(-1).data, '192.0.2.20');
    assert.equal((await lookup('loop.example.test')).rcode, 2);
    assert.equal((await lookup('x.y.example.test')).answers[0].name, 'x.y.example.test');
    assert.equal((await lookup('x.alias.example.test')).answers[0].type, 'CNAME');
    assert.equal((await lookup('www.rewritten.example.test')).answers.at(-1).data, '192.0.2.20');
    assert.equal((await lookup('txt.example.test')).rcode, 0);
    assert.equal((await lookup('txt.example.test')).authorities[0].ttl, 25);
    assert.equal((await lookup('block.example.test')).rcode, 0);
    assert.equal((await lookup('absent.block.example.test')).rcode, 3);
    assert.equal((await lookup('absent.block.example.test', 255)).rcode, 3);
    assert.equal((await lookup('not-hosted.test')).rcode, 5);
    assert.equal(new Set((await lookup('www.example.test', 255)).answers.map(row => row.type)).size, 1);
    const referral = await lookup('www.branch.example.test');
    assert.equal(referral.aa, false);
    assert.equal(referral.authorities.length, 2);
    assert.equal((await lookup('branch.example.test', 2)).authorities.length, 2);
    assert.deepEqual(referral.additionals.map(row => row.name), ['ns.branch.example.test']);

    const packet = query('large.example.test', 16);
    const truncated = await udp(env.port, packet);
    assert.ok(flags(truncated) & 512);
    assert.equal(truncated.readUInt16BE(6), 0);
    const answers = await tcp(env.port, [packet, query('www.example.test')], '::1');
    assert.equal(flags(answers[0]) & 512, 0);
    assert.equal(answers[0].readUInt16BE(6), 16);
    assert.equal(answers[1].readUInt16BE(6), 2);
    assert.equal((await udp(env.port, query('www.example.test'), '::1')).readUInt16BE(6), 2);
    assert.equal(flags(await udp(env.port, Buffer.from('abcd0100', 'hex'))) & 15, 1);
    assert.equal(flags(await udp(env.port, query(zone, 1, { edns: true, data: Buffer.from('0008000801', 'hex') }))) & 15, 1);
    assert.equal(flags(await udp(env.port, query(zone, 1, { edns: true, version: 1 }))) & 15, 0);
    assert.equal(flags(await udp(env.port, query(zone, 252))) & 15, 5);
    assert.deepEqual(env.errors, []);

    env.server.selectDnsRecords = ({ request, client, records: candidates }) => {
        assert.equal(request.clientSubnet.prefix, 24);
        assert.ok(['127.0.0.1', '::ffff:127.0.0.1'].includes(client.address));
        return candidates.filter(record => record.data === '192.0.2.10');
    };
    const tailored = await udp(env.port, query('www.example.test', 1,
        { edns: true, data: Buffer.from('0008000700011800c00002', 'hex') }));
    assert.equal(tailored.readUInt16BE(6), 1);
    assert.equal(tailored.subarray(-11).toString('hex'), '0008000700011818c00002');
    delete env.server.selectDnsRecords;

    const execute = env.server.db.execute;
    env.server.db.execute = async () => ({ success: false, error: ['DB unavailable'] });
    assert.equal(flags(await udp(env.port, query(zone))) & 15, 2);
    assert.equal(env.errors.pop().message, 'DB unavailable');
    env.server.db.execute = execute;

    await t.test('dig interoperability across all structured types and opaque RDATA', { skip: !hasDig }, async () => {
        for (const [name, type, pattern] of [
            ['www', 'A', /192\.0\.2\.10/], ['www', 'AAAA', /2001:db8::10/], ['one', 'CNAME', /two\.example\.test\./],
            ['', 'NS', /ns\.example\.test\./], ['', 'SOA', /hostmaster\.example\.test\./],
            ['mx', 'MX', /10 www\.example\.test\./], ['txt', 'TXT', /"hello" "world"/],
            ['ptr', 'PTR', /www\.example\.test\./], ['_service._tcp', 'SRV', /1 2 443/], ['caa', 'CAA', /"ca\.example"/],
            ['svcb', 'SVCB', /mandatory=alpn,port alpn="h2,h3" port=443 ipv4hint=192\.0\.2\.1 ipv6hint=2001:db8::1/],
            ['https', 'HTTPS', /alpn="h3"/], ['raw', 'TYPE65280', /4 0102AABB/i], ['rewritten', 'DNAME', /other\.test\./],
            ['ds', 'DS', /123 13 2/], ['key', 'DNSKEY', /257 3 13/], ['ssh', 'SSHFP', /4 2/],
            ['tlsa', 'TLSA', /3 1 1/], ['naptr', 'NAPTR', /1 2 "S" "SIP\+D2U"/],
            ['uri', 'URI', /1 2 "https:\/\/www\.example\.test"/]
        ]) {
            const target = name ? name + '.' + zone : zone;
            const { stdout } = await run('dig', ['@127.0.0.1', '-p', String(env.port), target, type,
                '+short', '+time=1', '+tries=1'], { timeout: 3000 });
            assert.match(stdout, pattern, target + ' ' + type);
        }
        const { stdout } = await run('dig', ['@127.0.0.1', '-p', String(env.port), 'large.' + zone, 'TXT',
            '+noedns', '+time=1', '+tries=1'], { timeout: 3000 });
        assert.match(stdout, /Truncated, retrying in TCP mode/i);
        assert.match(stdout, /ANSWER: 16/);
    });
});

test('compression, name, EDNS and generic response decoding checks', () => {
    const q = decode(query('www.example.test'));
    const result = encode(q, { answers: [rr(q.name, 'A', '192.0.2.1')] });
    assert.equal(result.readUInt16BE(query(q.name).length), 0xc00c);
    const invalid = Buffer.concat([query(q.name).subarray(0, 12), Buffer.from('c00c00010001', 'hex')]);
    assert.throws(() => decode(invalid), /compression pointer/);
    const escaped = Buffer.from('123400000001000000000000012e0000010001', 'hex');
    assert.equal(decode(escaped).name, '\\046');
    assert.deepEqual(encode(decode(escaped)).subarray(12), escaped.subarray(12));
    const ecs = decode(query(q.name, 1, { edns: true, data: Buffer.from('0008000700011800c00002', 'hex') }));
    assert.equal(ecs.clientSubnet.prefix, 24);
    assert.equal(ecs.clientSubnet.address.toString('hex'), 'c00002');
    assert.throws(() => encode(q, { answers: [rr(q.name, 'HTTPS', {
        priority: 1, params: { port: 443, 3: 443 }
    })] }), /duplicate/);
    const unknown = encode(q, { answers: [{ name: q.name, type: 65000, ttl: 30, rdataHex: '01020304' }] });
    const decoded = decodeMessage(unknown);
    assert.equal(decoded.answers[0].type, 65000);
    assert.equal(decoded.answers[0].rdataHex, '01020304');
    const structured = encode(q, { answers: [rr(q.name, 'HTTPS', { priority: 1, target: '.', params: { alpn: ['h2'], port: 443 } })] });
    assert.deepEqual(decodeMessage(structured).answers[0].data, { priority: 1, target: '.', params: { alpn: ['h2'], port: 443 } });
});

test('new structured RDATA codecs survive complete-message encode and decode', () => {
    const question = decode(query('codecs.example.test'));
    const values = [
        ['HINFO', { cpu: 'x86_64', os: 'Linux' }],
        ['RP', { mbox: 'hostmaster.example.test', txt: 'info.example.test' }],
        ['CERT', { certType: 1, keyTag: 123, algorithm: 13, certificate: 'AQID' }],
        ['RRSIG', { typeCovered: 'A', algorithm: 13, labels: 2, originalTTL: 60,
            expiration: 2000000000, inception: 1900000000, keyTag: 123, signerName: zone, signature: 'AQID' }],
        ['NSEC', { nextDomain: 'next.example.test', types: ['A', 'AAAA', 'RRSIG', 65000] }],
        ['NSEC3', { hashAlgorithm: 1, flags: 0, iterations: 2, salt: 'abcd',
            nextHashedOwnerName: '0123456789abcdefghijklmnopqrstuv', types: ['A', 'NS'] }],
        ['NSEC3PARAM', { hashAlgorithm: 1, flags: 0, iterations: 2, salt: 'abcd' }],
        ['CDS', { keyTag: 123, algorithm: 13, digestType: 2, digest: 'ab'.repeat(32) }],
        ['CDNSKEY', { flags: 257, protocol: 3, algorithm: 13, publicKey: Buffer.alloc(64, 1).toString('base64') }],
        ['SMIMEA', { usage: 3, selector: 1, matchingType: 1, associationData: 'ab'.repeat(32) }],
        ['OPENPGPKEY', 'AQID']
    ];
    for (const [type, data] of values) {
        const wire = encode(question, { answers: [rr(question.name, type, data)] });
        assert.deepEqual(decodeMessage(wire).answers[0].data, data, type);
    }
});

test('standard hostname arrays serve scalar, combined and arbitrary numeric types through ordinary DB filters', async t => {
    const env = await fixture(['127.0.0.1']);
    t.after(env.close);
    await env.put(zone, [
        rr(zone, 'SOA', soa),
        { name: 'app.example.test', type: ['A', 'AAAA'], ttl: { A: 60, AAAA: 90 },
            data: { A: '192.0.2.44', AAAA: '2001:db8::44' }, serverId: 'shared-destination',
            location: { type: 'Point', coordinates: [-74.006, 40.7128] } },
        { name: 'app.example.test', type: 65000, ttl: 45, rdataHex: '01020304', serverId: 'future-type' },
        { name: 'numeric.example.test', type: ['1', 'TYPE28'], ttl: 60,
            data: { '1': '192.0.2.55', TYPE28: '2001:db8::55' } }
    ]);
    await env.ready();

    const combined = await env.runtime.execute({ ...scope, database: zone, array: 'app', execute: 'db.object.read',
        filter: { query: { type: { $in: ['A', 1, 'TYPE1'] } }, limit: 0 } });
    assert.equal(combined.success, true);
    assert.equal(combined.object.length, 1, 'array membership finds the combined object');
    assert.equal(combined.object[0].type.length, 2);

    const a = await env.dns.resolve(decode(query('app.example.test', 1)));
    const aaaa = await env.dns.resolve(decode(query('app.example.test', 28)));
    assert.deepEqual(a.answers.map(row => [row.type, row.ttl, row.data]), [['A', 60, '192.0.2.44']]);
    assert.deepEqual(aaaa.answers.map(row => [row.type, row.ttl, row.data]), [['AAAA', 90, '2001:db8::44']]);
    assert.equal(a.answers[0].serverId, aaaa.answers[0].serverId);
    assert.deepEqual(a.answers[0].location, aaaa.answers[0].location);

    for (const [type, expected] of [[1, '192.0.2.55'], [28, '2001:db8::55'], [65000, undefined]]) {
        const response = await env.dns.resolve(decode(query(type === 65000 ? 'app.example.test' : 'numeric.example.test', type)));
        if (type === 65000) assert.equal(response.answers.find(row => row.type === type).rdataHex, '01020304');
        else assert.equal(response.answers[0].data, expected);
    }

    const missing = await env.dns.resolve(decode(query('app.example.test', 16)));
    assert.equal(missing.rcode, 0, 'existing host with no TXT data returns NODATA');
    assert.deepEqual(missing.answers, []);
    assert.equal((await env.dns.resolve(decode(query('absent.example.test', 1)))).rcode, 3);
    const wire = encode(decode(query('app.example.test', 65000)), { answers: [{ name: 'app.example.test', type: 65000, ttl: 45, rdataHex: '01020304' }] });
    assert.equal(decodeMessage(wire).answers[0].rdataHex, '01020304');
});

for (const layout of ['zone', 'hostname', 'rrset', 'hostname-type', 'hostname-records'])
test(`empty reads, missing zones, and failed reads have distinct wire responses (${layout})`, async t => {
    const env = await fixture(['127.0.0.1'], layout);
    t.after(env.close);
    await env.put(zone, [rr(zone, 'SOA', soa), rr('present.example.test', 'TXT', 'exists')]);
    await env.ready();
    const cases = [
        { name: 'present.example.test', rcode: 0, authoritative: true },
        { name: 'absent.example.test', rcode: 3, authoritative: true },
        { name: 'other.test', rcode: 5, authoritative: false }
    ];
    const packets = cases.map(({ name }) => query(name));
    packets.forEach((packet, i) => packet.writeUInt16BE(0x4010 + i));
    const overTCP = await tcp(env.port, packets);

    for (const [i, { rcode, authoritative }] of cases.entries()) {
        const packet = packets[i];
        const response = await udp(env.port, packet);
        assert.deepEqual(overTCP[i], response);
        assert.equal(response.readUInt16BE(0), packet.readUInt16BE(0));
        assert.equal(flags(response) & 15, rcode);
        assert.equal(Boolean(flags(response) & 0x0400), authoritative);
        assert.equal(flags(response) & 0x0200, 0, 'TC');
        assert.equal(response.readUInt16BE(6), 0, 'answers');
        assert.equal(response.readUInt16BE(8), Number(authoritative), 'authority records');
        if (authoritative) {
            const authority = packet.length;
            assert.equal(response.readUInt16BE(authority), 0xc000 | (13 + packet[12]), 'SOA owner points to example.test');
            assert.equal(response.readUInt16BE(authority + 2), 6, 'SOA type');
            assert.equal(response.readUInt32BE(authority + 6), soa.minimum, 'negative TTL');
        }
    }

    const execute = env.server.db.execute;
    const operations = ['db.database.read', 'db.object.read'];
    if (layout === 'hostname' || layout === 'hostname-type') operations.push('db.array.read');
    for (const operation of operations) {
        env.server.db.execute = request => request.execute === operation
            ? Promise.resolve({ success: false, error: [operation] })
            : execute(request);
        const packet = packets[0];
        const response = await udp(env.port, packet);
        assert.deepEqual((await tcp(env.port, [packet]))[0], response);
        assert.equal(flags(response) & 0x040f, 2, 'non-authoritative SERVFAIL');
        assert.equal(response.readUInt16BE(6), 0, 'answers');
        assert.equal(response.readUInt16BE(8), 0, 'authority records');
    }
});

test('UDP keeps a complete RRset at the size limit and truncates it one byte over', () => {
    const question = decode(query('budget.example.test', 16));
    // A compressed owner and the fixed RR fields take 12 bytes per record.
    const remaining = 512 - query(question.name, 16).length - 2 * 12 - 2;
    const answers = [
        rr(question.name, 'TXT', 'x'.repeat(250)),
        rr(question.name, 'TXT', 'y'.repeat(remaining - 250))
    ];
    const exact = encode(question, { answers });
    assert.equal(exact.length, 512);
    assert.equal(flags(exact) & 0x0200, 0, 'TC');
    assert.equal(exact.readUInt16BE(6), 2);
    answers[1].data += 'y';
    const truncated = encode(question, { answers });
    assert.equal(flags(truncated) & 0x0200, 0x0200, 'TC');
    assert.equal(truncated.readUInt16BE(6), 0);
    const full = encode(question, { answers, transport: 'tcp' });
    assert.equal(full.length, 513);
    assert.equal(full.readUInt16BE(6), 2);
});

test('grouped RRsets preserve shared TTL and pass per-record metadata to routing', async t => {
    const env = await fixture(['127.0.0.1'], 'rrset');
    t.after(env.close);
    const name = 'api.example.test';
    const ny = { type: 'Point', coordinates: [-74.006, 40.7128] };
    const costaRica = { type: 'Point', coordinates: [-84.0907, 9.9281] };
    await env.put(zone, [
        rr(zone, 'SOA', soa),
        { ...rr(name, 'A', '192.0.2.10', 60), location: ny, serverId: 'east' },
        { ...rr(name, 'A', '192.0.2.20', 60), location: costaRica, serverId: 'south' }
    ]);
    await env.ready();
    const question = decode(query(name));
    const full = await env.dns.resolve(question);
    assert.deepEqual(full.answers.map(record => record.ttl), [60, 60]);
    assert.deepEqual(full.answers.map(record => record.location), [ny, costaRica]);
    env.server.selectDnsRecords = ({ client, records }) => {
        assert.equal(client.address, '192.0.2.30');
        return records.filter(record => record.serverId === 'south');
    };
    const selected = await env.dns.resolve(question, { address: '192.0.2.30' });
    assert.deepEqual(selected.answers.map(record => record.data), ['192.0.2.20']);

    const duplicate = await env.runtime.execute({
        execute: 'db.object.create', organizationId: env.server.organizationId,
        storage: 'dns', database: zone, array: 'api',
        object: { type: 'A', ttl: 60, records: [{ data: '192.0.2.40' }] }
    });
    assert.equal(duplicate.success, true, duplicate.error?.join('; '));
    await env.ready();
    assert.equal((await env.dns.resolve(question)).rcode, 2);
    assert.match(env.errors.at(-1).message, /duplicate RRset/i);
});

test('listener startup rolls back and can be retried after a UDP bind failure', async t => {
    const env = await fixture(['127.0.0.1']);
    t.after(env.close);
    await env.dns.stop();
    const blocker = dgram.createSocket('udp4');
    blocker.bind(env.port, '127.0.0.1');
    await once(blocker, 'listening');
    try {
        await assert.rejects(env.dns.start(), { code: 'EADDRINUSE' });
    } finally {
        await new Promise(resolve => blocker.close(resolve));
    }
    await env.dns.start();
    assert.equal(flags(await udp(env.port, query('unhosted.test'))) & 15, 5);
    await Promise.all([env.dns.stop(), env.dns.stop()]);
});

test('DNS initializes listeners by default and honors an explicit disabled property', async t => {
    const enabled = await fixture(['127.0.0.1']);
    t.after(enabled.close);
    await enabled.put(zone, [rr(zone, 'SOA', soa), rr('app.example.test', 'A', '192.0.2.10')]);
    await enabled.ready();
    assert.equal(flags(await udp(enabled.port, query('app.example.test'))) & 15, 0);

    const disabled = await fixture(['127.0.0.1'], 'hostname-records', false, { server: { isDNS: false } });
    t.after(disabled.close);
    await assert.rejects(tcp(disabled.port, [query('app.example.test')]), { code: 'ECONNREFUSED' });
});

test('forwards configured upstream DNS queries over UDP and validates the matching response', async t => {
    const env = await fixture(['127.0.0.1']);
    t.after(env.close);
    const request = query('www.external.test');
    const decoded = decode(request);
    const upstream = encode(decoded, { answers: [rr(decoded.name, 'A', '192.0.2.77')], ra: true });
    let sent;
    env.server.config.query = async type => type === 'dns' ? {
        routes: [{ domain: 'external.test', transport: 'udp', host: '192.0.2.53', port: 5353 }]
    } : {};
    env.server.udp.send = async options => {
        sent = options;
        return upstream;
    };

    const response = await udp(env.port, request);
    assert.equal(sent.host, '192.0.2.53');
    assert.equal(sent.port, 5353);
    assert.deepEqual(sent.message, request);
    assert.deepEqual(decodeMessage(response).answers.map(record => record.data), ['192.0.2.77']);
});

test('DNS records route exact types before wildcard types and keep local records local', async t => {
    const env = await fixture(['127.0.0.1']);
    t.after(env.close);
    await env.put(zone, [
        rr(zone, 'SOA', soa), rr(zone, 'NS', 'ns.example.test'),
        { domain: 'route.example.test', type: 'A', value: '192.0.2.10' },
        { domain: 'route.example.test', type: 'MX', udp: [
            { host: '192.0.2.20', port: 53 },
            { host: '192.0.2.21', port: 53 }
        ] },
        { domain: 'route.example.test', type: '*', udp: { host: '192.0.2.30', port: 53 } }
    ]);
    await env.ready();
    const forwarded = [];
    env.server.udp.send = async ({ host, port, message }) => {
        forwarded.push({ host, port });
        if (host === '192.0.2.20') throw new Error('first upstream unavailable');
        return encode(decode(message), { ra: true });
    };

    const local = decodeMessage(await udp(env.port, query('route.example.test', 1)));
    assert.deepEqual(local.answers.map(record => record.data), ['192.0.2.10']);
    assert.deepEqual(forwarded, []);

    await udp(env.port, query('route.example.test', 15));
    await udp(env.port, query('route.example.test', 28));
    assert.deepEqual(forwarded, [
        { host: '192.0.2.20', port: 53 },
        { host: '192.0.2.21', port: 53 },
        { host: '192.0.2.30', port: 53 }
    ]);
});

test('dynamic DNS state withdraws and restores the node address without stopping resolution', async t => {
    const env = await fixture(['127.0.0.1']);
    t.after(env.close);
    await env.put(zone, [
        rr(zone, 'SOA', soa),
        rr('app.example.test', 'A', '192.0.2.10'),
        rr('app.example.test', 'A', '192.0.2.20')
    ]);
    await env.ready();
    env.server.ip = '192.0.2.10';
    env.server.state = { isDNS: true, isProxy: false };

    const question = decode(query('app.example.test'));
    const withdrawn = await env.dns.resolve(question);
    assert.deepEqual(withdrawn.answers.map(record => record.data), ['192.0.2.20']);
    assert.equal(withdrawn.aa, true, 'DNS keeps answering while the node withdraws from application rotation');

    env.server.state.isDNS = false;
    const restored = await env.dns.resolve(question);
    assert.deepEqual(restored.answers.map(record => record.data).sort(), ['192.0.2.10', '192.0.2.20']);

    env.server.state.isProxy = true;
    const proxying = await env.dns.resolve(question);
    assert.deepEqual(proxying.answers.map(record => record.data), ['192.0.2.20']);
});
