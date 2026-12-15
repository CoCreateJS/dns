
import net from 'node:net';

const types = {
    A: 1,
    NS: 2,
    CNAME: 5,
    SOA: 6,
    HINFO: 13,
    PTR: 12,
    RP: 17,
    MX: 15,
    TXT: 16,
    CERT: 37,
    AAAA: 28,
    SRV: 33,
    NAPTR: 35,
    DNAME: 39,
    DS: 43,
    SSHFP: 44,
    RRSIG: 46,
    NSEC: 47,
    DNSKEY: 48,
    NSEC3: 50,
    NSEC3PARAM: 51,
    TLSA: 52,
    SMIMEA: 53,
    CDS: 59,
    CDNSKEY: 60,
    OPENPGPKEY: 61,
    OPT: 41,
    URI: 256,
    CAA: 257,
    SVCB: 64,
    HTTPS: 65
};

const names = Object.fromEntries(
    Object.entries(types).map(([k, v]) => [v, k])
);

const typeCode = type => typeof type === 'number' ? type
    : typeof type === 'string' && /^TYPE[0-9]+$/i.test(type) ? Number(type.slice(4))
        : typeof type === 'string' && /^[0-9]+$/.test(type) ? Number(type)
            : typeof type === 'string' ? types[type.toUpperCase()] : undefined;
const isDataType = type => Number.isInteger(type) && type > 0 && type < 65535 &&
    type !== 41 && !(type >= 249 && type <= 255);

function hex(value) {
    if (typeof value !== 'string' || !/^(?:[a-f0-9]{2})*$/i.test(value))
        throw Error('Invalid hexadecimal DNS data');
    if (value.length > 131070) throw Error('DNS RDATA exceeds 65535 bytes');
    return Buffer.from(value, 'hex');
}

const typeNames = code => [...new Set([names[code], `TYPE${code}`, code, String(code)].filter(value => value !== undefined))];

function typeValue(value, code) {
    if (!value || typeof value !== 'object' || Array.isArray(value) || Buffer.isBuffer(value)) return { found: false };
    for (const name of typeNames(code)) if (Object.hasOwn(value, name)) return { found: true, value: value[name] };
    for (const [name, child] of Object.entries(value)) if (typeCode(name) === code) return { found: true, value: child };
    return { found: false };
}

function typeValues(value) {
    return (Array.isArray(value) ? value : [value]).map(typeCode).filter(isDataType);
}

function characterString(w, value) {
    const bytes = Buffer.isBuffer(value) ? value : Buffer.from(value);
    w.u8(bytes.length);
    w.bytes(bytes);
}

function addressBytes(ip, family) {
    if (net.isIP(ip) !== family || ip.includes('%')) throw Error('Invalid DNS address');
    if (family === 4) return Buffer.from(ip.split('.').map(Number));
    if (ip.includes('.')) {
        const split = ip.lastIndexOf(':') + 1;
        const bytes = addressBytes(ip.slice(split), 4);
        ip = ip.slice(0, split) + bytes.readUInt16BE(0).toString(16) + ':' + bytes.readUInt16BE(2).toString(16);
    }
    const [head, tail] = ip.split('::');
    const left = head ? head.split(':') : [];
    const right = tail ? tail.split(':') : [];
    const groups = [...left, ...Array(tail === undefined ? 0 : 8 - left.length - right.length).fill('0'), ...right];
    const bytes = Buffer.alloc(16);
    groups.forEach((group, i) => bytes.writeUInt16BE(parseInt(group, 16), i * 2));
    return bytes;
}

function addressKey(ip) {
    const family = net.isIP(ip);
    if (!family) return null;
    return family === 4 ? `4:${ip}` : `6:${addressBytes(ip, 6).toString('hex')}`;
}

const serviceKeys = Object.freeze({
    mandatory: 0, alpn: 1, 'no-default-alpn': 2, port: 3, ipv4hint: 4, ech: 5, ipv6hint: 6, dohpath: 7
});
const serviceKey = key => /^[0-9]+$/.test(key) ? Number(key) : serviceKeys[String(key).replaceAll('_', '-')];

function serviceParams(w, { priority, params = {} }) {
    const entries = Object.entries(params).map(([key, value]) => [serviceKey(key), value]).sort(([a], [b]) => a - b);
    const keys = new Set(entries.map(([key]) => key));
    if (keys.size !== entries.length || entries.some(([key]) => !Number.isInteger(key) || key < 0 || key >= 65535))
        throw Error('Invalid or duplicate SVCB parameter key');
    if (priority === 0 && entries.length) throw Error('AliasMode SVCB cannot have parameters');
    if (keys.has(2) && !keys.has(1)) throw Error('no-default-alpn requires alpn');
    for (const [key, value] of entries) {
        const data = new Writer();
        switch (key) {
            case 0: {
                const required = value.map(serviceKey).sort((a, b) => a - b);
                if (!required.length || new Set(required).size !== required.length ||
                    required.some(code => code === 0 || !keys.has(code))) throw Error('Invalid mandatory SVCB keys');
                for (const code of required) data.u16(code);
                break;
            }
            case 1:
                if (!Array.isArray(value) || !value.length || value.some(id => !id.length)) throw Error('Invalid ALPN');
                for (const id of value) characterString(data, id);
                break;
            case 2:
                if (value !== true && value !== '') throw Error('Invalid no-default-alpn');
                break;
            case 3: data.u16(value); break;
            case 4:
            case 6:
                if (!Array.isArray(value) || !value.length) throw Error('Invalid SVCB hints');
                for (const ip of value) data.bytes(addressBytes(ip, key));
                break;
            case 5: data.bytes(Buffer.from(value, 'base64')); break;
            case 7: data.bytes(Buffer.from(value)); break;
            default: data.bytes(hex(value));
        }
        w.u16(key);
        w.u16(data.offset);
        w.bytes(data.finish());
    }
}

// Binary reader

class Reader {
    constructor(buffer) {
        this.buffer = buffer;
        this.offset = 0;
        this.nameOffsets = new Set();
    }

    bytes(n) {
        if (
            !Number.isInteger(n) ||
            n < 0 ||
            this.offset + n > this.buffer.length
        ) {
            throw Error('Truncated DNS message');
        }

        const b = this.buffer.subarray(
            this.offset,
            this.offset + n
        );

        this.offset += n;

        return b;
    }

    u8() {
        return this.bytes(1)[0];
    }

    u16() {
        return this.bytes(2).readUInt16BE();
    }

    u32() {
        return this.bytes(4).readUInt32BE();
    }

    name(compress = true) {
        const labels = [];

        let resume = null;
        let length = 1;
        let hops = 0;

        while (true) {
            const start = this.offset;
            const n = this.u8();
            this.nameOffsets.add(start);

            if (!n) break;

            if ((n & 192) === 192) {
                const p = ((n & 63) << 8) | this.u8();

                if (
                    !compress || p < 12 ||
                    p >= start ||
                    !this.nameOffsets.has(p) ||
                    ++hops > 128
                ) {
                    throw Error('Invalid compression pointer');
                }

                resume ??= this.offset;
                this.offset = p;

                continue;
            }

            if (n > 63 || (length += n + 1) > 255) {
                throw Error('Invalid DNS name');
            }

            const label = this.bytes(n);

            if (label.every(byte => byte >= 33 && byte <= 126 && byte !== 46 && byte !== 92)) {
                labels.push(label.toString('ascii'));
            } else {
                let text = '';
                for (const byte of label) {
                    text += byte < 33 || byte > 126 || byte === 46 || byte === 92
                        ? '\\' + String(byte).padStart(3, '0') : String.fromCharCode(byte);
                }
                labels.push(text);
            }
        }

        if (resume !== null) {
            this.offset = resume;
        }

        return labels.join('.');
    }
}

function readCharacterString(reader) {
    return reader.bytes(reader.u8()).toString('utf8');
}

function readTypeBitmap(reader, end) {
    const types = [];
    let previous = -1;
    while (reader.offset < end) {
        const window = reader.u8();
        const length = reader.u8();
        if (window <= previous || length < 1 || length > 32 || reader.offset + length > end)
            throw Error('Invalid DNS type bitmap');
        previous = window;
        for (let octet = 0; octet < length; octet++) {
            const byte = reader.u8();
            for (let bit = 0; bit < 8; bit++) if (byte & (1 << (7 - bit))) types.push((window << 8) | (octet << 3) | bit);
        }
        if (!reader.buffer[reader.offset - 1]) throw Error('Non-canonical DNS type bitmap');
    }
    return types.map(code => names[code] ?? code);
}

function ipv6Text(bytes) {
    const groups = Array.from({ length: 8 }, (_, i) => bytes.readUInt16BE(i * 2).toString(16));
    let bestStart = -1, bestLength = 1;
    for (let i = 0; i < groups.length;) {
        if (groups[i] !== '0') { i++; continue; }
        let end = i;
        while (end < groups.length && groups[end] === '0') end++;
        if (end - i > bestLength) { bestStart = i; bestLength = end - i; }
        i = end;
    }
    if (bestStart < 0) return groups.join(':');
    const left = groups.slice(0, bestStart).join(':');
    const right = groups.slice(bestStart + bestLength).join(':');
    return `${left}::${right}`;
}

function readServiceParams(reader, end) {
    const params = {};
    let previous = -1;
    const namesByKey = Object.fromEntries(Object.entries(serviceKeys).map(([name, key]) => [key, name]));
    while (reader.offset < end) {
        const key = reader.u16();
        const length = reader.u16();
        const stop = reader.offset + length;
        if (key <= previous || stop > end) throw Error('Invalid SVCB parameter');
        previous = key;
        const name = namesByKey[key] ?? String(key);
        const payload = reader.bytes(length);
        const value = new Reader(payload);
        switch (key) {
            case 0: {
                if (!length || length % 2) throw Error('Invalid mandatory SVCB parameter');
                const required = [];
                while (value.offset < length) required.push(namesByKey[value.u16()] ?? String(payload.readUInt16BE(value.offset - 2)));
                params[name] = required;
                break;
            }
            case 1: {
                const alpn = [];
                while (value.offset < length) alpn.push(readCharacterString(value));
                params[name] = alpn;
                break;
            }
            case 2:
                if (length) throw Error('Invalid no-default-alpn');
                params[name] = true;
                break;
            case 3:
                if (length !== 2) throw Error('Invalid SVCB port');
                params[name] = value.u16();
                break;
            case 4:
            case 6: {
                const width = key === 4 ? 4 : 16;
                if (!length || length % width) throw Error('Invalid SVCB address hints');
                const values = [];
                while (value.offset < length) {
                    const address = value.bytes(width);
                    values.push(key === 4 ? [...address].join('.') : ipv6Text(address));
                }
                params[name] = values;
                break;
            }
            case 5: params[name] = payload.toString('base64'); break;
            case 7: params[name] = payload.toString('utf8'); break;
            default: params[name] = payload.toString('hex');
        }
    }
    return params;
}

function decodeRdata(code, reader, end) {
    const raw = () => reader.buffer.subarray(reader.offset, end).toString('hex');
    const data = (() => {
        switch (code) {
            case 1: return [...reader.bytes(4)].join('.');
            case 28: return ipv6Text(reader.bytes(16));
            case 2: case 5: case 12: case 39: return reader.name(code !== 39);
            case 6: return { mname: reader.name(), rname: reader.name(), serial: reader.u32(), refresh: reader.u32(), retry: reader.u32(), expire: reader.u32(), minimum: reader.u32() };
            case 13: return { cpu: readCharacterString(reader), os: readCharacterString(reader) };
            case 15: return { preference: reader.u16(), exchange: reader.name() };
            case 16: {
                const values = [];
                while (reader.offset < end) values.push(readCharacterString(reader));
                return values.length === 1 ? values[0] : values;
            }
            case 17: return { mbox: reader.name(false), txt: reader.name(false) };
            case 33: return { priority: reader.u16(), weight: reader.u16(), port: reader.u16(), target: reader.name(false) };
            case 35: return { order: reader.u16(), preference: reader.u16(), flags: readCharacterString(reader), services: readCharacterString(reader), regexp: readCharacterString(reader), replacement: reader.name(false) };
            case 37: return { certType: reader.u16(), keyTag: reader.u16(), algorithm: reader.u8(), certificate: reader.bytes(end - reader.offset).toString('base64') };
            case 43: case 59: return { keyTag: reader.u16(), algorithm: reader.u8(), digestType: reader.u8(), digest: reader.bytes(end - reader.offset).toString('hex') };
            case 44: return { algorithm: reader.u8(), fingerprintType: reader.u8(), fingerprint: reader.bytes(end - reader.offset).toString('hex') };
            case 46: return { typeCovered: names[reader.u16()] ?? reader.buffer.readUInt16BE(reader.offset - 2), algorithm: reader.u8(), labels: reader.u8(), originalTTL: reader.u32(), expiration: reader.u32(), inception: reader.u32(), keyTag: reader.u16(), signerName: reader.name(false), signature: reader.bytes(end - reader.offset).toString('base64') };
            case 47: return { nextDomain: reader.name(false), types: readTypeBitmap(reader, end) };
            case 48: case 60: return { flags: reader.u16(), protocol: reader.u8(), algorithm: reader.u8(), publicKey: reader.bytes(end - reader.offset).toString('base64') };
            case 50: {
                const hashAlgorithm = reader.u8(), flags = reader.u8(), iterations = reader.u16();
                const salt = reader.bytes(reader.u8()).toString('hex');
                const nextHashedOwnerName = base32hex(reader.bytes(reader.u8()));
                return { hashAlgorithm, flags, iterations, salt, nextHashedOwnerName, types: readTypeBitmap(reader, end) };
            }
            case 51: {
                const hashAlgorithm = reader.u8(), flags = reader.u8(), iterations = reader.u16();
                return { hashAlgorithm, flags, iterations, salt: reader.bytes(reader.u8()).toString('hex') };
            }
            case 52: case 53: return { usage: reader.u8(), selector: reader.u8(), matchingType: reader.u8(), associationData: reader.bytes(end - reader.offset).toString('hex') };
            case 61: return reader.bytes(end - reader.offset).toString('base64');
            case 64: case 65: {
                const priority = reader.u16();
                const target = normalizeName(reader.name(false));
                return { priority, target, params: readServiceParams(reader, end) };
            }
            case 256: return { priority: reader.u16(), weight: reader.u16(), target: reader.bytes(end - reader.offset).toString('utf8') };
            case 257: {
                const flags = reader.u8(), length = reader.u8();
                return { flags, tag: reader.bytes(length).toString('ascii'), value: reader.bytes(end - reader.offset).toString('utf8') };
            }
            default: return undefined;
        }
    })();
    if (data === undefined) {
        const rdataHex = raw();
        reader.offset = end;
        return { rdataHex };
    }
    if (reader.offset !== end) throw Error('Unexpected DNS RDATA length');
    return { data };
}

/** Decode a complete DNS message, retaining RFC 3597 RDATA for unstructured types. */
export function decodeMessage(buffer) {
    if (!Buffer.isBuffer(buffer) || buffer.length < 12 || buffer.length > 65535) throw Error('Invalid DNS message');
    const reader = new Reader(buffer);
    const id = reader.u16(), flags = reader.u16();
    const counts = [reader.u16(), reader.u16(), reader.u16(), reader.u16()];
    const questions = [];
    for (let i = 0; i < counts[0]; i++) {
        const name = normalizeName(reader.name()), code = reader.u16(), cls = reader.u16();
        questions.push({ name, type: names[code] ?? code, typeCode: code, class: cls });
    }
    const sections = [];
    for (let section = 1; section < counts.length; section++) {
        const records = [];
        for (let i = 0; i < counts[section]; i++) {
            const name = normalizeName(reader.name()), code = reader.u16(), cls = reader.u16(), ttl = reader.u32(), length = reader.u16();
            const end = reader.offset + length;
            if (end > buffer.length) throw Error('Truncated DNS RDATA');
            records.push({ name, type: names[code] ?? code, class: cls, ttl, ...decodeRdata(code, reader, end) });
        }
        sections.push(records);
    }
    if (reader.offset !== buffer.length) throw Error('Trailing DNS bytes');
    return { id, flags, questions, answers: sections[0], authorities: sections[1], additionals: sections[2] };
}

// Binary writer

const messageFull = new Error('DNS message too large');

class Writer {
    constructor(limit = 65535) {
        this.limit = limit;
        this.buffer = Buffer.alloc(Math.min(512, limit));
        this.offset = 0;
        this.suffixes = new Map();
    }

    ensure(n) {
        if (this.offset + n > this.limit) {
            throw messageFull;
        }

        if (this.offset + n > this.buffer.length) {
            const b = Buffer.alloc(
                Math.min(
                    this.limit,
                    Math.max(
                        this.buffer.length * 2,
                        this.offset + n
                    )
                )
            );

            this.buffer.copy(b, 0, 0, this.offset);
            this.buffer = b;
        }
    }

    u8(v) {
        this.ensure(1);
        this.buffer.writeUInt8(v, this.offset++);
    }

    u16(v) {
        this.ensure(2);
        this.buffer.writeUInt16BE(v, this.offset);
        this.offset += 2;
    }

    u32(v) {
        this.ensure(4);
        this.buffer.writeUInt32BE(v, this.offset);
        this.offset += 4;
    }

    bytes(b) {
        this.ensure(b.length);
        b.copy(this.buffer, this.offset);
        this.offset += b.length;
    }

    name(name, compress = true) {
        const labels =
            name === '.' || name === ''
                ? []
                : name.replace(/\.$/, '').split('.');

        const wire = labels.map(label => {
            if (/^[!-\[\]-~]{1,63}$/.test(label)) return Buffer.from(label, 'ascii');
            const bytes = [];
            for (let i = 0; i < label.length; i++) {
                let byte = label.charCodeAt(i);
                if (byte === 92) {
                    const decimal = label.slice(i + 1, i + 4);
                    if (!/^[0-9]{3}$/.test(decimal) || Number(decimal) > 255) throw Error('Invalid DNS escape');
                    byte = Number(decimal);
                    i += 3;
                } else if (byte < 33 || byte > 126) throw Error('Invalid DNS label');
                bytes.push(byte);
            }
            if (!bytes.length || bytes.length > 63) throw Error('Invalid DNS label length');
            return Buffer.from(bytes);
        });
        if (wire.reduce((length, label) => length + label.length + 1, 1) > 255) throw Error('Invalid DNS name');

        let suffix = labels.join('.');
        for (let i = 0; i < labels.length; i++) {

            if (compress && this.suffixes.has(suffix)) {
                this.u16(
                    0xc000 | this.suffixes.get(suffix)
                );

                return;
            }

            if (compress && this.offset < 16384) {
                this.suffixes.set(suffix, this.offset);
            }

            this.u8(wire[i].length);
            this.bytes(wire[i]);
            suffix = suffix.slice(labels[i].length + 1);
        }

        this.u8(0);
    }

    finish() {
        return this.buffer.subarray(0, this.offset);
    }
}

// Decode incoming DNS query

export function decode(buffer) {
    if (!Buffer.isBuffer(buffer) || buffer.length > 65535) throw Error('Invalid DNS message');
    const r = new Reader(buffer);

    const id = r.u16();
    const flags = r.u16();
    const qd = r.u16();
    const an = r.u16();
    const ns = r.u16();
    const ar = r.u16();

    if (flags & 0x8000 || qd !== 1 || an || ns) {
        throw Error('Unsupported query shape');
    }

    const name = r.name();
    const typeCode = r.u16();
    const cls = r.u16();

    let udpSize = 512;
    let edns = false;
    let version = 0;
    let dnssec = false;
    let clientSubnet;

    for (let i = 0; i < ar; i++) {
        const owner = r.name();
        const type = r.u16();
        const c = r.u16();
        const ttl = r.u32();
        const len = r.u16();

        const payload = r.bytes(len);

        if (type === 41) {
            if (edns || owner !== '') {
                throw Error('Invalid OPT');
            }

            edns = true;
            udpSize = Math.max(512, c);
            for (let offset = 0; offset < payload.length;) {
                if (offset + 4 > payload.length) throw Error('Truncated EDNS option');
                const option = payload.readUInt16BE(offset);
                const start = offset + 4;
                offset = start + payload.readUInt16BE(offset + 2);
                if (offset > payload.length) throw Error('Truncated EDNS option data');
                if (option !== 8) continue;
                if (clientSubnet || offset - start < 4) throw Error('Invalid ECS option');
                const family = payload.readUInt16BE(start);
                const prefix = payload[start + 2];
                const size = family === 1 ? 32 : family === 2 ? 128 : 0;
                const address = payload.subarray(start + 4, offset);
                if (!size || prefix > size || payload[start + 3] || address.length !== Math.ceil(prefix / 8) ||
                    (prefix % 8 && (address.at(-1) & ((1 << (8 - prefix % 8)) - 1))))
                    throw Error('Invalid ECS prefix');
                clientSubnet = { family, prefix, address };
            }
            version = (ttl >>> 16) & 255;
            dnssec = Boolean(ttl & 0x8000);
        }
    }

    if (r.offset !== buffer.length) {
        throw Error('Trailing DNS bytes');
    }

    return {
        id,
        opcode: (flags >>> 11) & 15,
        rd: !!(flags & 256),
        name,
        type: names[typeCode] ?? typeCode,
        typeCode,
        class: cls,
        edns,
        udpSize,
        version,
        dnssec,
        clientSubnet
    };
}

// Encode individual DNS resource records

function record(w, rr) {
    w.name(rr.name);

    const t = typeCode(rr.type);
    if (!isDataType(t)) throw Error('Invalid record type');

    w.u16(t);
    w.u16(rr.class ?? 1);
    w.u32(rr.ttl ?? 60);
    const p = w.offset;
    w.u16(0);
    const start = w.offset;
    const d = rr.data;

    if (rr.rdataHex !== undefined) w.bytes(hex(rr.rdataHex));
    else switch (t) {
        case 1: w.bytes(addressBytes(d, 4)); break;
        case 28: w.bytes(addressBytes(d, 6)); break;

        // NS, CNAME, PTR
        case 2:
        case 5:
        case 12:
            w.name(d);
            break;

        // SOA
        case 6:
            w.name(d.mname);
            w.name(d.rname);

            for (const k of [
                'serial',
                'refresh',
                'retry',
                'expire',
                'minimum'
            ]) {
                w.u32(d[k]);
            }

            break;

        case 13:
            characterString(w, d.cpu);
            characterString(w, d.os);
            break;

        // MX
        case 15:
            w.u16(d.preference);
            w.name(d.exchange);
            break;

        // TXT
        case 16:
            for (const value of Array.isArray(d) ? d : [d]) characterString(w, value);
            break;
        case 17:
            w.name(d.mbox, false);
            w.name(d.txt, false);
            break;

        // SRV
        case 33:
            w.u16(d.priority);
            w.u16(d.weight);
            w.u16(d.port);
            w.name(d.target, false);
            break;

        // CAA
        case 257: {
            const flags = Number(d.flags ?? 0);
            const tag = Buffer.from(String(d.tag ?? 'issue'), 'ascii');
            const value = Buffer.from(String(d.value ?? ''), 'utf8');
            if (!/^[a-z0-9]{1,255}$/.test(d.tag ?? 'issue')) throw Error('Invalid CAA tag');
            w.u8(flags); w.u8(tag.length); w.bytes(tag); w.bytes(value);
            break;
        }

        // SVCB and HTTPS use the structured `{ priority, target, params }` form.
        case 64:
        case 65: {
            w.u16(Number(d.priority ?? 0));
            w.name(d.target ?? '.', false);
            serviceParams(w, { ...d, priority: Number(d.priority ?? 0) });
            break;
        }
        case 35:
            w.u16(d.order);
            w.u16(d.preference);
            for (const value of [d.flags, d.services, d.regexp]) characterString(w, value);
            w.name(d.replacement, false);
            break;
        case 39: w.name(d, false); break;
        case 43:
        case 59:
            w.u16(d.keyTag);
            w.u8(d.algorithm);
            w.u8(d.digestType);
            w.bytes(hex(d.digest));
            break;
        case 37:
            w.u16(d.certType);
            w.u16(d.keyTag);
            w.u8(d.algorithm);
            w.bytes(d.certificateHex === undefined ? Buffer.from(d.certificate, 'base64') : hex(d.certificateHex));
            break;
        case 44:
            w.u8(d.algorithm);
            w.u8(d.fingerprintType);
            w.bytes(hex(d.fingerprint));
            break;
        case 48:
        case 60:
            w.u16(d.flags);
            w.u8(d.protocol ?? 3);
            w.u8(d.algorithm);
            w.bytes(Buffer.from(d.publicKey, 'base64'));
            break;
        case 46:
            w.u16(typeCode(d.typeCovered));
            w.u8(d.algorithm);
            w.u8(d.labels);
            w.u32(d.originalTTL);
            w.u32(dnsTime(d.expiration));
            w.u32(dnsTime(d.inception));
            w.u16(d.keyTag);
            w.name(d.signerName, false);
            w.bytes(Buffer.from(d.signature, 'base64'));
            break;
        case 47:
            w.name(d.nextDomain, false);
            w.bytes(Buffer.from(typeBitmap(d.types ?? [])));
            break;
        case 50: {
            const salt = hex(d.salt ?? '');
            const next = base32hexBytes(d.nextHashedOwnerName);
            w.u8(d.hashAlgorithm);
            w.u8(d.flags ?? 0);
            w.u16(d.iterations);
            w.u8(salt.length);
            w.bytes(salt);
            w.u8(next.length);
            w.bytes(next);
            w.bytes(Buffer.from(typeBitmap(d.types ?? [])));
            break;
        }
        case 51: {
            const salt = hex(d.salt ?? '');
            w.u8(d.hashAlgorithm);
            w.u8(d.flags ?? 0);
            w.u16(d.iterations);
            w.u8(salt.length);
            w.bytes(salt);
            break;
        }
        case 52:
        case 53:
            w.u8(d.usage);
            w.u8(d.selector);
            w.u8(d.matchingType);
            w.bytes(hex(d.associationData));
            break;
        case 61:
            w.bytes(Buffer.from(d, 'base64'));
            break;
        case 256:
            w.u16(d.priority);
            w.u16(d.weight);
            w.bytes(Buffer.from(d.target));
            break;

        // Unknown record types
        default:
            if (!Buffer.isBuffer(d)) {
                throw Error('Raw RDATA required');
            }

            w.bytes(d);
    }

    w.buffer.writeUInt16BE(w.offset - start, p);
}

function recordSets(section) {
    if (section.length <= 1) return section.length ? [section] : [];
    const sets = new Map();
    for (const rr of section) {
        const key = JSON.stringify([normalizeName(rr.name), typeCode(rr.type), rr.class ?? 1]);
        if (!sets.has(key)) sets.set(key, []);
        sets.get(key).push(rr);
    }
    return sets.values();
}

// Encode outgoing DNS response

export function encode(q, result = {}) {
    const tcp = result.transport === 'tcp';
    const advertised = result.serverUdpSize ?? 1232;
    const limit = tcp ? 65535 : Math.min(q.udpSize ?? 512, advertised);
    const ecs = result.clientSubnet;
    const ecsSize = ecs ? 8 + ecs.address.length : 0;
    const optSize = q.edns ? 11 + ecsSize : 0;
    const w = new Writer(limit - optSize);
    const sections = [result.answers ?? [], result.authorities ?? [], result.additionals ?? []];
    const counts = [0, 0, 0];
    const code = result.rcode ?? 0;
    let truncated = false;

    w.u16(q.id);
    w.u16(0);
    w.u16(q.name === undefined ? 0 : 1);
    for (const count of counts) w.u16(count);
    if (q.name !== undefined) {
        w.name(q.name);
        w.u16(q.typeCode);
        w.u16(q.class);
    }

    for (const [index, section] of sections.entries()) {
        for (const set of recordSets(section)) {
            const checkpoint = w.offset;
            try {
                for (const rr of set) record(w, rr);
                counts[index] += set.length;
            } catch (error) {
                if (error !== messageFull || tcp) throw error;
                w.offset = checkpoint;
                for (const [suffix, offset] of w.suffixes) if (offset >= checkpoint) w.suffixes.delete(suffix);
                if (index < 2 || result.referral) {
                    truncated = true;
                    break;
                }
            }
        }
        if (truncated) break;
    }

    if (q.edns) {
        w.limit = limit;
        w.u8(0);
        w.u16(41);
        w.u16(advertised);
        w.u32(((code >>> 4) << 24) | (q.dnssec ? 0x8000 : 0));
        w.u16(ecsSize);
        if (ecs) {
            w.u16(8);
            w.u16(ecsSize - 4);
            w.u16(ecs.family);
            w.u8(ecs.prefix);
            w.u8(ecs.scope);
            w.bytes(ecs.address);
        }
        counts[2]++;
    }
    w.buffer.writeUInt16BE(
        0x8000 | ((q.opcode ?? 0) << 11) | (result.aa ? 1024 : 0) |
        (truncated ? 512 : 0) | (q.rd ? 256 : 0) | (result.ra ? 128 : 0) | (code & 15), 2
    );
    counts.forEach((count, index) => w.buffer.writeUInt16BE(count, 6 + index * 2));
    return w.finish();
}

const normalizeName = value => String(value).toLowerCase().replace(/\.$/, '') || '.';

function dnsTime(value) {
    if (Number.isInteger(value)) return value;
    const text = String(value);
    if (/^\d{14}$/.test(text)) {
        const stamp = Date.UTC(Number(text.slice(0, 4)), Number(text.slice(4, 6)) - 1,
            Number(text.slice(6, 8)), Number(text.slice(8, 10)), Number(text.slice(10, 12)), Number(text.slice(12)));
        return stamp / 1000;
    }
    const stamp = Date.parse(text);
    if (!Number.isFinite(stamp)) throw Error('Invalid DNSSEC time');
    return Math.floor(stamp / 1000);
}

function typeBitmap(types) {
    const windows = new Map();
    for (const value of types) {
        const code = typeCode(value);
        if (!Number.isInteger(code) || code < 0 || code > 65535) throw Error('Invalid DNS type bitmap entry');
        const window = code >>> 8;
        const octet = (code & 255) >>> 3;
        const entries = windows.get(window) ?? [];
        entries[octet] = (entries[octet] ?? 0) | (1 << (7 - (code & 7)));
        windows.set(window, entries);
    }
    return [...windows].sort(([a], [b]) => a - b).flatMap(([window, entries]) => {
        const bytes = Buffer.from(entries);
        return [window, bytes.length, ...bytes];
    });
}

const base32hexAlphabet = '0123456789abcdefghijklmnopqrstuv';
function base32hex(value) {
    let bits = 0, accumulator = 0, output = '';
    for (const byte of value) {
        accumulator = (accumulator << 8) | byte;
        bits += 8;
        while (bits >= 5) { bits -= 5; output += base32hexAlphabet[(accumulator >>> bits) & 31]; }
    }
    if (bits) output += base32hexAlphabet[(accumulator << (5 - bits)) & 31];
    return output;
}

function base32hexBytes(value) {
    const text = String(value).toLowerCase().replace(/=+$/, '');
    let bits = 0, accumulator = 0;
    const output = [];
    for (const char of text) {
        const code = base32hexAlphabet.indexOf(char);
        if (code < 0) throw Error('Invalid base32hex DNS data');
        accumulator = (accumulator << 5) | code;
        bits += 5;
        if (bits >= 8) { bits -= 8; output.push((accumulator >>> bits) & 255); }
    }
    if (bits && (accumulator & ((1 << bits) - 1))) throw Error('Invalid base32hex padding bits');
    return Buffer.from(output);
}

function domainData(record) {
    if (record.rdataHex === undefined) return normalizeName(record.data);
    const data = new Reader(hex(record.rdataHex));
    const target = normalizeName(data.name(false));
    if (data.offset !== data.buffer.length) throw Error('Unexpected domain RDATA');
    return target;
}
const within = (name, zone) => zone === '.' || name === zone || name.endsWith('.' + zone);

function suffixes(name) {
    const candidates = [];
    for (let current = name; current !== '.';) {
        candidates.push(current);
        const dot = current.indexOf('.');
        current = dot === -1 ? '.' : current.slice(dot + 1);
    }
    return [...candidates, '.'];
}

function aliasesFor(code) {
    return [...new Set([code, names[code], `TYPE${code}`].filter(value => value !== undefined))];
}

function matchType(...codes) {
    return { $in: codes.flatMap(aliasesFor) };
}

async function matchingDatabases(read, name) {
    const candidates = suffixes(name);
    const databases = await read('database', {
        filter: { query: { name: { $in: candidates } }, limit: 0 } });
    const hosted = new Set(databases.map(database => database.name));
    return candidates.filter(candidate => hosted.has(candidate));
}

function zoneRecords(read) {
    function records(database, query, limit = 0) {
        const ownerName = typeof query?.name === 'string' ? query.name : undefined;
        if (typeof query?.name === 'string') {
            const { name, ...rest } = query;
            query = { $or: [
                { name, ...rest },
                { domain: name, ...rest }
            ] };
        }
        return read('object', { database, array: 'records', filter: { query, limit } }).then(rows => ownerName === undefined
            ? rows : rows.map(row => ({ ...row, name: row.name ?? row.domain ?? ownerName, data: row.data ?? row.value })));
    }

    return {
        discover: name => matchingDatabases(read, name),
        rrset: async (zone, name, code) => (await records(zone, { name, type: matchType(code) }))
            .map(row => ({ ...row, name: row.name ?? row.domain ?? name, data: row.data ?? row.value })),
        async ownerExists(zone, name) {
            if (zone === name || (await records(zone, { name }, 1)).length) return true;
            const escaped = name.replace(/[^a-z0-9_-]/g, char => '\\' + char);
            return (await records(zone, { name: { $regex: `\\.${escaped}$` } }, 1)).length > 0;
        },
        lookup(zone, name, owners, code) {
            const boundary = { name: { $in: owners }, type: matchType(2, 39) };
            const ownerRecords = { name, type: matchType(code, 5) };
            if (code === 255) return owners.length > 1 ? records(zone, boundary) : [];
            return records(zone, owners.length > 1 ? { $or: [ownerRecords, boundary] } : ownerRecords);
        },
        async any(zone, name) {
            const [row] = await records(zone, { name }, 1);
            return row && typeCode(row.type);
        },
        wildcard: (zone, name) => records(zone, { name }),
        glue: (zone, names) => records(zone, { name: { $in: names }, type: matchType(1, 28) })
    };
}

const typeArray = code => names[code] ?? `TYPE${code}`;

// Keep lookup metadata local to a single DNS request. The DB owns residency.
function hostnameRecords(read, scoped = false) {
    const catalogs = new Map();
    const recordSets = new Map();

    const ownerKey = (zone, name) => scoped ? JSON.stringify([zone, name]) : name;
    const ownerScope = (zone, name) => scoped
        ? { database: zone, hostname: relativeOwner(zone, name) } : { database: name };

    function catalog(zone, name) {
        const key = ownerKey(zone, name);
        if (!catalogs.has(key)) catalogs.set(key, read('array', { ...ownerScope(zone, name), filter: { limit: 0 } })
            .then(rows => rows.map(row => typeCode(row.name))
                .filter((code, i) => isDataType(code) && typeArray(code) === rows[i].name)));
        return catalogs.get(key);
    }

    async function discover(name) {
        if (scoped) return matchingDatabases(read, name);
        const candidates = suffixes(name);
        const databases = await read('database', {
            filter: { query: { name: { $in: candidates } }, limit: 0 } });
        const found = new Set(databases.map(database => database.name));
        const hosted = await Promise.all(candidates.map(async (owner, index) => {
            if (!found.has(owner)) {
                if (!catalogs.has(owner)) catalogs.set(owner, Promise.resolve([]));
                return false;
            }
            return (await catalog(undefined, owner)).includes(6);
        }));
        return candidates.filter((_, i) => hosted[i]);
    }

    async function rrset(zone, name, code) {
        if (!(await catalog(zone, name)).includes(code)) return [];
        const key = JSON.stringify([ownerKey(zone, name), code]);
        if (!recordSets.has(key)) recordSets.set(key, read('object', {
            ...ownerScope(zone, name), array: typeArray(code), filter: { limit: 0 }
        }));
        // A zone tag disambiguates data shared by parent and child zones.
        return (await recordSets.get(key)).filter(row => scoped || row.zone === undefined || row.zone === zone)
            .map(row => ({ ...row, name, type: typeArray(code), data: row.data ?? row.value }));
    }

    async function any(zone, name) {
        for (const code of await catalog(zone, name)) {
            if ((await rrset(zone, name, code)).length) return code;
        }
    }

    return {
        discover,
        rrset,
        any,
        async ownerExists(zone, name) {
            if (zone === name || await any(zone, name)) return true;
            const owner = scoped ? relativeOwner(zone, name) : name;
            const escaped = owner.replace(/[^a-z0-9_-]/g, char => '\\' + char);
            const descendants = await read(scoped ? 'hostname' : 'database', {
                ...(scoped && { database: zone }),
                filter: { query: { name: { $regex: owner === '.' ? '.' : `\\.${escaped}$` } }, limit: 0 }
            });
            for (const { name: child } of descendants) {
                if (await any(zone, scoped ? absoluteOwner(zone, child) : child)) return true;
            }
            return false;
        },
        async lookup(zone, name, owners, code) {
            const checks = [];
            if (code !== 255) {
                checks.push(rrset(zone, name, code).then(rows => rows.length || code === 5 ? rows : rrset(zone, name, 5)));
            }
            if (owners.length > 1) {
                for (const owner of owners) {
                    if (owner !== zone && !(owner === name && code === 2)) checks.push(rrset(zone, owner, 2));
                    if (owner !== name) checks.push(rrset(zone, owner, 39));
                }
            }
            return (await Promise.all(checks)).flat();
        },
        async wildcard(zone, name, code) {
            const selected = code === 255 ? await any(zone, name) : code;
            const rows = selected === undefined ? [] : await rrset(zone, name, selected);
            if (rows.length) return rows;
            const aliases = await rrset(zone, name, 5);
            if (aliases.length) return aliases;
            const other = await any(zone, name);
            return other === undefined ? [] : rrset(zone, name, other);
        },
        async glue(zone, names) {
            return (await Promise.all(names.flatMap(name => [rrset(zone, name, 1), rrset(zone, name, 28)]))).flat();
        }
    };
}

function relativeOwner(zone, name) {
    if (name === zone) return '@';
    const owner = zone === '.' ? name : name.slice(0, -zone.length - 1);
    return owner === '@' ? '\\064' : owner;
}

function absoluteOwner(zone, owner) {
    if (owner === '@') return zone;
    if (owner === '\\064') owner = '@';
    return zone === '.' ? owner : `${owner}.${zone}`;
}

function rrsetRecords(read) {
    function documents(zone, name, codes, limit = 0) {
        const query = codes?.length === 1 ? { type: typeArray(codes[0]) }
            : codes ? { type: { $in: [...new Set(codes.map(typeArray))] } } : undefined;
        return read('object', {
            database: zone, array: relativeOwner(zone, name), filter: { ...query && { query }, limit }
        });
    }

    function unpack(rows, name) {
        const seen = new Set();
        const records = [];
        for (const { type, ttl, records: values } of rows) {
            const code = typeCode(type);
            if (!isDataType(code) || typeArray(code) !== type || seen.has(code) || !Array.isArray(values) || !values.length)
                throw Error(`Invalid or duplicate RRset at ${name}`);
            if (ttl !== undefined && (!Number.isInteger(ttl) || ttl < 0 || ttl > 0xffffffff))
                throw Error(`Invalid RRset TTL at ${name}`);
            seen.add(code);
            for (const value of values) {
                if (!value || typeof value !== 'object' ||
                    !Object.hasOwn(value, 'data') && !Object.hasOwn(value, 'rdataHex'))
                    throw Error(`Missing record data at ${name}`);
                records.push({ ...value, name, type, ttl, data: value.data ?? value.value });
            }
        }
        return records;
    }

    async function rrset(zone, name, code) {
        // A typed read uses the owner array and the type index only.
        const result = await read('object', {
            database: zone, array: relativeOwner(zone, name),
            filter: { query: { type: typeArray(code) }, limit: 1 }
        }, true);
        if (result.filter?.count > 1) throw Error(`Duplicate RRset at ${name}`);
        return unpack(result.object, name);
    }

    async function any(zone, name) {
        const [row] = await documents(zone, name, undefined, 1);
        if (row) return typeCode(row.type);
    }

    return {
        discover: name => matchingDatabases(read, name),
        rrset,
        any,
        async lookup(zone, name, owners, code) {
            const reads = [];
            if (owners.length > 1) {
                for (const owner of owners) {
                    if (owner === name) continue;
                    reads.push(documents(zone, owner, owner === zone ? [39] : [2, 39]).then(rows => unpack(rows, owner)));
                }
            }
            const types = code === 255 ? [] : [code, 5];
            if (name !== zone) types.push(2);
            if (types.length) {
                const unique = [...new Set(types)];
                reads.push(unique.length === 1 ? rrset(zone, name, unique[0])
                    : documents(zone, name, unique).then(rows => unpack(rows, name)));
            }
            return (await Promise.all(reads)).flat();
        },
        async ownerExists(zone, name) {
            if (zone === name || (await any(zone, name)) !== undefined) return true;
            const relative = relativeOwner(zone, name);
            const escaped = relative.replace(/[^a-z0-9_-]/g, char => '\\' + char);
            const children = await read('array', {
                database: zone, filter: { query: { name: { $regex: `\\.${escaped}$` } }, limit: 0 }
            });
            for (const { name: child } of children) {
                if ((await any(zone, absoluteOwner(zone, child))) !== undefined) return true;
            }
            return false;
        },
        async wildcard(zone, name) { return unpack(await documents(zone, name), name); },
        async glue(zone, names) {
            return (await Promise.all(names.map(name => documents(zone, name, [1, 28]).then(rows => unpack(rows, name))))).flat();
        }
    };
}

function recordObject(row, name, code) {
    const key = typeValue(row.typeData ?? row.byType ?? row.recordsByType, code);
    const mappedData = typeValue(row.data, code);
    const mappedRdata = typeValue(row.rdataHex, code);
    if (Array.isArray(row.type) && !key.found && !mappedData.found && !mappedRdata.found)
        throw Error(`Combined ${names[code] ?? code} record requires type-specific data at ${name}`);
    const record = { ...row, ...(key.found ? key.value : {}) };
    for (const [field, value] of Object.entries(row)) {
        const selected = typeValue(value, code);
        if (selected.found) record[field] = selected.value;
    }
    delete record.typeData;
    delete record.byType;
    delete record.recordsByType;
    record.name = name;
    record.data ??= record.value;
    record.type = names[code] ?? code;
    if (!Object.hasOwn(record, 'data') && !Object.hasOwn(record, 'rdataHex'))
        throw Error(`Missing ${record.type} record data at ${name}`);
    if (record.ttl !== undefined && (!Number.isInteger(record.ttl) || record.ttl < 0 || record.ttl > 0xffffffff))
        throw Error(`Invalid ${record.type} TTL at ${name}`);
    return record;
}

function hostnameArrayRecords(read) {
    const cache = new Map();

    async function rows(zone, name, codes, limit = 0) {
        const key = JSON.stringify([zone, name, codes && [...new Set(codes)].sort(), limit]);
        if (!cache.has(key)) {
            const query = codes?.length
                ? { type: { $in: [...new Set(codes.flatMap(typeNames))] } }
                : undefined;
            cache.set(key, read('object', {
                database: zone,
                array: relativeOwner(zone, name),
                filter: { ...query && { query }, limit }
            }));
        }
        return cache.get(key);
    }

    async function records(zone, name, codes) {
        const selected = codes ? new Set(codes) : undefined;
        const output = [];
        for (const row of await rows(zone, name, codes)) {
            const values = typeValues(row.type);
            for (const code of new Set(values)) {
                if (selected && !selected.has(code)) continue;
                output.push(recordObject(row, name, code));
            }
        }
        return output;
    }

    return {
        discover: name => matchingDatabases(read, name),
        rrset: async (zone, name, code) => records(zone, name, [code]),
        async any(zone, name) {
            const [row] = await rows(zone, name, undefined, 1);
            return row && typeValues(row.type)[0];
        },
        async ownerExists(zone, name) {
            if (zone === name || (await rows(zone, name, undefined, 1)).length) return true;
            const owner = relativeOwner(zone, name);
            if (owner === '@') {
                const arrays = await read('array', { database: zone, filter: { limit: 0 } });
                return arrays.some(({ name: child }) => child !== '@');
            }
            const escaped = owner.replace(/[^a-z0-9_-]/g, char => '\\' + char);
            const children = await read('array', {
                database: zone,
                filter: { query: { name: { $regex: `\\.${escaped}$` } }, limit: 0 }
            });
            return children.length > 0;
        },
        async lookup(zone, name, owners, code) {
            const queries = [];
            if (code !== 255) queries.push(records(zone, name, code === 5 ? [5] : [code, 5]));
            if (owners.length > 1) {
                for (const owner of owners) {
                    if (owner !== zone && !(owner === name && code === 2)) queries.push(records(zone, owner, [2]));
                    if (owner !== name) queries.push(records(zone, owner, [39]));
                }
            }
            return (await Promise.all(queries)).flat();
        },
        wildcard: (zone, name) => records(zone, name),
        async glue(zone, names) {
            return (await Promise.all(names.map(name => records(zone, name, [1, 28])))).flat();
        }
    };
}

function createResolver(server, config) {
    const scope = {
        organizationId: config.platformOrganizationId ?? config.organizationId ?? server.organizationId,
        storage: 'dns'
    };

    async function read(target, fields, envelope = false) {
        const result = await server.db.execute({ ...scope, ...fields, execute: `db.${target}.read` });
        if (!result?.success || !Array.isArray(result[target]))
            throw Error(result?.error?.[0] ?? `Invalid DNS ${target} response`);
        return envelope ? result : result[target];
    }

    function createStorage() {
        if (config.recordLayout === 'hostname-records' || config.recordLayout === undefined)
            return hostnameArrayRecords(read);
        if (config.recordLayout === 'rrset') return rrsetRecords(read);
        if (config.recordLayout === 'zone') return zoneRecords(read);
    }

    async function readRouteRows(zone, domain, code) {
        const types = [...new Set([...aliasesFor(code), '*'])];
        const layout = config.recordLayout;
        if (layout === 'zone') {
            const type = { $in: types };
            const query = { $or: ['domain', 'name', 'hostname'].map(field => ({ [field]: domain, type })) };
            return read('object', { database: zone, array: 'records', filter: { query, limit: 0 } });
        }
        if (layout === 'hostname-type' || layout === 'hostname') {
            const arrays = [...new Set([typeArray(code), '*'])];
            const scope = layout === 'hostname-type'
                ? { database: zone, hostname: relativeOwner(zone, domain) }
                : { database: domain };
            const rows = await Promise.all(arrays.map(async array => ({
                array,
                rows: await read('object', { ...scope, array, filter: { limit: 0 } })
            })));
            return rows.flatMap(({ array, rows }) => rows.map(row => ({ type: array, ...row })));
        }
        const query = { type: { $in: types } };
        return read('object', {
            database: zone,
            array: relativeOwner(zone, domain),
            filter: { query, limit: 0 }
        });
    }

    function routeDomainMatches(record, domain, zone) {
        const value = record.domain ?? record.hostname ?? record.name;
        if (value === undefined) return true;
        if (typeof value !== 'string') return false;
        if (value === '@') return domain === zone;
        const normalized = normalizeName(value);
        const absolute = normalized.includes('.') || normalized === '.'
            ? normalized : absoluteOwner(zone, normalized);
        return absolute === domain;
    }

    async function findRecordRoute(question) {
        const code = question.typeCode ?? typeCode(question.type);
        if (question.version || question.opcode || question.class !== undefined && question.class !== 1 ||
            !isDataType(code) && code !== 255) return { matched: false };
        const name = normalizeName(question.name);
        const storage = createStorage() ?? hostnameRecords(read, config.recordLayout === 'hostname-type');
        const zones = await storage.discover(name);
        for (const zone of zones) {
            const path = suffixes(name);
            const zoneIndex = path.indexOf(zone);
            const domains = [name];
            for (let i = 1; i <= zoneIndex; i++) domains.push(path[i] === '.' ? '*' : `*.${path[i]}`);
            for (const domain of [...new Set(domains)]) {
                const rows = await readRouteRows(zone, domain, code);
                const candidates = rows.flatMap(row => Array.isArray(row.records)
                    ? row.records.map(value => ({ ...row, ...value, type: row.type ?? value.type })) : [row])
                    .filter(row => routeDomainMatches(row, domain, zone));
                const exact = candidates.filter(row => (Array.isArray(row.type) ? row.type : [row.type])
                    .some(value => value !== '*' && typeCode(value) === code));
                if (exact.length) return { matched: true, route: exact.find(row => row.udp)?.udp };
                const wildcard = candidates.filter(row => (Array.isArray(row.type) ? row.type : [row.type]).includes('*'));
                if (wildcard.length) return { matched: true, route: wildcard.find(row => row.udp)?.udp };
            }
        }
        return { matched: false };
    }

    async function negative(records, zone, answers, rcode) {
        const [soa] = await records.rrset(zone, zone, 6);
        if (!soa) return { rcode: 2 };
        const raw = soa.rdataHex === undefined ? undefined : hex(soa.rdataHex);
        const minimum = raw ? raw.readUInt32BE(raw.length - 4) : soa.data.minimum;
        const ttl = Math.min(soa.ttl ?? config.defaultTTL, minimum);
        return { aa: true, rcode, answers, authorities: [{ ...soa, ttl }] };
    }

    async function referral(records, zone, authorities, answers) {
        const cut = authorities[0].name;
        const names = [...new Set(authorities.map(domainData).filter(target => within(target, cut)))];
        const additionals = names.length
            ? await records.glue(zone, names)
            : [];
        return { aa: Boolean(answers.length), referral: true, answers, authorities, additionals };
    }

    async function resolve(q) {
        const code = q.typeCode ?? (q.type === 'ANY' ? 255 : typeCode(q.type));
        if (q.version) return { rcode: 16 };
        if (q.opcode) return { rcode: 4 };
        if (q.class !== undefined && q.class !== 1) return { rcode: 5 };
        if (code === 251 || code === 252) return { rcode: 5 };
        if (code !== 255 && !isDataType(code)) return { rcode: 4 };

        if (typeof q.name !== 'string') return { rcode: 1 };
        let name = normalizeName(q.name);
        const records = createStorage() ?? hostnameRecords(read, config.recordLayout === 'hostname-type');
        const answers = [];
        const visited = new Set();
        for (let depth = 0; depth < 16; depth++) {
            if (visited.has(name)) return { rcode: 2 };
            visited.add(name);
            const hosted = await records.discover(name);
            // A DS at a hosted child's apex belongs to its parent.
            const zone = code === 43 && hosted[0] === name && hosted.length > 1 ? hosted[1] : hosted[0];
            if (!zone) return answers.length ? { aa: true, answers } : { rcode: 5 };

            const path = suffixes(name);
            const belowApex = path.slice(0, path.indexOf(zone));
            const owners = [zone, ...belowApex.slice().reverse()];
            const rows = await records.lookup(zone, name, owners, code);
            if (belowApex.length) {
                let rewritten = false;
                for (const owner of owners) {
                    const ns = rows.filter(rr => rr.name === owner && typeCode(rr.type) === 2);
                    if (ns.length && owner !== zone && !(code === 43 && owner === name))
                        return referral(records, zone, ns, answers);
                    const dname = rows.find(rr => rr.name === owner && typeCode(rr.type) === 39);
                    if (dname && owner !== name) {
                        answers.push(dname);
                        const original = name;
                        const target = domainData(dname);
                        const prefix = name.slice(0, owner === '.' ? name.length : -owner.length - 1);
                        name = target === '.' ? prefix : prefix + '.' + target;
                        const wireLength = name.replace(/\\[0-9]{3}/g, 'x').length + 2;
                        if (wireLength > 255) return { aa: true, rcode: 6, answers };
                        answers.push({ name: original, type: 'CNAME', ttl: dname.ttl, data: name });
                        if (code === 5) return { aa: true, answers };
                        rewritten = true;
                        break;
                    }
                }
                if (rewritten) continue;
            }

            const selected = rows.filter(rr => rr.name === name && typeCode(rr.type) === code);
            if (selected.length) return { aa: true, answers: [...answers, ...selected] };

            if (code === 255) {
                const found = await records.any(zone, name);
                if (found !== undefined) return { aa: true, answers: [...answers,
                    ...(await records.rrset(zone, name, found))] };
            }
            let cname = rows.find(rr => rr.name === name && typeCode(rr.type) === 5);
            if (!cname) {
                if (await records.ownerExists(zone, name)) return negative(records, zone, answers, 0);
                for (const ancestor of path.slice(1, path.indexOf(zone) + 1)) {
                    if (!(await records.ownerExists(zone, ancestor))) continue;
                    const wildcardName = ancestor === '.' ? '*' : '*.' + ancestor;
                    const wildcard = await records.wildcard(zone, wildcardName, code);
                    if (!wildcard.length) break;
                    const type = code === 255 ? typeCode(wildcard[0].type) : code;
                    const matches = wildcard.filter(rr => typeCode(rr.type) === type);
                    if (matches.length)
                        return { aa: true, answers: [...answers, ...matches.map(rr => ({ ...rr, name }))] };
                    cname = wildcard.find(rr => typeCode(rr.type) === 5);
                    if (!cname) return negative(records, zone, answers, 0);
                    cname = { ...cname, name };
                    break;
                }
            }
            if (!cname) return negative(records, zone, answers, 3);
            answers.push(cname);
            name = domainData(cname);
        }
        return { rcode: 2 };
    }

    resolve.route = findRecordRoute;
    return resolve;
}

function findUpstream(settings, name) {
    const routes = [];
    const add = (source, keyed = false) => {
        if (Array.isArray(source)) {
            for (const route of source) if (route && typeof route === 'object') routes.push(route);
        } else if (source && typeof source === 'object') {
            if (source.host && source.transport) routes.push(source);
            else if (keyed) {
                for (const [domain, route] of Object.entries(source))
                    if (route && typeof route === 'object') routes.push({ domain, ...route });
            }
        }
    };
    add(settings?.routes, true);
    add(settings?.upstreams, true);
    add(settings?.domains, true);
    add(settings?.resolution, true);
    if (settings?.upstream && typeof settings.upstream === 'object') add(settings.upstream, true);
    const queryName = normalizeName(name);
    return routes
        .map(route => {
            const rawDomain = route.domain ?? route.zone ?? route.name ?? route.hostname;
            const upstream = route.udp && typeof route.udp === 'object' ? { ...route, ...route.udp } : route;
            return { route: { ...upstream, transport: upstream.transport ?? (route.udp ? 'udp' : upstream.type) },
                domain: typeof rawDomain === 'string' && rawDomain.trim() ? normalizeName(rawDomain) : '' };
        })
        .filter(({ route, domain }) => route.transport === 'udp' && route.host && domain &&
            (queryName === domain || queryName.endsWith(`.${domain}`)))
        .sort((a, b) => b.domain.length - a.domain.length)[0]?.route;
}

function tcpUpstream({ host, port, message, timeout }) {
    return new Promise((resolve, reject) => {
        const socket = net.connect({ host, port });
        let settled = false;
        let data = Buffer.alloc(0);
        const finish = (error, response) => {
            if (settled) return;
            settled = true;
            socket.destroy();
            if (error) reject(error);
            else resolve(response);
        };
        socket.setTimeout(timeout, () => finish(Object.assign(new Error('DNS upstream TCP request timed out.'), { code: 'ETIMEDOUT' })));
        socket.once('error', error => finish(error));
        socket.once('connect', () => {
            const frame = Buffer.allocUnsafe(message.length + 2);
            frame.writeUInt16BE(message.length, 0);
            message.copy(frame, 2);
            socket.write(frame);
        });
        socket.on('data', chunk => {
            data = Buffer.concat([data, chunk]);
            if (data.length < 2) return;
            const length = data.readUInt16BE(0);
            if (data.length >= length + 2) finish(null, data.subarray(2, length + 2));
        });
        socket.once('end', () => {
            if (!settled) finish(new Error('DNS upstream TCP connection ended before a full response.'));
        });
    });
}

function validateUpstreamResponse(message, question) {
    const response = decodeMessage(message);
    const matched = response.questions.length === 1 &&
        response.questions[0].name === normalizeName(question.name) &&
        response.questions[0].typeCode === question.typeCode &&
        response.questions[0].class === question.class;
    if (!(response.flags & 0x8000) || response.id !== question.id || !matched)
        throw Error('DNS upstream returned a response for a different transaction or question');
    return response;
}

function encodeUpstreamTruncation(question, response, config) {
    return encode(question, {
        answers: response.answers,
        authorities: response.authorities,
        additionals: response.additionals.filter(record => typeCode(record.type) !== 41),
        rcode: response.flags & 15,
        aa: Boolean(response.flags & 0x0400),
        ra: Boolean(response.flags & 0x0080),
        transport: 'udp',
        serverUdpSize: config.maxUdpSize
    });
}

function upstreamDestinations(route) {
    const entries = Array.isArray(route) ? route : [route];
    return entries.flatMap(entry => {
        if (!entry || typeof entry !== 'object') return [];
        if (Array.isArray(entry.servers)) return entry.servers.map(server => ({ ...entry, ...server, servers: undefined }));
        if (Array.isArray(entry.host)) return entry.host.map(host => ({ ...entry, host }));
        return [entry];
    }).filter(destination => typeof destination?.host === 'string' && destination.host);
}

function createResponder(resolve, config, onError, routeForQuery, sendUdp) {
    return async (buffer, transport, remote) => {
        if (buffer.length < 2 || (buffer.length >= 4 && (buffer[2] & 128))) return;
        const settings = { transport, serverUdpSize: config.maxUdpSize };
        let question;
        try {
            question = decode(buffer);
        } catch {
            const opcode = ((buffer[2] ?? 0) >> 3) & 15;
            return encode({ id: buffer.readUInt16BE(0), opcode, rd: Boolean((buffer[2] ?? 0) & 1) },
                { ...settings, rcode: buffer.length >= 12 && opcode ? 4 : 1 });

        }
        try {
            const route = await routeForQuery(question);
            if (route) {
                let upstream;
                let response;
                let lastError;
                for (const destination of upstreamDestinations(route)) {
                    const timeout = Number(destination.timeout ?? route.timeout ?? config.upstreamTimeout ?? 3000);
                    const host = destination.host;
                    const port = Number(destination.port ?? route.port ?? 53);
                    try {
                        upstream = await sendUdp({ host, port, message: buffer, timeout });
                        response = validateUpstreamResponse(upstream, question);
                        if (response.flags & 0x0200) {
                            upstream = await tcpUpstream({ host, port, message: buffer, timeout });
                            response = validateUpstreamResponse(upstream, question);
                        }
                        break;
                    } catch (error) { lastError = error; }
                }
                if (!response) throw lastError ?? Error('DNS UDP route has no valid upstream destination');
                if (transport !== 'tcp' && upstream.length > Math.min(config.maxUdpSize, question.udpSize ?? 512))
                    return encodeUpstreamTruncation(question, response, config);
                return upstream;
            }
            const result = await resolve(question, remote);
            for (const section of ['answers', 'authorities', 'additionals']) {
                if (result[section]) result[section] = result[section].map(rr => rr.ttl === undefined
                    ? { ...rr, ttl: config.defaultTTL } : rr);
            }
            return encode(question, { ...result, ...settings });
        } catch (error) {
            onError(error);
            return encode(question, { ...settings, rcode: 2 });
        }
    };
}

function bind(listener, start) {
    return new Promise((resolve, reject) => {
        const fail = error => { listener.off('listening', ready); reject(error); };
        const ready = () => { listener.off('error', fail); resolve(); };
        listener.once('error', fail);
        listener.once('listening', ready);
        try { start(); } catch (error) { listener.off('error', fail); fail(error); }
    });
}

async function serveTCP(connection, respond) {
    connection.setTimeout(10000, () => connection.destroy());
    const header = Buffer.allocUnsafe(2);
    let packet;
    let used = 0;
    for await (const chunk of connection) {
        let offset = 0;
        while (offset < chunk.length) {
            const target = packet ?? header;
            const length = Math.min(target.length - used, chunk.length - offset);
            chunk.copy(target, used, offset, offset + length);
            used += length;
            offset += length;
            if (used < target.length) continue;
            used = 0;
            if (!packet) {
                const expected = header.readUInt16BE(0);
                if (expected === 0) return connection.destroy();
                packet = Buffer.allocUnsafe(expected);
                continue;
            }
            const body = await respond(packet, 'tcp', { address: connection.remoteAddress });
            packet = undefined;
            if (!body) continue;
            const reply = Buffer.allocUnsafe(body.length + 2);
            reply.writeUInt16BE(body.length);
            body.copy(reply, 2);
            await new Promise((resolve, reject) => connection.write(reply, error => error ? reject(error) : resolve()));
        }
    }
    connection.end();
}

export async function DNS(server) {
    if (!server?.db?.execute) throw new TypeError('DNS requires server.db.execute');
    const configuredDNS = server.config?.get?.('isDNS');
    if (server.isDNS === undefined || server.isDNS === null) {
        if (configuredDNS !== undefined && configuredDNS !== null)
            server.isDNS = configuredDNS === true || configuredDNS === 'true';
    }
    const local = await server.config?.get?.('dns');
    const remote = server.organizationId ? await server.config?.query?.('dns') : undefined;
    const config = { enabled: true, port: 53,
        defaultTTL: 60, maxUdpSize: 1232, ...local, ...remote };
    const isWorker = server.isWorker ?? true;
    if (!isWorker || server.isDNS === false) config.enabled = false;
    if (config.recordLayout !== undefined && !['zone', 'hostname', 'rrset', 'hostname-type', 'hostname-records'].includes(config.recordLayout))
        throw Error('Invalid DNS record layout');
    let bindAddress = config.addresses ?? config.address ?? server.config?.get?.('bindIp');
    config.maxUdpSize = Number(config.maxUdpSize);
    if (!Number.isInteger(config.maxUdpSize) || config.maxUdpSize < 512 || config.maxUdpSize > 65507)
        throw Error('Invalid DNS UDP size');

    const onError = error => server.emit?.('dnsError', error);
    const lookup = createResolver(server, config);
    const resolve = async (request, client) => {
        try {
            const result = await lookup(request);
            const policy = server.selectDnsRecords;
            const subnet = request.clientSubnet;
            if (policy && subnet && !request.version) result.clientSubnet = { ...subnet, scope: 0 };
            const code = request.typeCode ?? typeCode(request.type);
            if ((code !== 1 && code !== 28) || request.dnssec || !result.answers?.length)
                return result;
            const candidates = result.answers.filter(rr => typeCode(rr.type) === code);
            if (!candidates.length) return result;

            // DNS-only and proxying nodes route application connections elsewhere.
            // Their own address must not be offered as an application destination.
            const excludesSelf = server.isDNS === true ||
                (server.isDNS !== false && server.state?.isDNS) ||
                server.isProxy === true || (server.isProxy !== false && server.state?.isProxy);
            const ownAddress = excludesSelf ? addressKey(server.ip) : null;
            const eligible = ownAddress
                ? candidates.filter(rr => addressKey(rr.data) !== ownAddress)
                : candidates;
            if (!eligible.length) throw Error('DNS has no eligible application addresses');

            const selected = policy
                ? await policy.call(server, { request, client, records: eligible.slice() })
                : undefined;
            if (selected === undefined) {
                if (ownAddress) {
                    const keep = new Set(eligible);
                    result.answers = result.answers.filter(rr => typeCode(rr.type) !== code || keep.has(rr));
                }
                return result;
            }
            if (!Array.isArray(selected) || !selected.length || selected.some(rr => !eligible.includes(rr)))
                throw Error('DNS policy must return a nonempty subset of the address RRset');
            const keep = new Set(selected);
            result.answers = result.answers.filter(rr => typeCode(rr.type) !== code || keep.has(rr));
            if (subnet) result.clientSubnet.scope = subnet.prefix;
            return result;
        } catch (error) { onError(error); return { rcode: 2 }; }
    };
    const routeForQuery = async question => {
        const recordRoute = await lookup.route(question);
        if (recordRoute.matched) return recordRoute.route;
        const databaseConfig = await server.config?.query?.('dns');
        return findUpstream({ ...config, ...databaseConfig }, question.name);
    };
    const respond = createResponder(resolve, config, onError, routeForQuery,
        options => {
            if (typeof server.udp?.send !== 'function')
                throw Error('[@cocreate/dns] UDP forwarding requires CoCreate UDP or a compatible send implementation.');
            return server.udp.send(options);
        });
    const listeners = [];
    const connections = new Set();
    const registeredTcpHandlers = new WeakSet();
    const activeUdpListeners = new WeakSet();
    let pendingUdp = 0;
    let boundPort = Number(config.port);
    let ownsUdpListener = false;
    let starting;
    let stopping;
    let cordoned = false;

    function handleConnection(connection) {
        if (cordoned) return connection.destroy();
        connections.add(connection);
        connection.once('close', () => connections.delete(connection));
        serveTCP(connection, (...args) => cordoned ? undefined : respond(...args)).catch(error => {
            if (!connection.destroyed) onError(error);
            connection.destroy();
        });
    }

    function handleMessage(packet, client) {
        const udp = this;
        if (cordoned || !activeUdpListeners.has(udp) || pendingUdp >= 256 || stopping) return;
        pendingUdp++;
        respond(packet, 'udp', client).then(body => {
            if (body && activeUdpListeners.has(udp) && !stopping)
                udp.send(body, client.port, client.address, error => { if (error) onError(error); });
        }).catch(onError).finally(() => { pendingUdp--; });
    }

    async function close() {
        for (const socket of connections) socket.destroy();
        await Promise.all(listeners.splice(0).map(listener => new Promise(done => {
            if (!listener.listening) return done();
            try { listener.close(() => done()); } catch { done(); }
        })));
        const udp = ownsUdpListener ? server.udp?.[boundPort] : undefined;
        ownsUdpListener = false;
        if (udp && !udp.closed) await new Promise(done => { try { udp.close(done); } catch { done(); } });
    }

    function start() {
        if (stopping) return stopping.then(start);
        if (!config.enabled || listeners.length && !starting) return Promise.resolve(api);
        starting ??= (async () => {
            if (typeof server.udp?.createServer !== 'function')
                throw Error('[@cocreate/dns] Requires CoCreate UDP or a compatible UDP implementation.');
            if (typeof server.tcp?.createServer !== 'function')
                throw Error('[@cocreate/dns] Requires CoCreate TCP or a compatible TCP implementation.');
            if (bindAddress == null)
                throw Error('[@cocreate/dns] No local bind address. Initialize CoCreate UDP or configure dns.address.');
            const addresses = [bindAddress].flat();
            if (!addresses.length) throw Error('DNS requires a listening address');
            if (!(config.platformOrganizationId ?? config.organizationId ?? server.organizationId))
                throw Error('DNS requires a platform organization');
            let port = Number(config.port);
            if (addresses.some(host => !net.isIP(host))) throw Error('DNS listening addresses must be IPv4 or IPv6 addresses');
            const hasIPv4 = addresses.some(host => net.isIP(host) === 4);
            const hasIPv6 = addresses.some(host => net.isIP(host) === 6);
            const dualStack = hasIPv4 && hasIPv6 || addresses.includes('::');
            const tcpHost = dualStack ? '::' : addresses[0];
            server.tcp.createServer(port, { raw: true });
            const tcp = server.tcp[port];
            tcp.managedByDns = true;
            tcp.maxConnections = 256;
            if (!registeredTcpHandlers.has(tcp)) {
                tcp.on('connection', handleConnection);
                tcp.on('error', onError);
                registeredTcpHandlers.add(tcp);
            }
            await bind(tcp, () => tcp.listen({ host: tcpHost, port, ipv6Only: hasIPv6 && !dualStack }));
            listeners.push(tcp);
            port = tcp.address().port;
            boundPort = port;
            const udpHost = dualStack ? '::' : addresses[0];
            const family = net.isIP(udpHost);
            server.udp.createServer(port, {
                type: family === 6 ? 'udp6' : 'udp4',
                ipv6Only: family === 6 && !dualStack,
                reusePort: true
            });
            ownsUdpListener = true;
            const udp = server.udp[port];
            udp.on('message', handleMessage);
            udp.on('error', onError);
            try { await bind(udp, () => udp.bind({ port, address: udpHost, ipv6Only: family === 6 && !dualStack })); }
            catch (error) { try { udp.close(); } catch {} throw error; }
            activeUdpListeners.add(udp);
            return api;
        })().catch(async error => { await close(); throw error; }).finally(() => { starting = undefined; });
        return starting;
    }

    function stop() {
        stopping ??= Promise.resolve(starting).catch(() => {}).then(close).finally(() => { stopping = undefined; });
        return stopping;
    }

    const api = {
        config, enabled: config.enabled !== false, start, stop, resolve, decode,
        encode(response, result) { return encode(response.question ?? response, result ?? response); }
    };
    const onCordon = ({ value }) => {
        cordoned = Boolean(value);
    };
    if (typeof server.on === 'function') {
        server.on('state.cordon', onCordon);
        server.on('server.ready', start);
    }
    (server.shutdownHandlers ??= new Set()).add(async () => {
        cordoned = true;
        server.off?.('state.cordon', onCordon);
        server.off?.('server.ready', start);
        await stop();
    });
    if (typeof server.on !== 'function' || (server.isWorker === undefined && server.isPrimary === undefined)) await start();
    return api;
}

export default { init: DNS };
