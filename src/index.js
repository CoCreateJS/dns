import DNS from './dns.js';

export { DNS };
export { decode, decodeMessage, encode } from './dns.js';

/** Initialize CoCreate DNS with the shared CoCreate server context. */
export default { init: DNS };
