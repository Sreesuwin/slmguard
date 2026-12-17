const crypto = require('crypto');
const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const ecdh = crypto.createECDH('prime256v1');
const digest = crypto.createHash('sha256').update('ok').digest('hex');
module.exports = { publicKey, privateKey, ecdh, digest };
