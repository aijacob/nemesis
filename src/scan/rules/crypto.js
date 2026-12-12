// Cryptography and randomness mistakes.
const JS = ['js', 'ts'];

export default [
  {
    id: 'NMS-CRY-001', title: 'Weak hash used for passwords or signatures (MD5/SHA-1)', severity: 'medium', cwe: 'CWE-327', owasp: 'A02', langs: ['*'],
    pattern: /createHash\s*\(\s*["'](?:md5|sha1|md4)["']\)|hashlib\.(?:md5|sha1)\s*\(|MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']\)|\bmd5\s*\(\s*\$|sha1\s*\(\s*\$|Digest::MD5|crypto\/md5|crypto\/sha1|MD5\.Create\(|SHA1\.Create\(/i,
    notIf: /usedforsecurity\s*=\s*False|etag|checksum|cache|fingerprint/i,
    confidence: 0.5,
  },
  {
    id: 'NMS-CRY-002', title: 'Broken cipher or ECB mode', severity: 'high', cwe: 'CWE-327', owasp: 'A02', langs: ['*'],
    pattern: /\b(?:des|des-ede|des-ede3|rc4|rc2|bf|blowfish)(?:-[a-z0-9]+)?["']|AES\/ECB|aes-\d+-ecb|MODE_ECB|Cipher\.getInstance\s*\(\s*["']AES["']\)|createCipher\s*\(/i,
    confidence: 0.65,
  },
  {
    id: 'NMS-CRY-003', title: 'Static or zero initialization vector', severity: 'high', cwe: 'CWE-329', owasp: 'A02', langs: ['*'],
    pattern: /\b(?:iv|IV|nonce)\s*[:=]\s*(?:Buffer\.alloc\(\s*\d+\s*\)|b?["'][^"']{8,32}["']|new byte\[\s*\d+\s*\]|bytes\(\s*\d+\s*\)|\[\s*0\s*(?:,\s*0\s*){7,})/,
    notIf: /\$\{|<(?:script|style|meta)\b|randomBytes|getRandomValues|urandom|secrets\.|crypto\.random/,
    confidence: 0.55,
  },
  {
    id: 'NMS-CRY-004', title: 'Insecure randomness for security-sensitive value', severity: 'medium', cwe: 'CWE-338', owasp: 'A02', langs: [...JS, 'py', 'java', 'php', 'go', 'rb'],
    pattern: /(?:token|secret|password|passwd|salt|nonce|otp|session|reset|api_?key|csrf|code)\w*\s*[:=][^;\n]*(?:Math\.random\(|random\.(?:random|randint|choice|choices|randrange)\(|new Random\(|\brand\(|mt_rand\(|math\/rand|Random\.new)/i,
    confidence: 0.65,
  },
  {
    id: 'NMS-CRY-005', title: 'Password hashed without a slow KDF', severity: 'high', cwe: 'CWE-916', owasp: 'A02', langs: ['*'],
    pattern: /(?:password|passwd|pwd)\w*[^;\n]{0,40}(?:createHash\s*\(\s*["']sha(?:256|512)["']|hashlib\.sha(?:256|512)\(|hash\(\s*["']sha(?:256|512)["'])/i,
    confidence: 0.55,
  },
  {
    id: 'NMS-CRY-006', title: 'RSA key shorter than 2048 bits', severity: 'medium', cwe: 'CWE-326', owasp: 'A02', langs: ['*'],
    pattern: /(?:modulusLength|key_size|keysize|KeySize|bits)\s*[:=]\s*(?:512|768|1024)\b|generateKeyPair(?:Sync)?\s*\(\s*["']rsa["'][^)]*(?:512|1024)\b|RSA\.generate\s*\(\s*(?:512|1024)\b/,
    confidence: 0.75,
  },
  {
    id: 'NMS-CRY-007', title: 'bcrypt cost factor below 10', severity: 'low', cwe: 'CWE-916', owasp: 'A02', langs: [...JS, 'py'],
    pattern: /(?:bcrypt\.(?:hash|hashSync|genSalt|genSaltSync)\s*\([^)]*,\s*[1-9]\s*[,)]|gensalt\s*\(\s*rounds\s*=\s*[1-9]\s*\))/,
    confidence: 0.7,
  },
];
