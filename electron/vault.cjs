const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;

function deriveKey(masterPassword, saltBuf) {
  return crypto.scryptSync(masterPassword, saltBuf, 32, { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P });
}

function scorePassword(pwd) {
  if (!pwd) return { score: 0, label: 'Empty', entropyBits: 0 };
  let charset = 0;
  if (/[a-z]/.test(pwd)) charset += 26;
  if (/[A-Z]/.test(pwd)) charset += 26;
  if (/[0-9]/.test(pwd)) charset += 10;
  if (/[^a-zA-Z0-9]/.test(pwd)) charset += 32;
  const entropyBits = Math.round(pwd.length * Math.log2(Math.max(charset, 1)));
  let label = 'Weak';
  let score = 25;
  if (entropyBits >= 80 && pwd.length >= 14) {
    label = 'Unbreakable';
    score = 100;
  } else if (entropyBits >= 60 && pwd.length >= 10) {
    label = 'Strong';
    score = 80;
  } else if (entropyBits >= 40 && pwd.length >= 8) {
    label = 'Fair';
    score = 55;
  }
  return { score, label, entropyBits };
}

function generateStrongPassword(length = 18, includeSymbols = true) {
  const lower = 'abcdefghijkmnopqrstuvwxyz';
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const digits = '23456789';
  const symbols = '!@#$%^&*()-_=+[]{}';
  const all = lower + upper + digits + (includeSymbols ? symbols : '');
  const len = Math.max(10, Math.min(64, Number(length) || 18));
  const chars = [
    lower[crypto.randomInt(lower.length)],
    upper[crypto.randomInt(upper.length)],
    digits[crypto.randomInt(digits.length)],
  ];
  if (includeSymbols) chars.push(symbols[crypto.randomInt(symbols.length)]);
  while (chars.length < len) {
    chars.push(all[crypto.randomInt(all.length)]);
  }
  // Fisher-Yates cryptographic shuffle
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

function createVaultManager(dataDir) {
  const vaultFile = path.join(dataDir, 'credential_vault.enc.json');
  let unlockedKey = null;
  let unlockedSalt = null;
  let cachedEntries = null;

  function isInitialized() {
    return fs.existsSync(vaultFile);
  }

  function isUnlocked() {
    return Boolean(unlockedKey && cachedEntries);
  }

  function encryptAndSave(entries, key, salt) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const plaintext = Buffer.from(JSON.stringify({ version: 1, entries }), 'utf8');
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const authTag = cipher.getAuthTag();
    const payload = {
      version: 1,
      algorithm: 'AES-256-GCM',
      kdf: 'scrypt',
      salt: salt.toString('hex'),
      iv: iv.toString('hex'),
      authTag: authTag.toString('hex'),
      ciphertext: ciphertext.toString('hex'),
      updatedAt: new Date().toISOString(),
    };
    fs.writeFileSync(vaultFile, JSON.stringify(payload, null, 2), 'utf8');
  }

  function setupVault(masterPassword) {
    if (!masterPassword || masterPassword.length < 8) {
      throw new Error('Master password must be at least 8 characters long.');
    }
    const salt = crypto.randomBytes(16);
    const key = deriveKey(masterPassword, salt);
    unlockedKey = key;
    unlockedSalt = salt;
    cachedEntries = [];
    encryptAndSave(cachedEntries, key, salt);
    return getStatus();
  }

  function unlockVault(masterPassword) {
    if (!isInitialized()) throw new Error('Vault is not initialized yet.');
    const raw = JSON.parse(fs.readFileSync(vaultFile, 'utf8'));
    const salt = Buffer.from(raw.salt, 'hex');
    const iv = Buffer.from(raw.iv, 'hex');
    const authTag = Buffer.from(raw.authTag, 'hex');
    const ciphertext = Buffer.from(raw.ciphertext, 'hex');
    const key = deriveKey(masterPassword, salt);
    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
      decipher.setAuthTag(authTag);
      const dec = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
      const parsed = JSON.parse(dec);
      unlockedKey = key;
      unlockedSalt = salt;
      cachedEntries = Array.isArray(parsed.entries) ? parsed.entries : [];
      return getStatus();
    } catch {
      throw new Error('Incorrect Master Password. Vault decryption failed.');
    }
  }

  function lockVault() {
    if (unlockedKey) unlockedKey.fill(0);
    unlockedKey = null;
    unlockedSalt = null;
    cachedEntries = null;
    return getStatus();
  }

  function listEntries() {
    if (!isUnlocked()) throw new Error('Vault is locked.');
    // Compute reuse count across entries for password hygiene warnings
    const freq = {};
    for (const e of cachedEntries) {
      freq[e.password] = (freq[e.password] || 0) + 1;
    }
    return cachedEntries.map((e) => ({
      ...e,
      strength: scorePassword(e.password),
      reused: freq[e.password] > 1,
    }));
  }

  function saveEntry(input) {
    if (!isUnlocked()) throw new Error('Vault is locked.');
    if (!input.title || !input.password) {
      throw new Error('Title and password are required.');
    }
    const now = new Date().toISOString();
    const entry = {
      id: input.id || crypto.randomUUID(),
      title: input.title.trim(),
      username: (input.username || '').trim(),
      password: input.password,
      url: (input.url || '').trim(),
      category: input.category || 'Login',
      notes: (input.notes || '').trim(),
      updatedAt: now,
    };
    const idx = cachedEntries.findIndex((e) => e.id === entry.id);
    if (idx >= 0) cachedEntries[idx] = entry;
    else cachedEntries.unshift(entry);
    encryptAndSave(cachedEntries, unlockedKey, unlockedSalt);
    return listEntries();
  }

  function deleteEntry(id) {
    if (!isUnlocked()) throw new Error('Vault is locked.');
    cachedEntries = cachedEntries.filter((e) => e.id !== id);
    encryptAndSave(cachedEntries, unlockedKey, unlockedSalt);
    return listEntries();
  }

  function getStatus() {
    return {
      initialized: isInitialized(),
      unlocked: isUnlocked(),
      entryCount: cachedEntries ? cachedEntries.length : 0,
      encryption: 'AES-256-GCM + scrypt (Zero-Knowledge Local Vault)',
    };
  }

  return {
    getStatus,
    setupVault,
    unlockVault,
    lockVault,
    listEntries,
    saveEntry,
    deleteEntry,
    generateStrongPassword,
    scorePassword,
  };
}

module.exports = { createVaultManager, scorePassword, generateStrongPassword };
