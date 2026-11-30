'use strict';
// Runs only in a disposable copy container using the official Scrypted driver.
// No plugin, server, radio or camera code is loaded.
const fs = require('node:fs');
const crypto = require('node:crypto');

function checksum(hash, key, value) {
  const sizes = Buffer.alloc(16);
  sizes.writeBigUInt64BE(BigInt(key.length), 0);
  sizes.writeBigUInt64BE(BigInt(value.length), 8);
  hash.update(sizes).update(key).update(value);
}

async function exportCopy(Level, root, limits) {
  if (!Number.isSafeInteger(limits.max_bytes) || limits.max_bytes < 1048576 || limits.max_bytes > 2 ** 50
      || !Number.isInteger(limits.timeout_seconds) || limits.timeout_seconds < 1 || limits.timeout_seconds > 86400)
    throw new Error('copy_budget_required');
  const deadline = Date.now() + limits.timeout_seconds * 1000;
  const sourcePath = root + '/source';
  const targetPath = root + '/export';
  if (!fs.lstatSync(sourcePath).isDirectory() || fs.existsSync(targetPath)
      || !fs.lstatSync(sourcePath + '/CURRENT').isFile())
    throw new Error('existing_disposable_source_and_absent_target_required');
  const options = { keyEncoding: 'buffer', valueEncoding: 'buffer' };
  const source = new Level(sourcePath, { ...options, createIfMissing: false });
  const target = new Level(targetPath, { ...options, errorIfExists: true });
  let records = 0, bytes = 0;
  const original = crypto.createHash('sha256');
  const restored = crypto.createHash('sha256');
  try {
    await source.open();
    await target.open();
    for await (const [key, value] of source.iterator({ verifyChecksums: true })) {
      bytes += key.length + value.length;
      if (++records > 1000000 || bytes > limits.max_bytes || Date.now() >= deadline)
        throw new Error('copy_budget_exceeded');
      checksum(original, key, value);
      await target.put(key, value);
    }
    let copied = 0;
    for await (const [key, value] of target.iterator({ verifyChecksums: true })) {
      if (++copied > records || Date.now() >= deadline) throw new Error('verification_budget_exceeded');
      checksum(restored, key, value);
    }
    if (copied !== records || original.digest('hex') !== restored.digest('hex'))
      throw new Error('logical_copy_differs');
  } finally {
    await Promise.allSettled([source.close(), target.close()]).then(results => {
      if (results.some(row => row.status !== 'fulfilled')) throw new Error('database_close_failed');
    });
  }
  return { method: 'leveldb-native-copy', records, logical_bytes: bytes,
    source: 'private-stable-file-view-copy', logical_readback_verified: true, plugin_code_loaded: false };
}

async function main() {
  if (process.argv.length !== 2 || process.env.HOMELAB_BACKUP_DISPOSABLE_COPY !== 'yes')
    throw new Error('isolated_copy_required');
  const { Level } = require('/server/node_modules/level');
  const limits = JSON.parse(fs.readFileSync('/recovery/request.json', 'utf8'));
  if (Object.keys(limits).sort().join(',') !== 'max_bytes,timeout_seconds')
    throw new Error('closed_copy_parameters_required');
  const result = await exportCopy(Level, '/recovery', limits);
  fs.writeFileSync('/recovery/result.json', JSON.stringify(result), { flag: 'wx', mode: 0o600 });
}

module.exports = { checksum, exportCopy };
if (require.main === module) main().catch(() => {
  console.error('Isolated LevelDB export failed; preserve the private operation receipt');
  process.exitCode = 1;
});
