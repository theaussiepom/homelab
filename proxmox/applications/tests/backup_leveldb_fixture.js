'use strict';
// Real native Level 10 recovery of invented binary records; no Scrypted startup.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const { exportCopy } = require('../backup-leveldb.js');
const { Level } = require(process.argv[2]);

async function main() {
  const out = process.argv[3];
  assert(out && !fs.existsSync(out));
  const root = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'level-copy-fixture-'));
  const report = { production_contact: false, library: 'level@10', checks: {} };
  const opened = [];
  try {
    const live = new Level(root+'/live', { keyEncoding: 'buffer', valueEncoding: 'buffer' });
    opened.push(live);
    await live.open();
    await live.put(Buffer.from([0, 255, 1]), Buffer.from([255, 0, 128]), { sync: true });
    await live.put(Buffer.from('deleted'), Buffer.from('gone'), { sync: true });
    await live.del(Buffer.from('deleted'), { sync: true });
    const copied = root+'/copy'; fs.mkdirSync(copied);
    fs.cpSync(root+'/live', copied+'/source', { recursive: true });
    await live.put(Buffer.from('later'), Buffer.from('not captured'), { sync: true });
    const limits = { max_bytes: 1048576, timeout_seconds: 10 };
    report.checks.binary_copy = await exportCopy(Level, copied, limits);
    const restored = new Level(copied+'/export', { keyEncoding: 'buffer', valueEncoding: 'buffer', createIfMissing: false });
    opened.push(restored);
    const rows = []; for await (const row of restored.iterator()) rows.push(row);
    assert.deepEqual(rows, [[Buffer.from([0, 255, 1]), Buffer.from([255, 0, 128])]]);
    assert.equal((await live.get(Buffer.from('later'))).toString(), 'not captured');
    report.checks.independent_reopen_and_later_writes = true;
    await assert.rejects(exportCopy(Level, copied, limits), /absent_target/);
    report.checks.existing_target_preserved = true;
    const oversized = root+'/oversized'; fs.mkdirSync(oversized);
    const big = new Level(oversized+'/source'); opened.push(big);
    await big.put('big', 'x'.repeat(1048576), { sync: true }); await big.close();
    await assert.rejects(exportCopy(Level, oversized, limits), /copy_budget_exceeded/);
    report.checks.size_budget_refused = true;
    const damaged = root+'/damaged'; fs.mkdirSync(damaged);
    fs.cpSync(copied+'/source', damaged+'/source', { recursive: true });
    fs.writeFileSync(damaged+'/source/CURRENT', 'wrong manifest\n');
    await assert.rejects(exportCopy(Level, damaged, limits));
    report.checks.corrupt_manifest_refused = true;
    report.passed = true;
  } catch (error) { report.passed = false; report.error = String(error); }
  finally {
    await Promise.all(opened.map(db => db.close()));
    fs.rmSync(root, { recursive: true });
    report.disposable_removed = true;
    fs.writeFileSync(out, JSON.stringify(report, null, 2)+'\n', { flag: 'wx', mode: 0o600 });
    console.log(JSON.stringify(report));
  }
  if (!report.passed) process.exitCode = 1;
}
main().catch(error => { console.error(error); process.exitCode = 1; });
