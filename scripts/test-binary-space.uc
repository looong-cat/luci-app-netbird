// SPDX-License-Identifier: Apache-2.0
// From the repository root: ucode scripts/test-binary-space.uc
let plan = loadfile('luci-app-netbird/root/usr/share/rpcd/ucode/lib/binary_plan.uc')();
const mib = 1024 * 1024;
const elf = 41877666;
const archive = 18 * mib;

function expect(cond, detail) {
    if (!cond)
        die(detail);
}

for (let free in [8.5, 25.6, 64]) {
    let flash = { id: 'flash', path: '/usr/bin', available: int(free * mib) };
    let tmp = { id: 'tmp', path: '/tmp', available: 30 * mib, memory: true, ram: 32 * mib };
    let replace_stages = [{ volume: tmp, bytes: archive }, { volume: flash, bytes: elf }];
    let first = plan.calculate('download', replace_stages, true, null);
    let update = plan.calculate('replace', replace_stages, true, null);
    let reuse = plan.calculate('reuse', [{ volume: flash, bytes: 4096 }], true, null);
    let noop = plan.calculate('noop', [], true, null);
    expect(first.volumes.flash.peak == elf && update.volumes.flash.peak == elf, 'Account for only the new ELF');
    expect(first.status == (free == 64 ? 'ready' : 'blocked'), 'First install peak');
    expect(update.status == first.status && reuse.status == 'ready' && noop.status == 'ready', 'Reuse must not require ELF space');
    expect(first.volumes.flash.deficit == max(0, elf + mib - flash.available), 'Exact flash deficit');
    printf('%.1f MiB: first=%s reuse=%s update=%s package return=%s\n', free, first.status, reuse.status, update.status, reuse.status);
}
let shared = { id: 'shared', path: '/tmp', available: 60 * mib, memory: true, ram: 55 * mib };
let combined = plan.calculate('replace', [{ volume: shared, bytes: archive }, { volume: shared, bytes: elf }], true, null);
expect(combined.volumes.shared.peak == archive + elf && combined.volumes.ram.peak == archive + elf, 'Count combined live allocations');
expect(combined.status == 'blocked' && combined.volumes.ram.deficit > 0, 'RAM also limits the shared temporary filesystem');
let unknown = plan.calculate('download', [{ volume: shared, bytes: null }], false, null);
expect(unknown.status == 'uncertain' && unknown.volumes.shared.peak == null && unknown.volumes.ram.peak == null, 'Unknown size stays null');
let blocked = plan.calculate('reuse', [{ volume: shared, bytes: 4096 }], false, 'rollback_unavailable');
expect(blocked.status == 'blocked' && blocked.reason == 'rollback_unavailable', 'Missing rollback cannot become ready');
let sized_archive = plan.calculate('download', [
    { volume: shared, bytes: 61 * mib },
    { volume: shared, bytes: null }
], false, null);
expect(sized_archive.status == 'blocked' && sized_archive.volumes.shared.peak == null,
    'Known archive alone can exceed capacity even when the ELF size is unknown');
