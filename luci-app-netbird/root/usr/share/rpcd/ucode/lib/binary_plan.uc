// SPDX-License-Identifier: Apache-2.0

const DISK_RESERVE = 1024 * 1024;
const RAM_RESERVE = 4 * 1024 * 1024;

// Existing files (including open or hard-linked inodes) already reduce df.
// Count only bytes allocated by this operation. The archive stays allocated
// through extraction, so stages on the same filesystem share a peak.
function calculate(action, stages, rollback, reason) {
    let volumes = {}, ram = null, ram_peak = 0, ram_unknown = false, has_ram = false;
    let result = { action, rollback, status: reason ? 'blocked' : 'ready', reason, volumes };

    for (let stage in stages) {
        let volume = stage.volume;
        if (!volume) {
            if (result.status == 'ready') {
                result.status = 'uncertain';
                result.reason = 'filesystem_unknown';
            }
            continue;
        }
        let spec = volumes[volume.id] || {
            path: volume.path, available: volume.available, peak: 0, minimum: 0, reserve: DISK_RESERVE, deficit: null
        };
        spec.minimum += stage.bytes || 0;
        spec.peak = spec.peak == null || stage.bytes == null ? null : spec.peak + stage.bytes;
        volumes[volume.id] = spec;
        if (volume.memory) {
            has_ram = true;
            ram = volume.ram;
            if (stage.bytes == null)
                ram_unknown = true;
            else
                ram_peak += stage.bytes;
        }
    }

    if (has_ram)
        volumes.ram = { path: '/proc/meminfo', available: ram, peak: ram_unknown ? null : ram_peak, minimum: ram_peak, reserve: RAM_RESERVE, deficit: null };

    for (let key in volumes) {
        let volume = volumes[key];
        if (volume.available != null && volume.minimum + volume.reserve > volume.available) {
            volume.deficit = volume.minimum + volume.reserve - volume.available;
            if (result.status != 'blocked') {
                result.status = 'blocked';
                result.reason = 'insufficient_space';
            }
            continue;
        }
        if (volume.peak == null || volume.available == null) {
            if (result.status == 'ready') {
                result.status = 'uncertain';
                result.reason = volume.available == null ? (key == 'ram' ? 'memory_unknown' : 'filesystem_unknown') :
                    'size_unknown';
            }
            continue;
        }
        volume.deficit = max(0, volume.peak + volume.reserve - volume.available);
        if (volume.deficit && result.status != 'blocked') {
            result.status = 'blocked';
            result.reason = 'insufficient_space';
        }
    }

    return result;
}

return { calculate };
