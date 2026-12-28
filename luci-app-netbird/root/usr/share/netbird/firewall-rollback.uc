// SPDX-License-Identifier: Apache-2.0
import * as fs from 'fs';
if (fs.stat('/var/run/netbird-firewall-rollback')) {
    let lib = '/usr/share/rpcd/ucode/lib/';
    loadfile(lib + 'management-rollback.uc')().cleanup(loadfile(lib + 'management.uc')());
}
