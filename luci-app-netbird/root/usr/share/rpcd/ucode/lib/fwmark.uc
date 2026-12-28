// SPDX-License-Identifier: Apache-2.0
// Shared firewall mark input and policy rule diagnostics.

// Return a uint32 or null. Explicit bases and rules intentionally parse
// decimal with base 10, including values with leading zeroes.
function _fwmark_number(value) {
    let hex = match(value, /^0[xX]([0-9a-fA-F]+)$/);
    if (!hex && !match(value, /^[0-9]+$/))
        return null;
    let digits = replace(hex ? hex[1] : value, /^0+/, '');
    if (length(digits) > (hex ? 8 : 10))
        return null;
    let n = digits == '' ? 0 : int(digits, hex ? 16 : 10);
    return n >= 0 && n <= 0xffffffff ? n : null;
}

function _fwmark_input(value) {
    if (type(value) != 'string')
        return null;
    value = trim(value);
    if (value == '')
        return '';
    let n = _fwmark_number(value);
    return n != null && n > 0 && (n & 255) == 0 ? sprintf('0x%08x', n) : null;
}

function preview(base, read_rules) {
    let first = base == '' ? 0x1bd00 : _fwmark_number(base);
    let conflicts = [], scanned = 0, inverted_excluded = 0;
    for (let family in [4, 6]) {
        let rules = read_rules(family);
        if (rules.code != 0)
            continue;
        scanned++;
        for (let line in split(rules.out, '\n')) {
            // BusyBox omits the inversion flag, so also identify NetBird's
            // exclusion rule by its priority, selector and routing table.
            if (match(line, /[[:space:]]not[[:space:]]/) ||
                match(trim(line), /^110:[[:space:]]+from all fwmark [^ ]+ lookup (netbird|7120)$/)) {
                inverted_excluded++;
                continue;
            }
            let rule = match(line, /^([0-9]+):.*[[:space:]]fwmark[[:space:]]+([0-9a-fxA-FX]+)(\/([0-9a-fxA-FX]+))?([[:space:]]|$)/);
            if (!rule)
                continue;
            let mark = _fwmark_number(rule[2]);
            let mask = rule[4] ? _fwmark_number(rule[4]) : 0xffffffff;
            // The low byte varies across the entire range. A positive rule
            // can match if the upper 24 bits agree under its mask.
            if (mark != null && mask != null && ((mark ^ first) & mask & 0xffffff00) == 0)
                push(conflicts, { family, priority: rule[1], mark: sprintf('0x%x', mark), mask: sprintf('0x%x', mask) });
        }
    }
    return { base, first: sprintf('0x%08x', first), last: sprintf('0x%08x', first + 255), conflicts, scanned, inverted_excluded };
}

return { normalize: _fwmark_input, preview };
