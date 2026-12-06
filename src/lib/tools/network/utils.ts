const IPV4_BITS = BigInt(32);
const IPV6_BITS = BigInt(128);
const ZERO = BigInt(0);
const ONE = BigInt(1);

interface ParsedNetworkInput {
  version: 4 | 6;
  address: bigint;
}

function parseIpv4Address(input: string) {
  const parts = input.split('.');
  if (parts.length !== 4) {
    throw new Error('Invalid IPv4 address.');
  }
  const octets = parts.map((part) => {
    if (!/^\d{1,3}$/.test(part)) {
      throw new Error('Invalid IPv4 address.');
    }
    const octet = Number(part);
    if (octet < 0 || octet > 255) {
      throw new Error('Invalid IPv4 address.');
    }
    return octet;
  });
  return octets.reduce((value, octet) => (value << BigInt(8)) + BigInt(octet), ZERO);
}

function formatIpv4Address(input: bigint) {
  return [
    Number((input >> BigInt(24)) & BigInt(255)),
    Number((input >> BigInt(16)) & BigInt(255)),
    Number((input >> BigInt(8)) & BigInt(255)),
    Number(input & BigInt(255)),
  ].join('.');
}

function expandIpv6(input: string) {
  if (input.includes(':::')) {
    throw new Error('Invalid IPv6 address.');
  }
  let normalizedInput = input;
  if (input.includes('.')) {
    const lastColon = input.lastIndexOf(':');
    if (lastColon < 0) throw new Error('Invalid IPv6 address.');
    const ipv4 = parseIpv4Address(input.slice(lastColon + 1));
    const high = Number((ipv4 >> BigInt(16)) & BigInt(0xffff)).toString(16);
    const low = Number(ipv4 & BigInt(0xffff)).toString(16);
    normalizedInput = `${input.slice(0, lastColon + 1)}${high}:${low}`;
  }
  const compressionParts = normalizedInput.split('::');
  if (compressionParts.length > 2) {
    throw new Error('Invalid IPv6 address. "::" may appear at most once.');
  }
  const [head, tail] = compressionParts;
  if (head.startsWith(':') || head.endsWith(':')) {
    throw new Error('Invalid IPv6 address.');
  }
  if (tail !== undefined && (tail.startsWith(':') || tail.endsWith(':'))) {
    throw new Error('Invalid IPv6 address.');
  }
  const headParts = head === '' ? [] : head.split(':');
  const tailParts = !tail ? [] : tail.split(':');
  if (headParts.some((part) => part === '') || tailParts.some((part) => part === '')) {
    throw new Error('Invalid IPv6 address.');
  }
  const total = headParts.length + tailParts.length;
  if (total > 8 || (compressionParts.length === 2 && total >= 8)) {
    throw new Error('Invalid IPv6 address.');
  }
  if (compressionParts.length === 1 && total !== 8) {
    throw new Error('Invalid IPv6 address.');
  }
  const zeroFill = normalizedInput.includes('::') ? new Array(8 - total).fill('0') : [];
  const parts = [...headParts, ...zeroFill, ...tailParts];
  if (parts.length !== 8) {
    throw new Error('Invalid IPv6 address.');
  }
  return parts.map((part) => {
    if (!/^[0-9a-fA-F]{1,4}$/.test(part)) {
      throw new Error('Invalid IPv6 address.');
    }
    return part.padStart(4, '0').toLowerCase();
  });
}

function parseIpv6Address(input: string) {
  return expandIpv6(input).reduce((value, part) => (value << BigInt(16)) + BigInt(parseInt(part, 16)), ZERO);
}

function formatIpv6Address(input: bigint) {
  const groups: number[] = [];
  for (let index = 0; index < 8; index += 1) {
    const shift = BigInt((7 - index) * 16);
    groups.push(Number((input >> shift) & BigInt(0xffff)));
  }
  let bestStart = -1;
  let bestLength = 0;
  let runStart = -1;
  let runLength = 0;
  for (let index = 0; index < groups.length; index += 1) {
    if (groups[index] === 0) {
      if (runStart === -1) runStart = index;
      runLength += 1;
      if (runLength > bestLength) {
        bestStart = runStart;
        bestLength = runLength;
      }
    } else {
      runStart = -1;
      runLength = 0;
    }
  }
  const hex = groups.map((group) => group.toString(16));
  if (bestLength < 2) return hex.join(':');
  const head = hex.slice(0, bestStart).join(':');
  const tail = hex.slice(bestStart + bestLength).join(':');
  return `${head}::${tail}`;
}

function parseAddress(input: string): ParsedNetworkInput {
  if (input.includes(':')) {
    return { version: 6, address: parseIpv6Address(input) };
  }
  return { version: 4, address: parseIpv4Address(input) };
}

function addressBits(version: 4 | 6) {
  return version === 4 ? IPV4_BITS : IPV6_BITS;
}

function addressMask(version: 4 | 6, prefix: number) {
  const bits = addressBits(version);
  if (prefix < 0 || prefix > Number(bits)) {
    throw new Error(`Invalid /${prefix} prefix.`);
  }
  if (prefix === 0) {
    return ZERO;
  }
  return ((ONE << bits) - ONE) ^ ((ONE << (bits - BigInt(prefix))) - ONE);
}

function hostBits(version: 4 | 6, prefix: number) {
  return Number(addressBits(version) - BigInt(prefix));
}

function wildcardMask(version: 4 | 6, prefix: number) {
  const bits = addressBits(version);
  return ((ONE << bits) - ONE) ^ addressMask(version, prefix);
}

function formatAddress(version: 4 | 6, value: bigint) {
  return version === 4 ? formatIpv4Address(value) : formatIpv6Address(value);
}

function binaryString(version: 4 | 6, value: bigint) {
  const width = version === 4 ? 32 : 128;
  const raw = value.toString(2).padStart(width, '0');
  const chunk = version === 4 ? 8 : 16;
  return raw.match(new RegExp(`.{1,${chunk}}`, 'g'))?.join(' ') || raw;
}

function reverseDnsZone(version: 4 | 6, network: bigint, prefix: number) {
  if (version === 4) {
    const octets = formatIpv4Address(network).split('.');
    const labels = Math.floor(prefix / 8);
    return `${octets.slice(0, labels).reverse().join('.')}${labels ? '.' : ''}in-addr.arpa`;
  }
  const expanded = expandIpv6(formatIpv6Address(network)).join('');
  const nibbles = Math.floor(prefix / 4);
  return `${expanded.slice(0, nibbles).split('').reverse().join('.')}${nibbles ? '.' : ''}ip6.arpa`;
}

function subnetSplitSuggestions(version: 4 | 6, network: bigint, prefix: number) {
  const maxBits = Number(addressBits(version));
  if (prefix >= maxBits) {
    return [];
  }
  const nextPrefix = prefix + 1;
  const subnetSize = ONE << BigInt(maxBits - nextPrefix);
  return [
    `${formatAddress(version, network)}/${nextPrefix}`,
    `${formatAddress(version, network + subnetSize)}/${nextPrefix}`,
  ];
}

function formatHostCount(version: 4 | 6, prefix: number) {
  const bits = hostBits(version, prefix);
  if (bits === 0) return '1';
  if (bits >= 63) return `2^${bits}`;
  const total = BigInt(2) ** BigInt(bits);
  if (version === 4 && prefix < 31) {
    return (total - BigInt(2)).toString();
  }
  return total.toString();
}

export function prefixFromMask(mask: string) {
  const value = parseIpv4Address(mask);
  const bits = value.toString(2).padStart(32, '0');
  if (!/^1*0*$/.test(bits)) {
    throw new Error('Subnet mask must be contiguous.');
  }
  return bits.indexOf('0') === -1 ? 32 : bits.indexOf('0');
}

export function analyzeCidr(input: string) {
  const parts = input.trim().split('/');
  if (parts.length !== 2) throw new Error('CIDR must use address/prefix notation.');
  const [addressPart, prefixPart] = parts;
  if (!addressPart.trim() || !prefixPart || !/^\d+$/.test(prefixPart.trim())) {
    throw new Error('CIDR prefix must be a non-negative integer.');
  }
  const parsed = parseAddress(addressPart.trim());
  const prefix = Number(prefixPart.trim());
  if (!Number.isInteger(prefix)) {
    throw new Error('CIDR prefix must be an integer.');
  }
  const bits = Number(addressBits(parsed.version));
  if (prefix < 0 || prefix > bits) {
    throw new Error(`CIDR prefix must be between 0 and ${bits}.`);
  }

  const mask = addressMask(parsed.version, prefix);
  const network = parsed.address & mask;
  const broadcast = parsed.version === 4 ? network + wildcardMask(4, prefix) : null;
  const hostCount = formatHostCount(parsed.version, prefix);
  const firstHost =
    parsed.version === 4 && prefix < 31 ? network + ONE : network;
  const lastHost =
    parsed.version === 4 && broadcast !== null && prefix < 31 ? broadcast - ONE : (broadcast ?? (network + wildcardMask(6, prefix)));

  return {
    version: parsed.version,
    prefix,
    network: formatAddress(parsed.version, network),
    broadcast: broadcast === null ? undefined : formatAddress(4, broadcast),
    firstHost: formatAddress(parsed.version, firstHost),
    lastHost: formatAddress(parsed.version, lastHost),
    subnetMask: formatAddress(parsed.version, mask),
    wildcard: formatAddress(parsed.version, wildcardMask(parsed.version, prefix)),
    hostCount,
    rangeStart: formatAddress(parsed.version, network),
    rangeEnd: formatAddress(parsed.version, broadcast ?? (network + wildcardMask(6, prefix))),
    reverseZone: reverseDnsZone(parsed.version, network, prefix),
    binaryAddress: binaryString(parsed.version, parsed.address),
    binaryMask: binaryString(parsed.version, mask),
    splitSuggestions: subnetSplitSuggestions(parsed.version, network, prefix),
  };
}

export function analyzeSubnet(address: string, maskOrPrefix: string) {
  const trimmedAddress = address.trim();
  const trimmedMask = maskOrPrefix.trim();
  const parsed = parseAddress(trimmedAddress);
  let prefix: number;
  if (trimmedMask.startsWith('/')) {
    const rawPrefix = trimmedMask.slice(1).trim();
    if (!/^\d+$/.test(rawPrefix)) {
      throw new Error('Subnet prefix must be a non-negative integer such as /24.');
    }
    prefix = Number(rawPrefix);
  } else if (parsed.version === 4) {
    prefix = prefixFromMask(trimmedMask);
  } else {
    throw new Error('IPv6 subnet input requires prefix notation such as /64.');
  }
  return analyzeCidr(`${trimmedAddress}/${prefix}`);
}
