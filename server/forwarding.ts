export type Protocol = 'tcp' | 'udp' | 'both';

export interface PortSpan {
  start: number;
  end: number;
}

export interface SystemServiceConflict {
  port: number;
  service: string;
}

export const SYSTEM_RESERVED_PORTS: Record<number, string> = {
  22: 'SSH Management',
  53: 'DNS Resolver',
  51820: 'WireGuard Control Tunnel',
  5432: 'PostgreSQL Controller DB',
};

export function parsePortSpec(spec: string): PortSpan[] {
  const cleaned = spec.trim();
  if (!cleaned) {
    throw new Error('Port specification cannot be empty.');
  }

  const tokens = cleaned
    .split(',')
    .map((t) => t.trim())
    .filter(Boolean);

  if (tokens.length === 0) {
    throw new Error('Port specification contains no valid ports.');
  }

  const spans: PortSpan[] = [];
  for (const token of tokens) {
    if (/^\d+$/.test(token)) {
      const port = Number(token);
      if (port < 1 || port > 65535) {
        throw new Error(`Port ${port} is out of valid range (1-65535).`);
      }
      spans.push({ start: port, end: port });
    } else if (/^\d+\s*-\s*\d+$/.test(token)) {
      const [sStr, eStr] = token.split('-').map((s) => s.trim());
      const start = Number(sStr);
      const end = Number(eStr);
      if (start < 1 || end > 65535 || start > end) {
        throw new Error(`Invalid port range "${token}". Must satisfy 1 <= start <= end <= 65535.`);
      }
      if (end - start > 5000) {
        throw new Error(`Port range "${token}" exceeds maximum single-rule span of 5000 ports.`);
      }
      spans.push({ start, end });
    } else {
      throw new Error(`Invalid port token "${token}". Expected port (e.g. 25565) or range (e.g. 25000-25100).`);
    }
  }

  // Sort and check internal overlaps inside the same port spec
  const sorted = [...spans].sort((a, b) => a.start - b.start || a.end - b.end);
  for (let i = 1; i < sorted.length; i++) {
    if (sorted[i].start <= sorted[i - 1].end) {
      throw new Error(
        `Overlapping ports in specification: ${sorted[i - 1].start}-${sorted[i - 1].end} overlaps ${sorted[i].start}-${sorted[i].end}.`
      );
    }
  }

  return sorted;
}

export function protocolsConflict(a: Protocol, b: Protocol): boolean {
  if (a === 'both' || b === 'both') return true;
  return a === b;
}

export function spansOverlap(a: PortSpan, b: PortSpan): boolean {
  return a.start <= b.end && b.start <= a.end;
}

export function detectSystemServiceConflicts(span: PortSpan, allowSystemPorts = false): SystemServiceConflict[] {
  if (allowSystemPorts) return [];
  const conflicts: SystemServiceConflict[] = [];
  for (const [portStr, service] of Object.entries(SYSTEM_RESERVED_PORTS)) {
    const port = Number(portStr);
    if (port >= span.start && port <= span.end) {
      conflicts.push({ port, service });
    }
  }
  return conflicts;
}

export interface TargetMappingInput {
  mode: 'preserve' | 'single' | 'offset';
  targetPort?: number;
}

export function resolveTargetSpan(publicSpan: PortSpan, mapping: TargetMappingInput): PortSpan {
  if (mapping.mode === 'preserve') {
    return { start: publicSpan.start, end: publicSpan.end };
  }
  const target = mapping.targetPort;
  if (!target || !Number.isInteger(target) || target < 1 || target > 65535) {
    throw new Error('Target port must be an integer between 1 and 65535.');
  }
  if (mapping.mode === 'single') {
    return { start: target, end: target };
  }
  // offset mapping: maps publicStart..publicEnd -> target..(target + width)
  const width = publicSpan.end - publicSpan.start;
  const end = target + width;
  if (end > 65535) {
    throw new Error(`Mapped private port range ${target}-${end} exceeds 65535.`);
  }
  return { start: target, end };
}

export function findFreePortBlocks(
  rangeStart: number,
  rangeEnd: number,
  occupied: Array<{ start: number; end: number; protocol: Protocol }>,
  protocol: Protocol,
  count: number,
  blockSize = 1
): PortSpan[] {
  if (rangeStart < 1 || rangeEnd > 65535 || rangeStart > rangeEnd) {
    throw new Error('Invalid allocation search range.');
  }
  if (count < 1 || count > 256) {
    throw new Error('Requested allocation count must be between 1 and 256.');
  }
  if (blockSize < 1 || blockSize > 1000) {
    throw new Error('Block size must be between 1 and 1000.');
  }

  const relevantOccupied = occupied.filter((o) => protocolsConflict(o.protocol, protocol));
  const results: PortSpan[] = [];

  let cursor = rangeStart;
  while (cursor + blockSize - 1 <= rangeEnd && results.length < count) {
    const candidate: PortSpan = { start: cursor, end: cursor + blockSize - 1 };
    const systemHit = detectSystemServiceConflicts(candidate, false);
    if (systemHit.length > 0) {
      cursor = systemHit[0].port + 1;
      continue;
    }

    const blocker = relevantOccupied.find((o) => spansOverlap(candidate, o));
    if (blocker) {
      cursor = Math.max(cursor + 1, blocker.end + 1);
      continue;
    }

    results.push(candidate);
    cursor += blockSize;
  }

  if (results.length < count) {
    throw new Error(
      `Only found ${results.length} free port block(s) of size ${blockSize} in ${rangeStart}-${rangeEnd}; requested ${count}.`
    );
  }

  return results;
}
