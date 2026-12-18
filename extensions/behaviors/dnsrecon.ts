/**
 * Runs dnsrecon (https://github.com/darkoperator/dnsrecon) and keeps what it
 * finds as swamp data, so consecutive scans of the same target can be compared.
 *
 * - `enumerate` runs one or more enumeration types (std, axfr, srv, crt, brt, …)
 *   against a domain.
 * - `reverse` runs a PTR sweep (`-t rvl`) over an IP range.
 *
 * Each run writes, per target:
 * - `records-<target>`: every record found, normalized and deduplicated;
 * - `scan-<target>`: counts, name server checks, findings (open zone transfer,
 *   open recursion, BIND version disclosure) and what changed since the last
 *   scan of the same target with the same types;
 * - dnsrecon's raw JSON and its log as files.
 *
 * dnsrecon is not bundled: install it and point `dnsreconPath` at it if it is
 * not on PATH.
 *
 * @module
 */
import { z } from "npm:zod@4";
import { isAbsolute, join, resolve } from "jsr:@std/path@1.1.2";

// ---------------------------------------------------------------- arguments

const DOMAIN_RE =
  /^(?=.{1,253}\.?$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.?$/i;
const RANGE_RE = /^[0-9a-f:.]+(?:\/\d{1,3}|-[0-9a-f:.]+)?$/i;

/** dnsrecon enumeration types `enumerate` accepts (`-t`). */
export const ENUM_TYPES = [
  "std",
  "axfr",
  "srv",
  "caa",
  "crt",
  "brt",
  "zonewalk",
  "bing",
  "yand",
  "tld",
] as const;

/** Settings shared by every run of a definition. */
export const GlobalArgsSchema = z.object({
  dnsreconPath: z.string().min(1).optional().describe(
    "dnsrecon executable. Default: dnsrecon on PATH.",
  ),
  nameServers: z.array(z.string().min(1)).optional().describe(
    "Name servers to query (-n). Default: the target's SOA. Accepts IPs, hostnames, https:// (DoH), tls:// and quic:// endpoints.",
  ),
  lifetime: z.number().positive().optional().describe(
    "Seconds to wait for each DNS answer (--lifetime). dnsrecon's default is 3.",
  ),
  threads: z.number().int().min(1).max(256).optional().describe(
    "Concurrent lookups for brute force, reverse and SRV enumeration (--threads). dnsrecon's default is 32.",
  ),
  tcp: z.boolean().optional().describe(
    "Query over TCP (--tcp). Default false.",
  ),
  skipNameServerChecks: z.boolean().optional().describe(
    "Skip the NXDOMAIN hijack, open recursion and BIND version checks on the name servers. Default false (checks run and appear as findings).",
  ),
  timeoutSeconds: z.number().int().min(10).optional().describe(
    "Kill dnsrecon after this many seconds and fail the run. Default 900.",
  ),
});
/** Parsed global arguments. */
export type GlobalArgs = z.infer<typeof GlobalArgsSchema>;

/** Arguments of the `enumerate` method. */
export const EnumerateArgsSchema = z.object({
  domain: z.string().regex(DOMAIN_RE, "must be a DNS name such as example.com")
    .describe(
      "Domain to enumerate.",
    ),
  types: z.array(z.enum(ENUM_TYPES)).min(1).optional().describe(
    "Enumeration types (-t), run together in one dnsrecon call. Default [std]. std = SOA, NS, A, AAAA, MX, TXT, SRV; axfr = try a zone transfer from every name server; crt = crt.sh certificate transparency; brt = brute-force names from `dictionary`.",
  ),
  dictionary: z.string().min(1).optional().describe(
    "Word list for brt (-D), absolute or relative to the repository root. Default: dnsrecon's built-in list.",
  ),
  filterWildcard: z.boolean().optional().describe(
    "With brt, drop names that only resolve to the wildcard address (-f). Default true.",
  ),
  continueOnWildcard: z.boolean().optional().describe(
    "With brt, keep brute forcing even when the domain has a wildcard record (--iw). Default false.",
  ),
});
/** Parsed `enumerate` arguments. */
export type EnumerateArgs = z.infer<typeof EnumerateArgsSchema>;

/** Arguments of the `reverse` method. */
export const ReverseArgsSchema = z.object({
  range: z.string().regex(
    RANGE_RE,
    "must be a CIDR (10.0.0.0/24) or first-last range",
  ).describe(
    "IP range to sweep for PTR records: CIDR (192.0.2.0/24) or first-last (192.0.2.1-192.0.2.50).",
  ),
});
/** Parsed `reverse` arguments. */
export type ReverseArgs = z.infer<typeof ReverseArgsSchema>;

// ---------------------------------------------------------------- schemas

const RecordSchema = z.object({
  key: z.string().describe(
    "type|name|value|address: stable identity used for change tracking",
  ),
  type: z.string(),
  name: z.string(),
  value: z.string(),
  address: z.string().nullable(),
  domain: z.string().nullable(),
  via: z.enum(["query", "axfr"]).describe(
    "axfr if the record was only seen in a zone transfer",
  ),
  zoneServers: z.array(z.string()).describe(
    "Name servers that handed this record over in a zone transfer",
  ),
  data: z.record(z.string(), z.unknown()).describe(
    "Every other field dnsrecon reported",
  ),
});
/** One normalized DNS record, as stored in `records-<target>`. */
export type DnsRecord = z.infer<typeof RecordSchema>;

const RecordsSchema = z.object({
  target: z.string(),
  kind: z.enum(["domain", "range"]),
  types: z.array(z.string()),
  scannedAt: z.string(),
  count: z.number(),
  records: z.array(RecordSchema),
});
type RecordsData = z.infer<typeof RecordsSchema>;

const FindingSchema = z.object({
  severity: z.enum(["high", "medium", "low", "info"]),
  check: z.string(),
  nameServer: z.string().nullable(),
  detail: z.string(),
});
type Finding = z.infer<typeof FindingSchema>;

const ScanSchema = z.object({
  target: z.string(),
  kind: z.enum(["domain", "range"]),
  types: z.array(z.string()),
  dnsreconVersion: z.string().nullable(),
  command: z.array(z.string()),
  startedAt: z.string(),
  finishedAt: z.string(),
  durationSeconds: z.number(),
  recordCount: z.number(),
  countsByType: z.record(z.string(), z.number()),
  nameServers: z.array(z.object({
    name: z.string(),
    address: z.string().nullable(),
    recursive: z.boolean().nullable(),
    version: z.string().nullable(),
  })),
  zoneTransfers: z.array(
    z.object({ nameServer: z.string(), success: z.boolean() }),
  ),
  findings: z.array(FindingSchema),
  changes: z.object({
    comparedWith: z.string().nullable().describe(
      "scannedAt of the previous scan compared against",
    ),
    note: z.string().nullable(),
    added: z.array(z.string()),
    removed: z.array(z.string()),
    notRechecked: z.array(z.string()).describe(
      "Records last seen only through a zone transfer that did not succeed this time: neither confirmed nor counted as removed",
    ),
  }),
});
/** The `scan-<target>` resource. */
export type ScanData = z.infer<typeof ScanSchema>;

// ---------------------------------------------------------------- parsing

type Raw = Record<string, unknown>;

const s = (v: unknown): string | null =>
  v === undefined || v === null || v === "" ? null : String(v);
const host = (v: unknown): string | null =>
  s(v)?.toLowerCase().replace(/\.$/, "") ?? null;

/** Which raw field holds a record type's value. Types not listed are keyed by all their fields. */
const VALUE_OF: Record<string, (r: Raw) => string | null> = {
  A: (r) => s(r.address),
  AAAA: (r) => s(r.address),
  PTR: (r) => s(r.address),
  CNAME: (r) => host(r.target),
  NS: (r) => host(r.target),
  SOA: (r) => host(r.mname),
  MX: (r) => host(r.exchange),
  TXT: (r) => s(r.strings) ?? s(r.txt),
  SPF: (r) => s(r.strings) ?? s(r.txt),
  SRV: (r) => `${host(r.target) ?? ""}:${s(r.port) ?? ""}`,
};
const COMMON = new Set(["type", "name", "domain", "address", "zone_server"]);

/** Turn dnsrecon's JSON into deduplicated records plus its non-record entries. */
export function parseOutput(raw: unknown): {
  records: DnsRecord[];
  zoneTransfers: { nameServer: string; success: boolean }[];
  nsRaw: Raw[];
} {
  if (!Array.isArray(raw)) {
    throw new Error("dnsrecon JSON output is not an array");
  }
  const byKey = new Map<string, DnsRecord>();
  const zoneTransfers = new Map<string, boolean>();
  const nsRaw: Raw[] = [];
  for (const r of raw as Raw[]) {
    if (!r || typeof r !== "object") continue;
    const type = s(r.type);
    if (!type || type === "ScanInfo") continue;
    if (type === "info") {
      const ns = s(r.ns_server);
      if (ns && r.zone_transfer !== undefined) {
        zoneTransfers.set(
          ns,
          (zoneTransfers.get(ns) ?? false) || r.zone_transfer === "success",
        );
      }
      continue;
    }
    const domain = host(r.domain);
    const name = host(r.name) ?? domain ?? "";
    const address = s(r.address);
    const rest: Raw = {};
    for (const [k, v] of Object.entries(r)) if (!COMMON.has(k)) rest[k] = v;
    const value = VALUE_OF[type]?.(r) ??
      Object.keys(rest).sort().map((k) => `${k}=${JSON.stringify(rest[k])}`)
        .join(" ");
    const key = [type, name, value, address && address !== value ? address : ""]
      .join("|");
    const zoneServer = s(r.zone_server);
    if (type === "NS" && !zoneServer) nsRaw.push(r);

    const seen = byKey.get(key);
    if (seen) {
      if (zoneServer && !seen.zoneServers.includes(zoneServer)) {
        seen.zoneServers.push(zoneServer);
      }
      if (!zoneServer) seen.via = "query";
      seen.data = { ...rest, ...seen.data };
      continue;
    }
    byKey.set(key, {
      key,
      type,
      name,
      value,
      address,
      domain,
      via: zoneServer ? "axfr" : "query",
      zoneServers: zoneServer ? [zoneServer] : [],
      data: rest,
    });
  }
  const records = [...byKey.values()].sort((a, b) =>
    a.type.localeCompare(b.type) || a.name.localeCompare(b.name) ||
    a.value.localeCompare(b.value)
  );
  for (const r of records) r.zoneServers.sort();
  return {
    records,
    zoneTransfers: [...zoneTransfers].map(([nameServer, success]) => ({
      nameServer,
      success,
    }))
      .sort((a, b) => a.nameServer.localeCompare(b.nameServer)),
    nsRaw,
  };
}

const truthy = (v: unknown): boolean | null => {
  const t = s(v)?.toLowerCase();
  return t === undefined || t === null ? null : t === "true";
};

/** Name server facts and the findings they imply. */
export function assess(
  nsRaw: Raw[],
  zoneTransfers: { nameServer: string; success: boolean }[],
  axfrRecords: number,
): { nameServers: ScanData["nameServers"]; findings: Finding[] } {
  const byName = new Map<string, ScanData["nameServers"][number]>();
  for (const r of nsRaw) {
    const name = host(r.target) ?? "";
    const address = s(r.address);
    const k = `${name}|${address ?? ""}`;
    if (byName.has(k)) continue;
    const version = s(r.Version ?? r.version)?.replace(/^"|"$/g, "") ?? null;
    byName.set(k, { name, address, recursive: truthy(r.recursive), version });
  }
  const nameServers = [...byName.values()].sort((a, b) =>
    a.name.localeCompare(b.name) ||
    (a.address ?? "").localeCompare(b.address ?? "")
  );
  const label = (ns: { name: string; address: string | null }) =>
    ns.address ? `${ns.name} (${ns.address})` : ns.name;

  const findings: Finding[] = [];
  for (const zt of zoneTransfers.filter((z) => z.success)) {
    findings.push({
      severity: "high",
      check: "zone-transfer",
      nameServer: zt.nameServer,
      detail:
        `${zt.nameServer} allows AXFR: anyone can download the whole zone (${axfrRecords} records came from zone transfers this run)`,
    });
  }
  for (const ns of nameServers) {
    if (ns.recursive) {
      findings.push({
        severity: "medium",
        check: "open-recursion",
        nameServer: label(ns),
        detail: `${
          label(ns)
        } answers recursive queries for anyone: usable for cache snooping and DNS amplification`,
      });
    }
    if (ns.version) {
      findings.push({
        severity: "low",
        check: "version-disclosure",
        nameServer: label(ns),
        detail: `${label(ns)} answers version.bind with "${ns.version}"`,
      });
    }
  }
  return { nameServers, findings };
}

/** Compare against the previous records of the same target. */
export function diff(
  previous: RecordsData | null,
  current: DnsRecord[],
  types: string[],
  zoneTransferSucceeded: boolean,
): ScanData["changes"] {
  const none = { added: [], removed: [], notRechecked: [] };
  if (!previous) {
    return { comparedWith: null, note: "first scan of this target", ...none };
  }
  const same =
    [...previous.types].sort().join(",") === [...types].sort().join(",");
  if (!same) {
    return {
      comparedWith: null,
      note: `not compared: the last scan (${previous.scannedAt}) ran ${
        previous.types.join(",")
      }, this one ran ${types.join(",")}`,
      ...none,
    };
  }
  const now = new Set(current.map((r) => r.key));
  const before = new Map(previous.records.map((r) => [r.key, r]));
  const removed: string[] = [];
  const notRechecked: string[] = [];
  for (const [key, r] of before) {
    if (now.has(key)) continue;
    if (r.via === "axfr" && !zoneTransferSucceeded) notRechecked.push(key);
    else removed.push(key);
  }
  return {
    comparedWith: previous.scannedAt,
    note: null,
    added: current.filter((r) => !before.has(r.key)).map((r) => r.key),
    removed,
    notRechecked,
  };
}

/** Instance-name-safe form of a target: lowercase, only [a-z0-9.-]. */
export const slug = (target: string) =>
  target.toLowerCase().replace(/\.$/, "").replace(/[^a-z0-9.-]+/g, "-");

// ---------------------------------------------------------------- running

interface Context {
  repoDir: string;
  globalArgs: GlobalArgs;
  signal?: AbortSignal;
  logger: {
    info: (msg: string, props?: Record<string, unknown>) => void;
    warn: (msg: string, props?: Record<string, unknown>) => void;
  };
  readResource?: (name: string) => Promise<Record<string, unknown> | null>;
  writeResource: (
    spec: string,
    name: string,
    data: Record<string, unknown>,
  ) => Promise<unknown>;
  createFileWriter: (
    spec: string,
    name: string,
  ) => { writeText: (s: string) => Promise<unknown> };
}

/** Arguments common to every run, from the global arguments. */
export function globalFlags(g: GlobalArgs): string[] {
  const out: string[] = [];
  if (g.nameServers?.length) out.push("-n", g.nameServers.join(","));
  if (g.lifetime !== undefined) out.push("--lifetime", String(g.lifetime));
  if (g.threads !== undefined) out.push("--threads", String(g.threads));
  if (g.tcp) out.push("--tcp");
  if (g.skipNameServerChecks) {
    out.push(
      "--disable_check_nxdomain",
      "--disable_check_recursion",
      "--disable_check_bindversion",
    );
  }
  return out;
}

async function dnsreconVersion(bin: string): Promise<string | null> {
  try {
    const { stdout, stderr } = await new Deno.Command(bin, {
      args: ["-V"],
      stdout: "piped",
      stderr: "piped",
      signal: AbortSignal.timeout(30_000),
    }).output();
    const text = new TextDecoder().decode(stdout) +
      new TextDecoder().decode(stderr);
    return text.match(/version\s+v?(\d+(?:\.\d+)+)/i)?.[1] ?? null;
  } catch {
    return null;
  }
}

async function run(
  target: string,
  kind: "domain" | "range",
  types: string[],
  flags: string[],
  context: Context,
) {
  const g = context.globalArgs ?? {};
  const bin = g.dnsreconPath ?? "dnsrecon";
  const timeoutSeconds = g.timeoutSeconds ?? 900;
  const dir = await Deno.makeTempDir({ prefix: "swamp-dnsrecon-" });
  try {
    const jsonPath = join(dir, "out.json");
    const args = [...flags, ...globalFlags(g), "-j", jsonPath];
    const version = await dnsreconVersion(bin);
    const startedAt = new Date();
    context.logger.info("Running {bin} {args}", { bin, args: args.join(" ") });

    const signals = [AbortSignal.timeout(timeoutSeconds * 1000)];
    if (context.signal) signals.push(context.signal);
    let result: Deno.CommandOutput;
    try {
      result = await new Deno.Command(bin, {
        args,
        cwd: dir,
        stdin: "null",
        stdout: "piped",
        stderr: "piped",
        signal: AbortSignal.any(signals),
      }).output();
    } catch (e) {
      if (e instanceof Deno.errors.NotFound) {
        throw new Error(
          `dnsrecon not found at "${bin}". Install it (e.g. the AUR package python-dnsrecon, or pip install from https://github.com/darkoperator/dnsrecon) or set the dnsreconPath global argument.`,
        );
      }
      throw e;
    }
    const finishedAt = new Date();
    const log = new TextDecoder().decode(result.stdout) +
      new TextDecoder().decode(result.stderr);
    const handles: unknown[] = [
      await context.createFileWriter("log", `log-${slug(target)}`).writeText(
        log,
      ),
    ];

    if (result.signal) {
      throw new Error(
        `dnsrecon was stopped by ${result.signal} (timeout of ${timeoutSeconds}s, or the run was cancelled)`,
      );
    }
    if (!result.success) {
      throw new Error(
        `dnsrecon exited with ${result.code}: ${
          log.trim().split("\n").slice(-5).join(" / ")
        }`,
      );
    }
    let rawText: string;
    try {
      rawText = await Deno.readTextFile(jsonPath);
    } catch {
      throw new Error(
        `dnsrecon wrote no JSON output: ${
          log.trim().split("\n").slice(-5).join(" / ")
        }`,
      );
    }
    handles.push(
      await context.createFileWriter("raw", `raw-${slug(target)}`).writeText(
        rawText,
      ),
    );

    const { records, zoneTransfers, nsRaw } = parseOutput(JSON.parse(rawText));
    const axfrRecords = records.filter((r) => r.zoneServers.length > 0).length;
    const { nameServers, findings } = assess(nsRaw, zoneTransfers, axfrRecords);

    const previous =
      ((await context.readResource?.(`records-${slug(target)}`)) ?? null) as
        | RecordsData
        | null;
    const changes = diff(
      previous,
      records,
      types,
      zoneTransfers.some((z) => z.success),
    );

    const countsByType: Record<string, number> = {};
    for (const r of records) {
      countsByType[r.type] = (countsByType[r.type] ?? 0) + 1;
    }

    const scannedAt = startedAt.toISOString();
    const recordsData: RecordsData = {
      target,
      kind,
      types,
      scannedAt,
      count: records.length,
      records,
    };
    const scan: ScanData = {
      target,
      kind,
      types,
      dnsreconVersion: version,
      command: [bin, ...args.map((a) => (a === jsonPath ? "<out.json>" : a))],
      startedAt: scannedAt,
      finishedAt: finishedAt.toISOString(),
      durationSeconds:
        Math.round((finishedAt.getTime() - startedAt.getTime()) / 100) / 10,
      recordCount: records.length,
      countsByType,
      nameServers,
      zoneTransfers,
      findings,
      changes,
    };
    handles.push(
      await context.writeResource(
        "records",
        `records-${slug(target)}`,
        recordsData,
      ),
    );
    handles.push(
      await context.writeResource("scan", `scan-${slug(target)}`, scan),
    );

    context.logger.info(
      "{target}: {count} records, {findings} findings, +{added} -{removed} since last scan",
      {
        target,
        count: records.length,
        findings: findings.length,
        added: changes.added.length,
        removed: changes.removed.length,
      },
    );
    for (const f of findings) {
      context.logger.warn("[{severity}] {detail}", {
        severity: f.severity,
        detail: f.detail,
      });
    }
    return { dataHandles: handles };
  } finally {
    await Deno.remove(dir, { recursive: true }).catch(() => {});
  }
}

/** The `@dodgy-cloud/dnsrecon` behavior: `enumerate` a domain, or `reverse` an IP range. */
export const behavior = {
  type: "@dodgy-cloud/dnsrecon",
  version: "2026.12.18.1",
  globalArguments: GlobalArgsSchema,
  resources: {
    records: {
      description:
        "Every DNS record the last scan of a target found, normalized and deduplicated",
      schema: RecordsSchema,
      lifetime: "infinite",
      garbageCollection: 30,
    },
    scan: {
      description:
        "One scan of a target: counts, name server checks, findings, and changes since the previous comparable scan",
      schema: ScanSchema,
      lifetime: "infinite",
      garbageCollection: 30,
    },
  },
  files: {
    raw: {
      description: "dnsrecon's JSON output, unchanged",
      contentType: "application/json",
      lifetime: "infinite",
      garbageCollection: 10,
    },
    log: {
      description: "dnsrecon's console output",
      contentType: "text/plain",
      lifetime: "30d",
      garbageCollection: 10,
    },
  },
  methods: {
    enumerate: {
      description:
        "Enumerate a domain's DNS with dnsrecon (std by default; also axfr, srv, caa, crt, brt, zonewalk, bing, yand, tld) and record what changed since the last scan",
      arguments: EnumerateArgsSchema,
      execute: async (args: EnumerateArgs, context: Context) => {
        const types = [...new Set(args.types ?? ["std"])];
        const flags = [
          "-d",
          args.domain.replace(/\.$/, ""),
          "-t",
          types.join(","),
        ];
        if (args.dictionary) {
          const path = isAbsolute(args.dictionary)
            ? args.dictionary
            : resolve(context.repoDir, args.dictionary);
          await Deno.stat(path).catch(() => {
            throw new Error(`dictionary not found: ${path}`);
          });
          flags.push("-D", path);
        }
        if (types.includes("brt")) {
          if (args.filterWildcard ?? true) flags.push("-f");
          if (args.continueOnWildcard) flags.push("--iw");
        }
        return await run(
          args.domain.toLowerCase().replace(/\.$/, ""),
          "domain",
          types,
          flags,
          context,
        );
      },
    },
    reverse: {
      description:
        "Reverse-resolve (PTR) every address in an IP range with dnsrecon -t rvl",
      arguments: ReverseArgsSchema,
      execute: async (args: ReverseArgs, context: Context) => {
        return await run(args.range, "range", ["rvl"], [
          "-r",
          args.range,
          "-t",
          "rvl",
        ], context);
      },
    },
  },
};
