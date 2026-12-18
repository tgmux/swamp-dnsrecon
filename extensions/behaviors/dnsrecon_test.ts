import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
  assertThrows,
} from "jsr:@std/assert@1.0.19";
import { createModelTestContext } from "jsr:@swamp-club/swamp-testing@0.20261211.92";
import {
  assess,
  behavior,
  canonicalRange,
  checkNameServers,
  diff,
  type DnsRecord,
  globalFlags,
  logErrors,
  parseIPv6,
  parseOutput,
  type Profile,
  profileNameServers,
  rangeSize,
  type RecordsData,
  redactNameServer,
  redactText,
  type ScanData,
  slug,
} from "./dnsrecon.ts";

const T0 = "2026-12-18T00:00:00.000Z";
const T1 = "2026-12-19T00:00:00.000Z";

// Shapes taken from dnsrecon 1.7.0 output (std + axfr against zonetransfer.me).
const STD = [
  {
    type: "ScanInfo",
    arguments: "dnsrecon -d example.test -t std",
    date: "2026-12-18 14:49:06",
  },
  {
    type: "SOA",
    domain: "example.test",
    mname: "ns1.example.test",
    address: "192.0.2.1",
  },
  {
    type: "NS",
    domain: "example.test",
    target: "ns1.example.test",
    address: "192.0.2.1",
    recursive: "True",
    Version: 'secret"',
  },
  {
    type: "NS",
    domain: "example.test",
    target: "ns2.example.test",
    address: "192.0.2.2",
    recursive: "False",
  },
  {
    type: "MX",
    domain: "example.test",
    exchange: "MX1.EXAMPLE.TEST",
    address: "192.0.2.10",
  },
  {
    type: "MX",
    domain: "example.test",
    exchange: "MX1.EXAMPLE.TEST",
    address: "2001:db8::10",
  },
  {
    type: "MX",
    domain: "example.test",
    exchange: "MX1.EXAMPLE.TEST",
    address: "192.0.2.10",
  },
  {
    type: "A",
    domain: "example.test",
    name: "example.test",
    address: "192.0.2.20",
  },
  {
    type: "TXT",
    domain: "example.test",
    name: "example.test",
    strings: "v=spf1 -all",
  },
  {
    type: "SRV",
    domain: "example.test",
    name: "_sip._tcp.example.test",
    target: "www.example.test",
    address: "192.0.2.20",
    port: "5060",
  },
];
const AXFR = [
  {
    type: "ScanInfo",
    arguments: "dnsrecon -d example.test -t axfr",
    date: "2026-12-18 14:49:17",
  },
  {
    type: "info",
    domain: "example.test",
    ns_server: "192.0.2.1",
    zone_transfer: "success",
    method: "AXFR",
  },
  {
    type: "info",
    domain: "example.test",
    ns_server: "192.0.2.2",
    zone_transfer: "failed",
    reason: "REFUSED",
  },
  {
    type: "A",
    domain: "example.test",
    name: "example.test",
    address: "192.0.2.20",
    zone_server: "192.0.2.1",
  },
  {
    type: "A",
    domain: "example.test",
    name: "internal.example.test",
    address: "10.0.0.5",
    zone_server: "192.0.2.1",
  },
  {
    type: "A",
    domain: "example.test",
    name: "internal.example.test",
    address: "10.0.0.5",
    zone_server: "192.0.2.3",
  },
  {
    type: "CNAME",
    domain: "example.test",
    name: "Staging.example.test.",
    target: "web.example.test",
    address: "192.0.2.30",
    zone_server: "192.0.2.1",
  },
  {
    type: "HINFO",
    domain: "example.test",
    cpu: "Casio fx-700G",
    os: "Windows XP",
    zone_server: "192.0.2.1",
  },
];

const PROFILE: Profile = {
  kind: "domain",
  types: ["axfr", "std"],
  nameServers: [],
  dictionary: null,
  filterWildcard: null,
  continueOnWildcard: null,
  tcp: false,
};
const OK = {
  zoneTransferSucceeded: true,
  complete: true,
  removeAfterMisses: 2,
};

const stored = (
  records: DnsRecord[],
  profile = PROFILE,
  scannedAt = T0,
): RecordsData => ({
  target: "example.test",
  kind: "domain",
  types: profile.types,
  profile,
  scannedAt,
  count: records.length,
  staleCount: 0,
  records,
});

// ---------------------------------------------------------------- parsing

Deno.test("parseOutput keys records on the record, not on addresses dnsrecon resolved", () => {
  const { records, zoneTransfers } = parseOutput(STD, T0);
  const mx = records.filter((r) => r.type === "MX");
  assertEquals(mx.length, 1);
  assertEquals(mx[0].key, "MX|example.test|mx1.example.test");
  assertEquals(mx[0].addresses, ["192.0.2.10", "2001:db8::10"]);
  assertEquals(
    records.find((r) => r.type === "SRV")?.value,
    "www.example.test:5060",
  );
  assertEquals(records.find((r) => r.type === "A")?.addresses, ["192.0.2.20"]);
  assert(
    records.every((r) => r.via === "query" && !r.stale && r.lastSeenAt === T0),
  );
  assertEquals(zoneTransfers, []);
  assertEquals(records.length, 7); // SOA, 2 NS, MX, A, TXT, SRV
});

Deno.test("a provider answering with different MX addresses is not a change", () => {
  const first = parseOutput(STD, T0).records;
  const second = parseOutput(
    STD.map((r) => r.type === "MX" ? { ...r, address: "192.0.2.99" } : r),
    T1,
  ).records;
  const { changes } = diff(stored(first), second, PROFILE, OK);
  assertEquals([changes.added, changes.removed, changes.pendingRemoval], [
    [],
    [],
    [],
  ]);
});

Deno.test("parseOutput merges zone servers and prefers 'query' when a record was also queried", () => {
  const { records, zoneTransfers } = parseOutput([...STD, ...AXFR], T0);
  const internal = records.find((r) => r.name === "internal.example.test")!;
  assertEquals(internal.via, "axfr");
  assertEquals(internal.zoneServers, ["192.0.2.1", "192.0.2.3"]);
  const apex = records.find((r) =>
    r.type === "A" && r.name === "example.test"
  )!;
  assertEquals(apex.via, "query");
  const cname = records.find((r) => r.type === "CNAME")!;
  assertEquals([cname.name, cname.value, cname.addresses], [
    "staging.example.test",
    "web.example.test",
    ["192.0.2.30"],
  ]);
  assertStringIncludes(
    records.find((r) => r.type === "HINFO")!.value,
    'cpu="Casio fx-700G"',
  );
  assertEquals(zoneTransfers, [
    { nameServer: "192.0.2.1", success: true, method: "AXFR", reason: null },
    {
      nameServer: "192.0.2.2",
      success: false,
      method: null,
      reason: "REFUSED",
    },
  ]);
});

Deno.test("parseOutput reads caa output, where the owner is in target and the value in address", () => {
  const { records } = parseOutput([
    {
      type: "CNAME",
      name: "www.example.test",
      address: "cdn.example.net",
      target: "www.example.test",
      domain: "example.test",
    },
    {
      type: "CAA",
      name: "example.test",
      address: '0 issue "letsencrypt.org"',
      target: "example.test",
      domain: "example.test",
    },
  ], T0);
  assertEquals(records.map((r) => [r.key, r.addresses]), [
    ['CAA|example.test|0 issue "letsencrypt.org"', []],
    ["CNAME|www.example.test|cdn.example.net", []],
  ]);
});

Deno.test("parseOutput gives domainless records (dnsrecon 1.6 zone transfers) the scanned domain", () => {
  const { records } = parseOutput(
    [
      {
        type: "SOA",
        mname: "ns1.example.test",
        address: "192.0.2.1",
        zone_server: "192.0.2.1",
      },
      {
        type: "SOA",
        domain: "example.test",
        mname: "ns1.example.test",
        address: "192.0.2.1",
      },
    ],
    T0,
    "example.test",
  );
  assertEquals(records.length, 1);
  assertEquals(records[0].via, "query");
});

Deno.test("parseOutput rejects output that is not a list", () => {
  assertThrows(() => parseOutput({}, T0), Error, "not an array");
});

Deno.test("logErrors keeps failures and drops empty answers, zone transfer failures and the recursion check", () => {
  const log = [
    "2026-12-18T14:50:27.752889-0500 ERROR Zone Transfer Failed for 192.0.2.2!",
    "2026-12-18T14:50:27.753082-0500 ERROR Port 53 TCP is being filtered",
    "2026-12-18T14:50:27.753082-0500 ERROR No SRV Records Found for example.test",
    "2026-12-18T14:50:27.753082-0500 ERROR \t Recursion enabled on NS Server 192.0.2.1",
    "2026-12-18T14:50:27.753082-0500 ERROR Could not Resolve MX Records for example.test",
    "2026-12-18T14:50:27.753082-0500 ERROR A timeout error occurred.",
    "Please make sure you can reach the target DNS Servers directly",
    "2026-12-18T14:50:27.753082-0500 ERROR crt: external source request failed: 502 — continuing",
    "2026-12-18T14:50:27.753082-0500 ERROR Domain bruteforcing aborted.",
    '2026-12-18T14:50:27.753082-0500 ERROR Bad http status from crt.sh: "502"',
    "2026-12-18T14:50:27.753082-0500 ERROR Connection with crt.sh failed. Reason: timeout",
    "2026-12-18T14:50:27.753082-0500 ERROR Zone Transfer Failed (unexpected end of input)",
    "2026-12-18T14:50:27.753082-0500 ERROR A timeout error occurred while performing the zone walk please make ",
    "2026-12-18T14:50:27.753082-0500 ERROR sure you can reach the target DNS Servers directly and requests",
    "2026-12-18T14:50:27.753082-0500 ERROR are not being filtered. Increase the timeout to a higher number",
    "2026-12-18T14:50:27.753082-0500 INFO Completed enumeration for domain: example.test",
  ].join("\n");
  assertEquals(logErrors(log), {
    errors: [
      "A timeout error occurred.",
      "crt: external source request failed: 502 — continuing",
      "Zone Transfer Failed (unexpected end of input)",
      "A timeout error occurred while performing the zone walk please make sure you can reach the target DNS Servers directly and requests are not being filtered. Increase the timeout to a higher number",
    ],
    warnings: ["Domain bruteforcing aborted."],
  });
});

Deno.test("logErrors does not glue type-prefixed messages onto the line before", () => {
  const log = [
    "2026-12-18T00:00:00 ERROR Error resolving www.example.test: timeout",
    "2026-12-18T00:00:00 ERROR crt: external source request failed: 502",
    '2026-12-18T00:00:00 ERROR Something went wrong. Reason: "boom"',
    "2026-12-18T00:00:00 ERROR lowercase after a full stop",
  ].join("\n");
  assertEquals(logErrors(log).errors.length, 4);
});

Deno.test("a zone transfer that succeeded and then broke off counts as failed", () => {
  const { zoneTransfers } = parseOutput([
    {
      type: "info",
      ns_server: "192.0.2.1",
      zone_transfer: "success",
      method: "AXFR",
    },
    { type: "info", ns_server: "192.0.2.1", zone_transfer: "failed" },
  ], T0);
  assertEquals(zoneTransfers, [
    { nameServer: "192.0.2.1", success: false, method: "AXFR", reason: null },
  ]);
});

Deno.test("no_ip placeholders become NAME records without addresses", () => {
  const { records } = parseOutput([
    {
      type: "A",
      name: "hidden.example.test",
      address: "no_ip",
      domain: "example.test",
    },
    {
      type: "SRV",
      name: "_x._tcp.example.test",
      target: "gone.example.test",
      port: "1",
      address: "no_ip",
      domain: "example.test",
    },
  ], T0);
  assertEquals(records.map((r) => [r.key, r.addresses]), [
    ["NAME|hidden.example.test|", []],
    ["SRV|_x._tcp.example.test|gone.example.test:1", []],
  ]);
});

// ---------------------------------------------------------------- name servers

Deno.test("assess reports open AXFR, advertised recursion and version disclosure", () => {
  const { records, zoneTransfers, nsRaw } = parseOutput([...STD, ...AXFR], T0);
  const { nameServers, findings } = assess(
    nsRaw,
    zoneTransfers,
    records.filter((r) => r.zoneServers.length).length,
    true,
  );
  assertEquals(nameServers[0], {
    name: "ns1.example.test",
    address: "192.0.2.1",
    recursive: true,
    version: "secret",
  });
  assertEquals(nameServers[1].recursive, false);
  assertEquals(findings.map((f) => `${f.severity}:${f.check}`), [
    "high:zone-transfer",
    "medium:recursion-advertised",
    "low:version-disclosure",
  ]);
  assertStringIncludes(findings[1].detail, "RA");
});

Deno.test("assess leaves recursion and version unknown when the checks were skipped", () => {
  const { zoneTransfers, nsRaw } = parseOutput(STD, T0);
  const { nameServers, findings } = assess(nsRaw, zoneTransfers, 0, false);
  assert(
    nameServers.every((ns) => ns.recursive === null && ns.version === null),
  );
  assertEquals(findings, []);
});

Deno.test("checkNameServers rejects DoT, DoQ and hostnames on dnsrecon 1.6", () => {
  checkNameServers("1.7.0", ["tls://dns.example", "ns.example.test"]);
  checkNameServers(null, ["tls://dns.example"]);
  checkNameServers("1.6.3", [
    "192.0.2.53",
    "2001:db8::53",
    "https://dns.example/dns-query",
  ]);
  assertThrows(
    () =>
      checkNameServers("1.6.3", [
        "quic://dns.example",
        "ns.example.test",
        "192.0.2.53",
      ]),
    Error,
    "quic://dns.example, ns.example.test need dnsrecon 1.7",
  );
  checkNameServers("1.6.3", ["192.0.2.53,198.51.100.53"]);
});

Deno.test("redactNameServer drops URL paths", () => {
  assertEquals(
    redactNameServer("https://dns.example/abc123"),
    "https://dns.example/…",
  );
  assertEquals(redactNameServer("tls://dns.example"), "tls://dns.example");
  assertEquals(
    redactNameServer("https://dns.example/"),
    "https://dns.example/",
  );
  assertEquals(
    redactNameServer("https://user:tok@dns.example/q"),
    "https://dns.example/…",
  );
  assertEquals(
    redactNameServer("https://dns.example?token=abc"),
    "https://dns.example/…",
  );
  assertEquals(redactNameServer("192.0.2.53"), "192.0.2.53");
  assertEquals(
    redactText("x https://dns.example/abc y", [
      "https://dns.example/abc,192.0.2.53",
    ]),
    "x https://dns.example/… y",
  );
});

Deno.test("profileNameServers keeps redacted URLs apart by a hash", async () => {
  const [a] = await profileNameServers(["https://dns.example/one"]);
  const [b] = await profileNameServers(["https://dns.example/two"]);
  assert(a !== b && a.startsWith("https://dns.example/… #"));
  assert(!a.includes("one"));
  assertEquals(await profileNameServers(["192.0.2.2,192.0.2.1"]), [
    "192.0.2.1",
    "192.0.2.2",
  ]);
});

// ---------------------------------------------------------------- diff

Deno.test("diff: first scan, and a profile change is not compared", () => {
  const recs = parseOutput(STD, T0).records;
  assertEquals(
    diff(null, recs, PROFILE, OK).changes.note,
    "first scan of this target",
  );
  const other = { ...PROFILE, nameServers: ["192.0.2.53"], tcp: true };
  const { changes, stored: keep } = diff(stored(recs), [], other, OK);
  assertEquals(changes.comparedWith, null);
  assertStringIncludes(changes.note!, "nameServers, tcp");
  assertEquals(keep, []);
});

Deno.test("diff: a record counts as removed only after missing twice from complete scans", () => {
  const first = parseOutput(STD, T0).records;
  const withoutTxt =
    parseOutput(STD.filter((r) => r.type !== "TXT"), T1).records;
  const txt = "TXT|example.test|v=spf1 -all";

  const second = diff(stored(first), withoutTxt, PROFILE, OK);
  assertEquals(second.changes.pendingRemoval, [txt]);
  assertEquals(second.changes.removed, []);
  const kept = second.stored.find((r) => r.key === txt)!;
  assertEquals([kept.stale, kept.missedScans, kept.lastSeenAt], [true, 1, T0]);

  const third = diff(
    stored(second.stored, PROFILE, T1),
    withoutTxt,
    PROFILE,
    OK,
  );
  assertEquals(third.changes.removed, [txt]);
  assert(!third.stored.some((r) => r.key === txt));

  assertEquals(
    diff(stored(first), withoutTxt, PROFILE, { ...OK, removeAfterMisses: 1 })
      .changes.removed,
    [txt],
  );
});

Deno.test("diff: a scan with dnsrecon errors does not count missing records toward removal", () => {
  const first = parseOutput(STD, T0).records;
  const { changes, stored: keep } = diff(stored(first), [], PROFILE, {
    ...OK,
    complete: false,
  });
  assertEquals(changes.removed, []);
  assertEquals(changes.pendingRemoval, []);
  assertEquals(changes.notRechecked.length, first.length);
  assertStringIncludes(changes.note!, "errors");
  assert(keep.every((r) => r.stale && r.missedScans === 0));
});

Deno.test("diff: zone-transfer records survive a failed transfer and are not 'added' when it works again", () => {
  const full = parseOutput([...STD, ...AXFR], T0).records;
  const queryOnly = parseOutput(STD, T1).records;

  const failed = diff(stored(full), queryOnly, PROFILE, {
    ...OK,
    zoneTransferSucceeded: false,
  });
  assertEquals(failed.changes.notRechecked.length, 3); // internal A, CNAME, HINFO
  assertEquals(failed.changes.removed, []);
  assertEquals(failed.stored.length, full.length);

  const back = diff(
    stored(failed.stored, PROFILE, T1),
    parseOutput([...STD, ...AXFR], T1).records,
    PROFILE,
    OK,
  );
  assertEquals(back.changes.added, []);
  assertEquals(back.stored.filter((r) => r.stale), []);
});

// ---------------------------------------------------------------- targets

Deno.test("slug keeps ranges and domains apart and does not merge IPv6 ranges", () => {
  assertEquals(slug("domain", "Example.TEST."), "example.test");
  assertEquals(slug("range", "192.0.2.0/24"), "rvl+192.0.2.0+24");
  assert(
    slug("range", "2001:db8::1:0/112") !== slug("range", "2001:db8:1::0/112"),
  );
  assert(
    slug("range", "192.0.2.1-192.0.2.50") !==
      slug("domain", "192.0.2.1-192.0.2.50"),
  );
});

Deno.test("canonicalRange gives one spelling per range", () => {
  assertEquals(canonicalRange("2001:db8::/112"), "2001:db8:0:0:0:0:0:0/112");
  assertEquals(
    canonicalRange("2001:DB8:0::/112".toLowerCase()),
    "2001:db8:0:0:0:0:0:0/112",
  );
  assertEquals(canonicalRange("192.0.2.1-192.0.2.9"), "192.0.2.1-192.0.2.9");
  assertThrows(() => canonicalRange("01.2.3.4/32"));
});

Deno.test("rangeSize parses CIDRs and first-last ranges and rejects the rest", () => {
  assertEquals(rangeSize("192.0.2.0/24"), 256n);
  assertEquals(rangeSize("192.0.2.1-192.0.2.50"), 50n);
  assertEquals(rangeSize("2001:db8::/112"), 65_536n);
  assertEquals(rangeSize("2001:db8::/64"), 1n << 64n);
  for (
    const bad of [
      "abc",
      "192.0.2.1",
      "192.0.2.0/33",
      "192.0.2.9-192.0.2.1",
      "192.0.2.1-2001:db8::1",
      "--help",
    ]
  ) {
    assertThrows(() => rangeSize(bad), Error, undefined, bad);
  }
  assertEquals(parseIPv6("::1"), 1n);
  assertEquals(parseIPv6("1:2:3:4:5:6:7:8:9"), null);
  assertEquals(parseIPv6("1::2::3"), null);
});

Deno.test("globalFlags", () => {
  assertEquals(
    globalFlags({
      nameServers: ["192.0.2.53", "tls://dns.example"],
      lifetime: 5,
      tcp: true,
      skipNameServerChecks: true,
    }),
    [
      "-n",
      "192.0.2.53,tls://dns.example",
      "--lifetime",
      "5",
      "--tcp",
      "--disable_check_recursion",
      "--disable_check_bindversion",
    ],
  );
});

Deno.test("arguments reject option-like or malformed targets", () => {
  const e = behavior.methods.enumerate.arguments;
  assert(!e.safeParse({ domain: "-t" }).success);
  assert(!e.safeParse({ domain: "a b.com" }).success);
  assert(e.safeParse({ domain: "_dmarc.example.com" }).success);
  const r = behavior.methods.reverse.arguments;
  assert(!r.safeParse({ range: "--help" }).success);
  assert(!r.safeParse({ range: "192.0.2.1" }).success);
  assert(r.safeParse({ range: "192.0.2.0/24" }).success);
});

// ---------------------------------------------------------------- running

interface Fake {
  output?: unknown;
  rawJson?: string;
  exitCode?: number;
  version?: string;
  log?: string;
  sleep?: number;
}

/** A stand-in dnsrecon: prints a version, records its arguments, stdin and HOME, writes the fixture to the -j path. */
async function fakeDnsrecon(f: Fake): Promise<{ bin: string; dir: string }> {
  const dir = await Deno.makeTempDir();
  await Deno.writeTextFile(
    `${dir}/fixture.json`,
    f.rawJson ?? JSON.stringify(f.output ?? []),
  );
  await Deno.writeTextFile(
    `${dir}/log.txt`,
    f.log ?? "2026-12-18T00:00:00 INFO done\n",
  );
  const bin = `${dir}/dnsrecon`;
  await Deno.writeTextFile(
    bin,
    `#!/bin/sh
if [ "$1" = "-V" ]; then echo "INFO DNSRecon version ${
      f.version ?? "1.7.0"
    } https://www.darkoperator.com"; exit 0; fi
printf '%s\\n' "$@" > '${dir}/args'
cat > '${dir}/stdin'
${f.sleep ? `exec sleep ${f.sleep}` : ""}
out=""
while [ $# -gt 0 ]; do [ "$1" = "-j" ] && out="$2"; shift; done
[ ${f.exitCode ?? 0} -eq 0 ] && [ -n '${
      f.rawJson === "" ? "" : "x"
    }' ] && cp '${dir}/fixture.json' "$out"
cat '${dir}/log.txt'
exit ${f.exitCode ?? 0}
`,
  );
  await Deno.chmod(bin, 0o755);
  return { bin, dir };
}

type Method = "enumerate" | "reverse";
// deno-lint-ignore no-explicit-any
const exec = (method: Method, args: Record<string, unknown>, context: any) =>
  // deno-lint-ignore no-explicit-any
  (behavior.methods[method].execute as any)(args, context) as Promise<
    { dataHandles: unknown[] }
  >;

Deno.test("enumerate runs dnsrecon, writes records/scan/raw/log, and diffs against stored records", async () => {
  const { bin, dir } = await fakeDnsrecon({
    output: [
      {
        type: "ScanInfo",
        arguments: "dnsrecon -n https://dns.example/secret-id",
      },
      ...STD,
      ...AXFR,
    ],
    log: "2026-12-18T00:00:00 INFO Using https://dns.example/secret-id\n",
  });
  const prev = parseOutput(STD, T0).records;
  const servers = await profileNameServers(["https://dns.example/secret-id"]);
  const { context, getWrittenResources, getWrittenFiles } =
    createModelTestContext({
      methodName: "enumerate",
      globalArgs: {
        dnsreconPath: bin,
        lifetime: 2,
        nameServers: ["https://dns.example/secret-id"],
      },
      storedResources: {
        "records-example.test": stored(prev, {
          ...PROFILE,
          nameServers: servers,
        }),
      },
    });
  const result = await exec(
    "enumerate",
    { domain: "Example.test.", types: ["std", "axfr"] },
    context,
  );
  assertEquals(result.dataHandles.length, 4);

  const args = (await Deno.readTextFile(`${dir}/args`)).trim().split("\n");
  assertEquals(args.slice(0, 4), ["-d", "example.test", "-t", "axfr,std"]);
  assert(args.includes("https://dns.example/secret-id"));
  assertEquals(await Deno.readTextFile(`${dir}/stdin`), "n\n");

  const written = Object.fromEntries(
    getWrittenResources().map((r) => [r.name, r.data]),
  );
  const scan = written["scan-example.test"] as ScanData;
  assertEquals(scan.target, "example.test");
  assertEquals(scan.dnsreconVersion, "1.7.0");
  assertEquals(scan.complete, true);
  assertEquals(scan.findings.length, 3);
  assertEquals(scan.changes.comparedWith, T0);
  assertEquals(scan.changes.added.length, 3); // internal A, CNAME, HINFO
  assert(scan.command.includes("https://dns.example/…"));
  const stored_ = [
    ...getWrittenResources().map((r) => [r.name, JSON.stringify(r.data)]),
    ...getWrittenFiles().map((f) => [f.name, f.text ?? ""]),
  ];
  for (const [name, text] of stored_) {
    assert(!text.includes("secret-id"), `${name} leaks the URL path`);
  }
  assert(scan.command.includes("<out.json>"));
  assertEquals((written["records-example.test"] as RecordsData).count, 10);
  assertEquals(getWrittenFiles().map((f) => f.name).sort(), [
    "log-example.test",
    "raw-example.test",
  ]);
});

Deno.test("enumerate passes brt options and records the dictionary's hash", async () => {
  const { bin, dir } = await fakeDnsrecon({});
  const dict = `${dir}/words.txt`;
  await Deno.writeTextFile(dict, "www\nmail\n");
  const { context, getWrittenResources } = createModelTestContext({
    methodName: "enumerate",
    globalArgs: { dnsreconPath: bin },
  });
  await exec("enumerate", {
    domain: "example.test",
    types: ["brt"],
    dictionary: dict,
    continueOnWildcard: true,
  }, context);
  const args = (await Deno.readTextFile(`${dir}/args`)).trim().split("\n");
  assertEquals(args.slice(0, 7), [
    "-d",
    "example.test",
    "-t",
    "brt",
    "-D",
    dict,
    "-f",
  ]);
  assert(args.includes("--iw"));
  const records = getWrittenResources().find((r) =>
    r.name === "records-example.test"
  )!
    .data as RecordsData;
  assertEquals(records.profile.dictionary?.length, 64);

  await assertRejects(
    () =>
      exec(
        "enumerate",
        { domain: "example.test", types: ["brt"], dictionary: `${dir}/nope` },
        context,
      ),
    Error,
    "dictionary not found",
  );
});

Deno.test("enumerate marks a scan with dnsrecon errors incomplete", async () => {
  const { bin } = await fakeDnsrecon({
    output: STD,
    log: "2026-12-18T00:00:00 ERROR A timeout error occurred.\n",
  });
  const { context, getWrittenResources } = createModelTestContext({
    methodName: "enumerate",
    globalArgs: { dnsreconPath: bin },
  });
  await exec("enumerate", { domain: "example.test" }, context);
  const scan = getWrittenResources().find((r) =>
    r.name === "scan-example.test"
  )!.data as ScanData;
  assertEquals([scan.complete, scan.errors], [false, [
    "A timeout error occurred.",
  ]]);
});

Deno.test("enumerate treats unreadable stored records as a first scan", async () => {
  const { bin } = await fakeDnsrecon({ output: STD });
  const { context, getWrittenResources } = createModelTestContext({
    methodName: "enumerate",
    globalArgs: { dnsreconPath: bin },
    storedResources: {
      "records-example.test": { target: "example.test", records: "nope" },
    },
  });
  await exec("enumerate", { domain: "example.test" }, context);
  const scan = getWrittenResources().find((r) =>
    r.name === "scan-example.test"
  )!.data as ScanData;
  assertStringIncludes(scan.changes.note!, "could not be read");
});

Deno.test("reverse sweeps a range with -t rvl and refuses large ranges", async () => {
  const { bin, dir } = await fakeDnsrecon({
    output: [{ type: "ScanInfo" }, {
      type: "PTR",
      name: "host1.example.test",
      address: "192.0.2.1",
    }],
  });
  const { context, getWrittenResources } = createModelTestContext({
    methodName: "reverse",
    globalArgs: { dnsreconPath: bin },
  });
  await exec("reverse", { range: "192.0.2.0/30" }, context);
  assertEquals(
    (await Deno.readTextFile(`${dir}/args`)).trim().split("\n").slice(0, 4),
    [
      "-r",
      "192.0.2.0/30",
      "-t",
      "rvl",
    ],
  );
  const records = getWrittenResources().find((r) =>
    r.name === "records-rvl+192.0.2.0+30"
  )!
    .data as RecordsData;
  assertEquals(records.records[0].key, "PTR|host1.example.test|192.0.2.1");

  await assertRejects(
    () => exec("reverse", { range: "10.0.0.0/8" }, context),
    Error,
    "allowLarge",
  );
  await assertRejects(
    () =>
      exec("reverse", { range: "2001:db8::/64", allowLarge: true }, context),
    Error,
    "limit is 1048576",
  );
});

Deno.test("failures throw before records, scan or raw are written", async () => {
  const cases: [Fake, string][] = [
    [{ exitCode: 2, log: "boom\n" }, "exited with 2: boom"],
    [{ rawJson: "" }, "wrote no JSON output"],
    [{ rawJson: "{not json" }, "could not read dnsrecon's JSON output"],
    [{ rawJson: "{}" }, "not an array"],
  ];
  for (const [fake, message] of cases) {
    const { bin } = await fakeDnsrecon(fake);
    const { context, getWrittenResources, getWrittenFiles } =
      createModelTestContext({
        methodName: "enumerate",
        globalArgs: { dnsreconPath: bin },
      });
    await assertRejects(
      () => exec("enumerate", { domain: "example.test" }, context),
      Error,
      message,
    );
    assertEquals(getWrittenResources(), []);
    assertEquals(getWrittenFiles().map((f) => f.name), ["log-example.test"]);
  }
});

Deno.test("a dnsrecon that runs too long is killed", async () => {
  const { bin } = await fakeDnsrecon({ sleep: 30 });
  const { context } = createModelTestContext({
    methodName: "enumerate",
    globalArgs: { dnsreconPath: bin, timeoutSeconds: 1 },
  });
  const started = Date.now();
  await assertRejects(
    () => exec("enumerate", { domain: "example.test" }, context),
    Error,
    "stopped by SIGTERM",
  );
  assert(Date.now() - started < 10_000);
});

Deno.test("a missing dnsrecon, or an old one with a DoT name server, fails before scanning", async () => {
  const { context } = createModelTestContext({
    methodName: "enumerate",
    globalArgs: { dnsreconPath: "/nonexistent/dnsrecon" },
  });
  await assertRejects(
    () => exec("enumerate", { domain: "example.test" }, context),
    Error,
    "not found",
  );

  const { bin, dir } = await fakeDnsrecon({ version: "1.6.3" });
  const { context: c2 } = createModelTestContext({
    methodName: "enumerate",
    globalArgs: { dnsreconPath: bin, nameServers: ["tls://dns.example"] },
  });
  await assertRejects(
    () => exec("enumerate", { domain: "example.test" }, c2),
    Error,
    "1.7 or later",
  );
  await assertRejects(() => Deno.stat(`${dir}/args`));
});
