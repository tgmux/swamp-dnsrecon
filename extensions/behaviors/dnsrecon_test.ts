import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
} from "jsr:@std/assert@1.0.19";
import { createModelTestContext } from "jsr:@swamp-club/swamp-testing@0.20261211.92";
import {
  assess,
  behavior,
  diff,
  type DnsRecord,
  globalFlags,
  parseOutput,
  type ScanData,
  slug,
} from "./dnsrecon.ts";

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
  }, // dup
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

Deno.test("parseOutput normalizes names, dedupes, and keeps MX addresses apart", () => {
  const { records, zoneTransfers } = parseOutput(STD);
  const mx = records.filter((r) => r.type === "MX");
  assertEquals(mx.length, 2);
  assertEquals(mx[0].value, "mx1.example.test");
  assertEquals(
    records.find((r) => r.type === "SRV")?.value,
    "www.example.test:5060",
  );
  assertEquals(records.find((r) => r.type === "TXT")?.value, "v=spf1 -all");
  assert(records.every((r) => r.via === "query"));
  assertEquals(zoneTransfers, []);
  assertEquals(records.length, 8); // SOA, 2 NS, 2 MX, A, TXT, SRV
});

Deno.test("parseOutput merges zone servers and prefers 'query' when a record was also queried", () => {
  const { records, zoneTransfers } = parseOutput([...STD, ...AXFR]);
  const internal = records.find((r) => r.name === "internal.example.test")!;
  assertEquals(internal.via, "axfr");
  assertEquals(internal.zoneServers, ["192.0.2.1", "192.0.2.3"]);
  const apex = records.find((r) =>
    r.type === "A" && r.name === "example.test"
  )!;
  assertEquals(apex.via, "query");
  assertEquals(
    records.find((r) => r.type === "CNAME")?.name,
    "staging.example.test",
  );
  const hinfo = records.find((r) => r.type === "HINFO")!;
  assertStringIncludes(hinfo.value, 'cpu="Casio fx-700G"');
  assertEquals(zoneTransfers, [
    { nameServer: "192.0.2.1", success: true },
    { nameServer: "192.0.2.2", success: false },
  ]);
});

Deno.test("parseOutput rejects output that is not a list", () => {
  try {
    parseOutput({});
    throw new Error("expected an error");
  } catch (e) {
    assertStringIncludes(String(e), "not an array");
  }
});

Deno.test("assess reports open AXFR, open recursion and version disclosure", () => {
  const { records, zoneTransfers, nsRaw } = parseOutput([...STD, ...AXFR]);
  const { nameServers, findings } = assess(
    nsRaw,
    zoneTransfers,
    records.filter((r) => r.zoneServers.length).length,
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
    "medium:open-recursion",
    "low:version-disclosure",
  ]);
});

Deno.test("diff: first scan, type mismatch, adds/removes, and axfr-only records when AXFR fails", () => {
  const before = parseOutput([...STD, ...AXFR]).records;
  const prev = {
    target: "example.test",
    kind: "domain" as const,
    types: ["std", "axfr"],
    scannedAt: "T0",
    count: before.length,
    records: before,
  };

  assertEquals(
    diff(null, before, ["std"], false).note,
    "first scan of this target",
  );
  assertEquals(diff(prev, before, ["std"], false).comparedWith, null);

  // AXFR failed this time, and the TXT record is gone from the zone.
  const now = parseOutput(STD.filter((r) => r.type !== "TXT")).records;
  const c = diff(prev, now, ["axfr", "std"], false);
  assertEquals(c.comparedWith, "T0");
  assertEquals(c.added, []);
  assertEquals(c.removed, ["TXT|example.test|v=spf1 -all|"]);
  assertEquals(c.notRechecked.length, 3); // internal A, CNAME, HINFO
  // When AXFR succeeds, those count as removed.
  assertEquals(diff(prev, now, ["std", "axfr"], true).removed.length, 4);
});

Deno.test("slug and globalFlags", () => {
  assertEquals(slug("Example.TEST."), "example.test");
  assertEquals(slug("192.0.2.0/24"), "192.0.2.0-24");
  assertEquals(
    globalFlags({
      nameServers: ["1.1.1.1", "tls://9.9.9.9"],
      lifetime: 5,
      tcp: true,
      skipNameServerChecks: true,
    }),
    [
      "-n",
      "1.1.1.1,tls://9.9.9.9",
      "--lifetime",
      "5",
      "--tcp",
      "--disable_check_nxdomain",
      "--disable_check_recursion",
      "--disable_check_bindversion",
    ],
  );
});

/** A stand-in dnsrecon: prints a version, records its arguments, writes the fixture to the -j path. */
async function fakeDnsrecon(
  output: unknown,
  exitCode = 0,
): Promise<{ bin: string; argsFile: string }> {
  const dir = await Deno.makeTempDir();
  const fixture = `${dir}/fixture.json`;
  const argsFile = `${dir}/args`;
  await Deno.writeTextFile(fixture, JSON.stringify(output));
  const bin = `${dir}/dnsrecon`;
  await Deno.writeTextFile(
    bin,
    `#!/bin/sh
if [ "$1" = "-V" ]; then echo "INFO DNSRecon version 1.7.0 https://www.darkoperator.com"; exit 0; fi
printf '%s\\n' "$@" > '${argsFile}'
out=""
while [ $# -gt 0 ]; do [ "$1" = "-j" ] && out="$2"; shift; done
[ ${exitCode} -eq 0 ] && cp '${fixture}' "$out"
echo "INFO done"
exit ${exitCode}
`,
  );
  await Deno.chmod(bin, 0o755);
  return { bin, argsFile };
}

Deno.test("enumerate runs dnsrecon, writes records/scan/raw/log, and diffs against stored records", async () => {
  const { bin, argsFile } = await fakeDnsrecon([...STD, ...AXFR]);
  const prevRecords = parseOutput(STD).records;
  const { context, getWrittenResources, getWrittenFiles } =
    createModelTestContext({
      methodName: "enumerate",
      globalArgs: { dnsreconPath: bin, lifetime: 2 },
      storedResources: {
        "records-example.test": {
          target: "example.test",
          kind: "domain",
          types: ["axfr", "std"],
          scannedAt: "T0",
          count: prevRecords.length,
          records: prevRecords,
        },
      },
    });
  // deno-lint-ignore no-explicit-any
  const result = await behavior.methods.enumerate.execute({
    domain: "Example.test.",
    types: ["std", "axfr"],
  }, context as any);
  assertEquals(result.dataHandles.length, 4);

  const args = (await Deno.readTextFile(argsFile)).trim().split("\n");
  assertEquals(args.slice(0, 4), ["-d", "Example.test", "-t", "std,axfr"]);
  assert(args.includes("--lifetime"));

  const written = Object.fromEntries(
    getWrittenResources().map((r) => [r.name, r.data]),
  );
  const scan = written["scan-example.test"] as ScanData;
  assertEquals(scan.target, "example.test");
  assertEquals(scan.dnsreconVersion, "1.7.0");
  assertEquals(scan.findings.length, 3);
  assertEquals(scan.changes.comparedWith, "T0");
  assertEquals(scan.changes.added.length, 3); // internal A, CNAME, HINFO
  assert(
    !scan.command.some((a) => a.endsWith("out.json") && a !== "<out.json>"),
  );
  assertEquals(written["records-example.test"].count, 11);
  assertEquals(getWrittenFiles().map((f) => f.name).sort(), [
    "log-example.test",
    "raw-example.test",
  ]);
});

Deno.test("reverse sweeps a range with -t rvl", async () => {
  const { bin, argsFile } = await fakeDnsrecon([
    { type: "ScanInfo" },
    { type: "PTR", name: "host1.example.test", address: "192.0.2.1" },
  ]);
  const { context, getWrittenResources } = createModelTestContext({
    methodName: "reverse",
    globalArgs: { dnsreconPath: bin },
  });
  // deno-lint-ignore no-explicit-any
  await behavior.methods.reverse.execute(
    { range: "192.0.2.0/30" },
    context as any,
  );
  assertEquals(
    (await Deno.readTextFile(argsFile)).trim().split("\n").slice(0, 4),
    [
      "-r",
      "192.0.2.0/30",
      "-t",
      "rvl",
    ],
  );
  const records = getWrittenResources().find((r) =>
    r.name === "records-192.0.2.0-30"
  )!.data as {
    records: DnsRecord[];
  };
  assertEquals(records.records[0].value, "192.0.2.1");
});

Deno.test("a failing or missing dnsrecon fails the run clearly", async () => {
  const { bin } = await fakeDnsrecon([], 2);
  const { context } = createModelTestContext({
    methodName: "enumerate",
    globalArgs: { dnsreconPath: bin },
  });
  // deno-lint-ignore no-explicit-any
  await assertRejects(
    () =>
      behavior.methods.enumerate.execute(
        { domain: "example.test" },
        context as any,
      ),
    Error,
    "exited with 2",
  );

  const { context: c2 } = createModelTestContext({
    methodName: "enumerate",
    globalArgs: { dnsreconPath: "/nonexistent/dnsrecon" },
  });
  // deno-lint-ignore no-explicit-any
  await assertRejects(
    () =>
      behavior.methods.enumerate.execute({ domain: "example.test" }, c2 as any),
    Error,
    "not found",
  );
});

Deno.test("arguments reject option-like or malformed targets", () => {
  const e = behavior.methods.enumerate.arguments;
  assert(!e.safeParse({ domain: "-t" }).success);
  assert(!e.safeParse({ domain: "a b.com" }).success);
  assert(e.safeParse({ domain: "_dmarc.example.com" }).success);
  assert(
    !behavior.methods.reverse.arguments.safeParse({ range: "--help" }).success,
  );
});
