// RAR 1.3 to 4.x store wall-clock times with no zone, so they are read and written in the
// host's zone. Each zone needs a process of its own, started with TZ set.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const packageUrl = pathToFileURL(path.join(here, "..", "npm", "node", "index.js")).href;
const extended = readFileSync(
  path.join(here, "../crates/rars/tests/fixtures/rar15_40/rar420/ext_time_rar420.rar"), "base64");

const child = `
  import { readFileSync } from "node:fs";
  import { RarArchive, RarWriter } from ${JSON.stringify(packageUrl)};
  const { write, read } = JSON.parse(readFileSync(0, "utf8"));
  const written = {};
  for (const [version, times] of Object.entries(write)) {
    const writer = new RarWriter({ version, level: 0 });
    times.forEach((time, index) => writer.add("f" + index, "x", { mtime: new Date(time) }));
    written[version] = Buffer.from(await writer.bytes()).toString("base64");
    writer.close();
  }
  const times = {};
  for (const [name, archive] of Object.entries(read)) {
    const opened = await RarArchive.open(Buffer.from(archive, "base64"));
    times[name] = opened.entries.map((entry) => entry.mtime.toISOString());
    opened.close();
  }
  console.log(JSON.stringify({ written, times }));
`;

function inZone(zone, { write = {}, read = {} }) {
  const result = spawnSync(process.execPath, ["--input-type=module", "-e", child], {
    env: { ...process.env, TZ: zone },
    input: JSON.stringify({ write, read }),
    encoding: "utf8",
    timeout: 30_000,
  });
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout);
}

const iso = (times) => times.map((time) => new Date(time).toISOString());
const local = ["rar14", "rar15", "rar20", "rar29", "rar40"];
const each = (versions, value) => Object.fromEntries(versions.map((version) => [version, value]));

// Wall-clock readings, and the instant each names in a zone.
const readings = iso([
  "2026-01-15T12:00:00Z", "2026-07-15T12:00:00Z",
  "2026-03-08T02:30:00Z", // skipped in New York
  "2026-11-01T01:30:00Z", // repeated in New York
]);
const zones = {
  "America/New_York": {
    instants: ["2026-01-15T17:00:00Z", "2026-07-15T16:00:00Z", "2026-03-08T07:30:00Z", "2026-11-01T06:30:00Z"],
    extended: "2026-04-27T10:54:43.704Z",
    // The skipped reading comes back as the hour it was moved to, and either
    // instant of the repeated hour has the one reading.
    writes: {
      "2026-01-15T17:00:00Z": "2026-01-15T12:00:00Z",
      "2026-07-15T16:00:00Z": "2026-07-15T12:00:00Z",
      "2026-03-08T06:30:00Z": "2026-03-08T01:30:00Z",
      "2026-03-08T07:30:00Z": "2026-03-08T03:30:00Z",
      "2026-11-01T05:30:00Z": "2026-11-01T01:30:00Z",
      "2026-11-01T06:30:00Z": "2026-11-01T01:30:00Z",
    },
  },
  "Asia/Kolkata": {
    instants: ["2026-01-15T06:30:00Z", "2026-07-15T06:30:00Z", "2026-03-07T21:00:00Z", "2026-10-31T20:00:00Z"],
    extended: "2026-04-27T01:24:43.704Z",
    writes: {
      "2026-01-15T06:30:00Z": "2026-01-15T12:00:00Z",
      "2026-07-15T06:30:00Z": "2026-07-15T12:00:00Z",
    },
  },
};

// In UTC a stored reading and its instant are the same.
const stored = inZone("UTC", { write: each([...local, "rar50"], readings) }).written;
for (const [zone, expected] of Object.entries(zones)) {
  const instants = Object.keys(expected.writes);
  const { times, written } = inZone(zone, {
    read: { ...stored, extended },
    write: each([...local, "rar50"], instants),
  });
  assert.deepEqual(times, {
    ...each(local, iso(expected.instants)),
    rar50: readings,
    extended: [expected.extended],
  }, `read in ${zone}`);
  assert.deepEqual(inZone("UTC", { read: written }).times, {
    ...each(local, iso(Object.values(expected.writes))),
    rar50: iso(instants),
  }, `written in ${zone}`);
}
console.log("npm times before RAR 5 are local, in two time zones");
